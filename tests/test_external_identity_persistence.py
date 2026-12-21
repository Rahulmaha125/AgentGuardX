"""Persistence and restart tests for external organizations and agent identities."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from api.app import create_app
from database.external_identity_repository import SQLiteExternalIdentityRepository
from external_integration.models import ExternalConnectionStatus
from external_integration.registry import (
    ExternalIdentityConfigurationError,
    ExternalIdentityRegistry,
)
from security.enums import PermissionScope, PolicyDecision
from security.identity import Permission
from security.policy import SecurityPolicy


_INTEGRATION_SECRET = "test-integration-secret-with-at-least-32-chars"
_ADMIN_KEY = "test-external-admin-key-with-at-least-32-chars"


def _allow_policy() -> SecurityPolicy:
    return SecurityPolicy(
        policy_id="persist-allow-account-lookup",
        name="Allow persisted account lookup",
        priority=100,
        enabled=True,
        target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
        target_resources=("sandbox_account_lookup",),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )


def test_external_registry_persists_lifecycle_and_hash_only_across_restarts(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setenv("AGENTGUARD_INTEGRATION_SECRET", _INTEGRATION_SECRET)
    db_path = tmp_path / "agentguard.sqlite3"
    credential = "persisted-external-credential-123"

    registry = ExternalIdentityRegistry(
        repository=SQLiteExternalIdentityRepository(db_path)
    )
    registry.register_organization(
        "org-persist",
        "Persisted Partner",
        policies=(_allow_policy(),),
    )
    registered = registry.register_agent(
        organization_id="org-persist",
        agent_id="persisted-agent",
        name="Persisted Agent",
        credential=credential,
        allowed_tools=("sandbox_account_lookup",),
        permissions=(
            Permission(
                permission_id="persisted-lookup",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sandbox_account_lookup",
            ),
        ),
    )
    assert registered.connection_status == ExternalConnectionStatus.REGISTERED

    restarted = ExternalIdentityRegistry(
        repository=SQLiteExternalIdentityRepository(db_path)
    )
    assert restarted.get_organization("org-persist").name == "Persisted Partner"
    assert restarted.get_organization_policies("org-persist")[0].policy_id == (
        "persist-allow-account-lookup"
    )
    assert restarted.get_agent("org-persist", "persisted-agent").connection_status == (
        ExternalConnectionStatus.REGISTERED
    )

    connected = restarted.connect_agent(
        "org-persist",
        "persisted-agent",
        credential,
    )
    assert connected.connection_status == ExternalConnectionStatus.ACTIVE

    after_connection_restart = ExternalIdentityRegistry(
        repository=SQLiteExternalIdentityRepository(db_path)
    )
    assert after_connection_restart.get_agent(
        "org-persist", "persisted-agent"
    ).connection_status == ExternalConnectionStatus.ACTIVE
    after_connection_restart.revoke_agent("org-persist", "persisted-agent")

    after_revocation_restart = ExternalIdentityRegistry(
        repository=SQLiteExternalIdentityRepository(db_path)
    )
    revoked = after_revocation_restart.get_agent("org-persist", "persisted-agent")
    assert revoked.connection_status == ExternalConnectionStatus.REVOKED
    with pytest.raises(PermissionError):
        after_revocation_restart.connect_agent(
            "org-persist",
            "persisted-agent",
            credential,
        )

    with sqlite3.connect(db_path) as connection:
        stored_json = connection.execute(
            "SELECT record_json FROM external_agents "
            "WHERE organization_id = ? AND agent_id = ?;",
            ("org-persist", "persisted-agent"),
        ).fetchone()[0]
    assert credential not in stored_json
    assert "credential_hash" in stored_json


def test_external_credential_expiry_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTGUARD_INTEGRATION_SECRET", _INTEGRATION_SECRET)
    monkeypatch.setenv("AGENTGUARD_EXTERNAL_CREDENTIAL_TTL_SECONDS", "60")
    registry = ExternalIdentityRegistry()
    registry.register_organization("org-expiry", "Expiry Org")
    registered = registry.register_agent(
        organization_id="org-expiry",
        agent_id="expiry-agent",
        name="Expiry Agent",
        credential="expiry-credential-1234",
        allowed_tools=("sandbox_account_lookup",),
    )
    assert registered.credential_expires_at is not None

    connected = registry.connect_agent(
        "org-expiry",
        "expiry-agent",
        "expiry-credential-1234",
    )
    assert connected.connection_status == ExternalConnectionStatus.ACTIVE

    record = registry.get_agent("org-expiry", "expiry-agent")
    record = record.model_copy(
        update={
            "credential_expires_at": datetime.now(timezone.utc) - timedelta(seconds=1)
        }
    )
    registry._agents[("org-expiry", "expiry-agent")] = record
    assert registry.verify_credential(
        "org-expiry",
        "expiry-agent",
        "expiry-credential-1234",
    ) is False
    with pytest.raises(PermissionError, match="expired"):
        registry.connect_agent(
            "org-expiry",
            "expiry-agent",
            "expiry-credential-1234",
        )


def test_persistent_registry_requires_stable_hmac_secret(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTGUARD_INTEGRATION_SECRET", raising=False)
    registry = ExternalIdentityRegistry(
        repository=SQLiteExternalIdentityRepository(tmp_path / "missing-secret.sqlite3")
    )
    registry.register_organization("org-secret-required", "Secret Required")

    with pytest.raises(ExternalIdentityConfigurationError):
        registry.register_agent(
            organization_id="org-secret-required",
            agent_id="agent-secret-required",
            name="Agent",
            credential="credential-that-must-not-be-stored",
        )
    assert registry.list_agents_for_organization("org-secret-required") == []


def test_external_registry_and_audit_state_survive_fastapi_app_restart(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setenv("AGENTGUARD_INTEGRATION_SECRET", _INTEGRATION_SECRET)
    monkeypatch.setenv("AGENTGUARD_AUDIT_DB_PATH", str(tmp_path / "release.sqlite3"))
    credential = "restart-test-agent-credential-123"

    first_app = create_app(external_admin_key=_ADMIN_KEY)
    with TestClient(first_app) as first_client:
        organization = first_client.post(
            "/api/v1/external/organizations",
            json={"organization_id": "org-restart", "name": "Restart Partner"},
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert organization.status_code == 201

        registration = first_client.post(
            "/api/v1/external/agents/register",
            json={
                "organization_id": "org-restart",
                "agent_id": "restart-agent",
                "name": "Restart Agent",
                "allowed_tools": ["sandbox_account_lookup"],
                "credential": credential,
            },
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert registration.status_code == 201
        assert credential not in registration.text
        assert "credential_hash" not in registration.text

        connected = first_client.post(
            "/api/v1/external/agents/connect",
            json={"organization_id": "org-restart", "agent_id": "restart-agent"},
            headers={"X-External-Token": credential},
        )
        assert connected.status_code == 200
        assert connected.json()["connection_status"] == "active"

    second_app = create_app(external_admin_key=_ADMIN_KEY)
    with TestClient(second_app) as second_client:
        organizations = second_client.get(
            "/api/v1/external/organizations",
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert organizations.status_code == 200
        assert [item["organization_id"] for item in organizations.json()] == [
            "org-restart"
        ]

        status = second_client.get(
            "/api/v1/external/agents/org-restart/restart-agent/status",
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert status.status_code == 200
        assert status.json()["connection_status"] == "active"
        assert credential not in status.text

        rotated_credential = "rotated-agent-credential-456"
        rotated = second_client.post(
            "/api/v1/external/agents/rotate-credential",
            json={
                "organization_id": "org-restart",
                "agent_id": "restart-agent",
                "credential": rotated_credential,
            },
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert rotated.status_code == 200
        assert rotated.json()["connection_status"] == "registered"
        assert credential not in rotated.text
        assert rotated_credential not in rotated.text

        old_credential = second_client.post(
            "/api/v1/external/agents/connect",
            json={"organization_id": "org-restart", "agent_id": "restart-agent"},
            headers={"X-External-Token": credential},
        )
        assert old_credential.status_code == 401
        new_credential = second_client.post(
            "/api/v1/external/agents/connect",
            json={"organization_id": "org-restart", "agent_id": "restart-agent"},
            headers={"X-External-Token": rotated_credential},
        )
        assert new_credential.status_code == 200
        assert new_credential.json()["connection_status"] == "active"

        revoked = second_client.post(
            "/api/v1/external/agents/revoke",
            json={"organization_id": "org-restart", "agent_id": "restart-agent"},
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert revoked.status_code == 200
        assert revoked.json()["connection_status"] == "revoked"

        audit = second_client.get(
            "/api/v1/audit/events",
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert audit.status_code == 200
        assert audit.json()["total_count"] >= 4
        assert credential not in audit.text
        assert rotated_credential not in audit.text

    third_app = create_app(external_admin_key=_ADMIN_KEY)
    with TestClient(third_app) as third_client:
        status = third_client.get(
            "/api/v1/external/agents/org-restart/restart-agent/status",
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert status.status_code == 200
        assert status.json()["connection_status"] == "revoked"
        assert credential not in status.text
        assert rotated_credential not in status.text
        revoked_rotation = third_client.post(
            "/api/v1/external/agents/rotate-credential",
            json={
                "organization_id": "org-restart",
                "agent_id": "restart-agent",
                "credential": "another-rotated-credential-789",
            },
            headers={"X-AgentGuard-Admin-Key": _ADMIN_KEY},
        )
        assert revoked_rotation.status_code == 409
