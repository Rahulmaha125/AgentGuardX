"""Comprehensive HTTP, Security, Isolation, and Audit tests for External Integration Gateway (Step 11)."""

from __future__ import annotations

import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

from api.app import create_app
from api.dependencies import get_llm
from database.audit_models import AuditStorageError
from database.audit_repository import SQLiteAuditRepository
from external_integration.adapters import (
    RegisteredToolAdapter,
    build_default_external_adapter_registry,
)
from external_integration.models import ExternalConnectionStatus
from external_integration.registry import ExternalIdentityRegistry
from external_integration.service import ExternalIntegrationService
from scripts.demo_external_integration import run_live_http_demo
from security.enums import PermissionScope, PolicyDecision
from security.identity import Permission
from security.policy import PolicyCondition, SecurityPolicy


def _demo_key_headers() -> dict[str, str]:
    """Return headers with the demo execution key for internal workflow tests."""
    import os
    key = os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY", "")
    if key:
        return {"X-AgentGuard-Demo-Key": key}
    return {}


def _setup_external_app(tmp_path, *, admin_key: str | None = "test-admin-key-123"):
    db_path = tmp_path / "ext_gateway_audit.sqlite3"
    audit_repo = SQLiteAuditRepository(db_path)
    identity_reg = ExternalIdentityRegistry()
    adapter_reg = build_default_external_adapter_registry()
    service = ExternalIntegrationService(
        identity_registry=identity_reg,
        adapter_registry=adapter_reg,
    )
    app = create_app(
        audit_repository=audit_repo,
        external_integration_service=service,
        external_admin_key=admin_key,
    )
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="Mocked internal LLM response")
    app.dependency_overrides[get_llm] = lambda: mock_llm
    return app, audit_repo, db_path, service, identity_reg, adapter_reg


def _provision_connected_agent(
    identity_reg: ExternalIdentityRegistry,
    *,
    org_id: str = "org-ext-1",
    org_name: str = "External Partner One",
    agent_id: str = "ext-agent-1",
    token: str = "ext-secret-token-alpha-1234",
    allowed_tools: tuple[str, ...] = ("sandbox_account_lookup", "sandbox_compliance_check"),
    policies: tuple[SecurityPolicy, ...] = (),
    connect: bool = True,
) -> None:
    if identity_reg.get_organization(org_id) is None:
        identity_reg.register_organization(org_id, org_name, policies=policies)
    perms = tuple(
        Permission(
            permission_id=f"perm-{org_id}-{agent_id}-{t}",
            scope=PermissionScope.TOOL_EXECUTE,
            resource=t,
        )
        for t in allowed_tools
    )
    identity_reg.register_agent(
        organization_id=org_id,
        agent_id=agent_id,
        name=f"Agent {agent_id}",
        allowed_tools=allowed_tools,
        permissions=perms,
        credential=token,
    )
    if connect:
        identity_reg.connect_agent(org_id, agent_id, token)


def test_external_registration_rejects_unknown_server_side_tools(tmp_path):
    app, _, _, _, _, _ = _setup_external_app(tmp_path)
    admin_headers = {"X-AgentGuard-Admin-Key": "test-admin-key-123"}

    with TestClient(app) as client:
        org_response = client.post(
            "/api/v1/external/organizations",
            json={"organization_id": "org-tool-ceiling", "name": "Tool Ceiling Org"},
            headers=admin_headers,
        )
        assert org_response.status_code == 201

        response = client.post(
            "/api/v1/external/agents/register",
            json={
                "organization_id": "org-tool-ceiling",
                "agent_id": "agent-tool-ceiling",
                "name": "Tool Ceiling Agent",
                "allowed_tools": ["sandbox_account_lookup", "unknown_tool"],
                "credential": "tool-ceiling-secret-1234",
            },
            headers=admin_headers,
        )

    assert response.status_code == 400
    assert "unknown_tool" in response.json()["detail"]
    assert "credential" not in response.text


def test_production_external_execution_requires_replay_fields_and_fresh_timestamp(
    tmp_path,
    monkeypatch,
):
    monkeypatch.setenv("AGENTGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("AGENTGUARD_INTEGRATION_SECRET", "phase-c-integration-secret-32-characters")
    monkeypatch.setenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", "phase-c-admin-secret-32-characters")
    monkeypatch.setenv("AGENTGUARD_AUDIT_DB_PATH", str(tmp_path / "production.sqlite3"))
    monkeypatch.setenv("AGENTGUARD_DEMO_EXECUTION_KEY", "phase-c-demo-secret-32-characters")
    app, _, _, _, identity_reg, _ = _setup_external_app(tmp_path)
    _provision_connected_agent(
        identity_reg,
        org_id="org-production",
        agent_id="production-agent",
        token="production-agent-secret-1234",
        policies=(
            SecurityPolicy(
                policy_id="allow-production-lookup",
                name="Allow production lookup",
                priority=100,
                enabled=True,
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_account_lookup",),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            ),
        ),
    )

    with TestClient(app) as client:
        missing = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-production",
                "agent_id": "production-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "production-agent-secret-1234"},
        )
        assert missing.status_code == 400

        stale = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-production",
                "agent_id": "production-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "request_id": "phase-c-stale-request",
                "timestamp": (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),
                "nonce": "phase-c-stale-nonce",
            },
            headers={"X-External-Token": "production-agent-secret-1234"},
        )
        assert stale.status_code == 409


def test_server_policy_template_provisions_authorized_external_execution(tmp_path):
    app, repo, _, _, _, _ = _setup_external_app(tmp_path)
    admin_headers = {"X-AgentGuard-Admin-Key": "test-admin-key-123"}

    with TestClient(app) as client:
        assert client.post(
            "/api/v1/external/organizations",
            json={"organization_id": "org-policy", "name": "Policy Org"},
            headers=admin_headers,
        ).status_code == 201
        registered = client.post(
            "/api/v1/external/agents/register",
            json={
                "organization_id": "org-policy",
                "agent_id": "policy-agent",
                "name": "Policy Agent",
                "allowed_tools": ["sandbox_account_lookup"],
                "credential": "policy-agent-secret-1234",
            },
            headers=admin_headers,
        )
        assert registered.status_code == 201

        connected = client.post(
            "/api/v1/external/agents/connect",
            json={"organization_id": "org-policy", "agent_id": "policy-agent"},
            headers={"X-External-Token": "policy-agent-secret-1234"},
        )
        assert connected.status_code == 200

        execution = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-policy",
                "agent_id": "policy-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "request_id": "phase-c-request-001",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "nonce": "phase-c-nonce-001",
            },
            headers={"X-External-Token": "policy-agent-secret-1234"},
        )

        assert execution.status_code == 200
        assert execution.json()["decision"] == "ALLOW"

        replay = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-policy",
                "agent_id": "policy-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "request_id": "phase-c-request-001",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "nonce": "phase-c-nonce-001",
            },
            headers={"X-External-Token": "policy-agent-secret-1234"},
        )
        assert replay.status_code == 409

        unauthorized = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-policy",
                "agent_id": "policy-agent",
                "tool_name": "sandbox_compliance_check",
                "parameters": {"entity_name": "Test Corp", "amount": 100.0},
                "request_id": "phase-c-request-002",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "nonce": "phase-c-nonce-002",
            },
            headers={"X-External-Token": "policy-agent-secret-1234"},
        )
        assert unauthorized.status_code == 403

    events = repo.list_events(limit=500, descending=True)
    assert any(
        event.event_type == "external_tool_execution"
        and event.decision == "ALLOW"
        and event.metadata.get("ecosystem") == "external"
        for event in events
    )


def test_external_auth_connect_execute_and_internal_workflow_remain_operational(tmp_path):
    """Covers scenarios 1-4, 18, 19: auth, valid execution, internal workflow intact, audit persisted."""
    app, repo, db_path, _, id_reg, _ = _setup_external_app(tmp_path)
    allow_policy = SecurityPolicy(
        policy_id="allow-ext-lookup",
        name="Allow sandbox lookup",
        priority=100,
        enabled=True,
        target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
        target_resources=("sandbox_account_lookup",),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    _provision_connected_agent(
        id_reg,
        token="secret-connect-token-9876",
        policies=(allow_policy,),
        connect=False,
    )

    with TestClient(app) as client:
        # Registered alone cannot execute
        pre_conn = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-ext-1",
                "agent_id": "ext-agent-1",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "secret-connect-token-9876"},
        )
        assert pre_conn.status_code == 403

        # Connect with valid token -> ACTIVE
        conn_resp = client.post(
            "/api/v1/external/agents/connect",
            json={"organization_id": "org-ext-1", "agent_id": "ext-agent-1"},
            headers={"X-External-Token": "secret-connect-token-9876"},
        )
        assert conn_resp.status_code == 200
        conn_data = conn_resp.json()
        assert conn_data["connection_status"] == ExternalConnectionStatus.ACTIVE.value
        assert conn_data["authenticated"] is True
        assert conn_data["connected"] is True
        assert "secret-connect-token-9876" not in conn_resp.text

        # Execute registered adapter via Gateway
        exec_resp = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-ext-1",
                "agent_id": "ext-agent-1",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"Authorization": "Bearer secret-connect-token-9876"},
        )
        assert exec_resp.status_code == 200
        exec_data = exec_resp.json()
        uuid.UUID(exec_data["request_id"])
        assert exec_data["decision"] == "ALLOW"
        assert exec_data["status"] == "executed"
        assert exec_data["result"]["status"] == "verified"

        # Existing internal workflow still executes identically (and internal AgentRegistry is uncorrupted)
        internal_resp = client.post(
            "/api/v1/workflows/run",
            json={
                "user_request": "Check internal transaction",
                "transaction_data": {
                    "transaction_id": "tx-int-keep-1",
                    "amount": 2000.0,
                    "currency": "USD",
                    "timestamp": datetime(2026, 12, 6, 9, 0, 0, tzinfo=timezone.utc).isoformat(),
                    "sender_account": "ACC-1001",
                    "receiver_account": "ACC-2002",
                    "description": "Routine payment",
                },
            },
            headers=_demo_key_headers(),
        )
        assert internal_resp.status_code == 200
        assert internal_resp.json()["workflow_status"] == "complete"
        assert not app.state.security_baseline.agent_registry.exists("ext-agent-1")

    # Verify SQLite audit persisted both connect + execute events without plaintext secret
    ext_events = repo.get_by_request_id(exec_data["request_id"])
    assert len(ext_events) == 1
    assert ext_events[0].event_type == "external_tool_execution"
    assert ext_events[0].tool_name == "sandbox_account_lookup"
    assert ext_events[0].decision == "ALLOW"
    assert ext_events[0].metadata["organization_id"] == "org-ext-1"
    assert ext_events[0].metadata["ecosystem"] == "external"
    assert "secret-connect-token-9876" not in db_path.read_text(encoding="utf-8", errors="ignore")


def test_unknown_inactive_revoked_org_and_cross_org_rejections(tmp_path):
    """Covers scenarios 5, 6, 7, 8, 22: unknown agent/org, revoked/inactive agent, cross-org isolation."""
    app, repo, _, _, id_reg, _ = _setup_external_app(tmp_path)
    allow_all = SecurityPolicy(
        policy_id="allow-org-a",
        name="Allow Org A",
        priority=100,
        enabled=True,
        target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
        target_resources=("sandbox_account_lookup",),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    _provision_connected_agent(
        id_reg,
        org_id="org-a",
        agent_id="agent-a",
        token="token-org-a-secret",
        policies=(allow_all,),
    )
    _provision_connected_agent(
        id_reg,
        org_id="org-b",
        agent_id="agent-b",
        token="token-org-b-secret",
        policies=(),
    )

    with TestClient(app) as client:
        # Unknown organization
        r_org = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "nonexistent-org",
                "agent_id": "agent-a",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "token-org-a-secret"},
        )
        assert r_org.status_code == 403

        # Unknown agent in valid org
        r_agent = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-a",
                "agent_id": "unknown-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "token-org-a-secret"},
        )
        assert r_agent.status_code == 401

        # Cross-organization access attempt (Org B agent + Org B token claiming Org A)
        r_cross = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-a",
                "agent_id": "agent-b",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "token-org-b-secret"},
        )
        assert r_cross.status_code == 401

        # Cross-organization token spoof against Org A's agent
        r_spoof = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-a",
                "agent_id": "agent-a",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "token-org-b-secret"},
        )
        assert r_spoof.status_code == 401

        # Revoke agent-a -> subsequent execute and status reflect REVOKED
        rev_resp = client.post(
            "/api/v1/external/agents/revoke",
            json={"organization_id": "org-a", "agent_id": "agent-a"},
            headers={"X-AgentGuard-Admin-Key": "test-admin-key-123"},
        )
        assert rev_resp.status_code == 200
        assert rev_resp.json()["connection_status"] == "revoked"
        assert rev_resp.json()["connected"] is False

        r_after_revoke = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-a",
                "agent_id": "agent-a",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "token-org-a-secret"},
        )
        assert r_after_revoke.status_code == 403

    # Verify audit records exist for failed attempts
    assert len(repo.get_by_request_id(r_org.json()["request_id"])) == 1
    assert len(repo.get_by_request_id(r_after_revoke.json()["request_id"])) == 1


def test_block_require_approval_and_allow_only_execute_registered_adapter(tmp_path):
    """Covers scenarios 9, 10, 11, 12, 13: Gateway policy enforcement and no arbitrary code."""
    app, repo, _, _, id_reg, adapter_reg = _setup_external_app(tmp_path)

    class ProbeParams(BaseModel):
        model_config = {"extra": "forbid"}
        amount: float = Field(..., gt=0)

    call_counts = {"allow": 0, "block": 0, "approval": 0}

    def _allow_handler(p: ProbeParams):
        call_counts["allow"] += 1
        return {"ok": True, "amount": p.amount}

    def _block_handler(p: ProbeParams):
        call_counts["block"] += 1
        return {"should_never_run": True}

    def _appr_handler(p: ProbeParams):
        call_counts["approval"] += 1
        return {"should_never_run": True}

    adapter_reg.register(RegisteredToolAdapter("probe_allow", "Allow probe", ProbeParams, _allow_handler))
    adapter_reg.register(RegisteredToolAdapter("probe_block", "Block probe", ProbeParams, _block_handler))
    adapter_reg.register(RegisteredToolAdapter("probe_approval", "Approval probe", ProbeParams, _appr_handler))

    policies = (
        SecurityPolicy(
            policy_id="pol-allow",
            name="Allow probe",
            priority=100,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("probe_allow",),
            conditions=(),
            decision=PolicyDecision.ALLOW,
        ),
        SecurityPolicy(
            policy_id="pol-block",
            name="Block probe",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("probe_block",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        ),
        SecurityPolicy(
            policy_id="pol-appr",
            name="Approve probe",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("probe_approval",),
            conditions=(),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        ),
    )
    # Note: 'sandbox_account_lookup' intentionally NOT in allowed_tools (unauthorized tool)
    _provision_connected_agent(
        id_reg,
        org_id="org-probe",
        agent_id="probe-agent",
        token="probe-secret-token-1234",
        allowed_tools=("probe_allow", "probe_block", "probe_approval"),
        policies=policies,
    )

    with TestClient(app) as client:
        # Unauthorized tool (not in allowed_tools) -> 403
        r_unauth = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-probe",
                "agent_id": "probe-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "context": {"permissions": ["*"], "is_admin": True},  # Must be ignored!
            },
            headers={"X-External-Token": "probe-secret-token-1234"},
        )
        assert r_unauth.status_code == 403

        # BLOCK -> 403, adapter never executes
        r_block = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-probe",
                "agent_id": "probe-agent",
                "tool_name": "probe_block",
                "parameters": {"amount": 100.0},
            },
            headers={"X-External-Token": "probe-secret-token-1234"},
        )
        assert r_block.status_code == 403
        assert r_block.json()["decision"] == "BLOCK"
        assert r_block.json()["approval_required"] is False
        assert call_counts["block"] == 0

        # REQUIRE_APPROVAL -> 403, adapter never executes
        r_appr = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-probe",
                "agent_id": "probe-agent",
                "tool_name": "probe_approval",
                "parameters": {"amount": 100.0},
            },
            headers={"X-External-Token": "probe-secret-token-1234"},
        )
        assert r_appr.status_code == 403
        assert r_appr.json()["decision"] == "REQUIRE_APPROVAL"
        assert r_appr.json()["approval_required"] is True
        assert call_counts["approval"] == 0

        # Client-supplied arbitrary callable/code rejected (422)
        r_code = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-probe",
                "agent_id": "probe-agent",
                "tool_name": "probe_allow",
                "parameters": {"amount": 100.0},
                "callable": "builtins.eval",
            },
            headers={"X-External-Token": "probe-secret-token-1234"},
        )
        assert r_code.status_code == 422

        # ALLOW executes registered adapter exactly once
        r_allow = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-probe",
                "agent_id": "probe-agent",
                "tool_name": "probe_allow",
                "parameters": {"amount": 250.0},
            },
            headers={"X-External-Token": "probe-secret-token-1234"},
        )
        assert r_allow.status_code == 200
        assert call_counts["allow"] == 1
        assert r_allow.json()["result"] == {"ok": True, "amount": 250.0}

    assert repo.get_by_request_id(r_block.json()["request_id"])[0].decision == "BLOCK"
    assert repo.get_by_request_id(r_appr.json()["request_id"])[0].decision == "REQUIRE_APPROVAL"
    assert repo.get_by_request_id(r_allow.json()["request_id"])[0].decision == "ALLOW"


def test_invalid_parameters_adapter_failure_secret_redaction_and_audit_failure(tmp_path):
    """Covers scenarios 14, 15, 20, 21."""
    app, repo, db_path, _, id_reg, adapter_reg = _setup_external_app(tmp_path)

    class BoomParams(BaseModel):
        model_config = {"extra": "forbid"}
        x: int = Field(..., gt=0)

    def _boom_handler(p: BoomParams):
        raise RuntimeError("INTERNAL_SECRET_PASSWORD_XYZ")

    adapter_reg.register(RegisteredToolAdapter("boom_tool", "Failing adapter", BoomParams, _boom_handler))
    allow_policies = (
        SecurityPolicy(
            policy_id="allow-boom-and-check",
            name="Allow boom and compliance",
            priority=100,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("boom_tool", "sandbox_compliance_check"),
            conditions=(),
            decision=PolicyDecision.ALLOW,
        ),
        SecurityPolicy(
            policy_id="block-lookup",
            name="Block lookup",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("sandbox_account_lookup",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        ),
    )
    _provision_connected_agent(
        id_reg,
        org_id="org-err",
        agent_id="err-agent",
        token="err-agent-secret-token",
        allowed_tools=("boom_tool", "sandbox_compliance_check", "sandbox_account_lookup"),
        policies=allow_policies,
    )

    with TestClient(app) as client:
        # Invalid parameters -> 422
        r_bad = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-err",
                "agent_id": "err-agent",
                "tool_name": "sandbox_compliance_check",
                "parameters": {"entity_name": "Acme", "amount": -5},
            },
            headers={"X-External-Token": "err-agent-secret-token"},
        )
        assert r_bad.status_code == 422

        # Secret redaction in context
        r_ok = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-err",
                "agent_id": "err-agent",
                "tool_name": "sandbox_compliance_check",
                "parameters": {"entity_name": "Trusted Co", "amount": 1000.0, "currency": "USD"},
                "context": {"api_key": "RAW_SENSITIVE_API_KEY_123", "trace_tag": "ok"},
            },
            headers={"X-External-Token": "err-agent-secret-token"},
        )
        assert r_ok.status_code == 200

        # Adapter error -> 500, no internal exception string or traceback leaked
        r_boom = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-err",
                "agent_id": "err-agent",
                "tool_name": "boom_tool",
                "parameters": {"x": 1},
            },
            headers={"X-External-Token": "err-agent-secret-token"},
        )
        assert r_boom.status_code == 500
        assert "INTERNAL_SECRET_PASSWORD_XYZ" not in r_boom.text
        assert "Traceback" not in r_boom.text

        # Audit failure on ALLOW -> returns 500 audit_error (never silently reports success)
        # Audit failure on BLOCK -> still returns 403 (never bypasses)
        with patch.object(repo, "record_event", side_effect=AuditStorageError("disk full")):
            r_allow_fail = client.post(
                "/api/v1/external/execute",
                json={
                    "organization_id": "org-err",
                    "agent_id": "err-agent",
                    "tool_name": "sandbox_compliance_check",
                    "parameters": {"entity_name": "Trusted Co", "amount": 500.0, "currency": "USD"},
                },
                headers={"X-External-Token": "err-agent-secret-token"},
            )
            assert r_allow_fail.status_code == 500
            assert r_allow_fail.json()["status"] == "audit_error"

            r_block_fail = client.post(
                "/api/v1/external/execute",
                json={
                    "organization_id": "org-err",
                    "agent_id": "err-agent",
                    "tool_name": "sandbox_account_lookup",
                    "parameters": {"account_id": "EXT-ACC-100"},
                },
                headers={"X-External-Token": "err-agent-secret-token"},
            )
            assert r_block_fail.status_code == 403

    raw_db = db_path.read_text(encoding="utf-8", errors="ignore")
    assert "RAW_SENSITIVE_API_KEY_123" not in raw_db
    assert "INTERNAL_SECRET_PASSWORD_XYZ" not in raw_db


def test_concurrent_external_request_isolation_and_dashboard_ecosystem_separation(tmp_path):
    """Covers scenarios 16, 17, 23 + Step 12 Ecosystem separation."""
    app, repo, _, _, id_reg, _ = _setup_external_app(tmp_path)

    # Org 1 allowed for sandbox_account_lookup; Org 2 allowed for sandbox_invoice_verify ONLY
    _provision_connected_agent(
        id_reg,
        org_id="org-one",
        agent_id="worker-1",
        token="org-one-token-1234",
        allowed_tools=("sandbox_account_lookup",),
        policies=(
            SecurityPolicy(
                policy_id="pol-one",
                name="Allow lookup for org-one",
                priority=100,
                enabled=True,
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_account_lookup",),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            ),
        ),
    )
    _provision_connected_agent(
        id_reg,
        org_id="org-two",
        agent_id="worker-2",
        token="org-two-token-5678",
        allowed_tools=("sandbox_invoice_verify",),
        policies=(
            SecurityPolicy(
                policy_id="pol-two",
                name="Allow invoice for org-two",
                priority=100,
                enabled=True,
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_invoice_verify",),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            ),
        ),
    )

    barrier = threading.Barrier(2, timeout=5.0)
    orig_execute = app.state.external_integration_service.execute_external_tool

    def _barrier_execute(*args, **kwargs):
        barrier.wait()
        return orig_execute(*args, **kwargs)

    with patch.object(
        app.state.external_integration_service,
        "execute_external_tool",
        side_effect=_barrier_execute,
    ):
        with TestClient(app) as client:
            with ThreadPoolExecutor(max_workers=2) as pool:
                f_one = pool.submit(
                    client.post,
                    "/api/v1/external/execute",
                    json={
                        "organization_id": "org-one",
                        "agent_id": "worker-1",
                        "tool_name": "sandbox_account_lookup",
                        "parameters": {"account_id": "EXT-ACC-100"},
                    },
                    headers={"X-External-Token": "org-one-token-1234"},
                )
                f_two = pool.submit(
                    client.post,
                    "/api/v1/external/execute",
                    json={
                        "organization_id": "org-two",
                        "agent_id": "worker-2",
                        "tool_name": "sandbox_invoice_verify",
                        "parameters": {
                            "invoice_id": "INV-1",
                            "vendor_name": "Sandbox Vendor",
                            "amount": 500.0,
                        },
                    },
                    headers={"X-External-Token": "org-two-token-5678"},
                )
                r_one = f_one.result(timeout=10.0)
                r_two = f_two.result(timeout=10.0)

            assert r_one.status_code == 200
            assert r_two.status_code == 200
            id1 = r_one.json()["request_id"]
            id2 = r_two.json()["request_id"]
            assert id1 != id2

            # Ecosystem overview segregation for Step 12 Dashboard
            ov_internal = client.get("/api/v1/ecosystem/overview").json()
            assert ov_internal["active_ecosystem"] == "internal"
            internal_ids = {a["agent_id"] for a in ov_internal["agents"]}
            assert internal_ids == {
                "coordinator-agent",
                "transaction-agent",
                "risk-agent",
                "investigation-agent",
                "report-agent",
            }
            assert "worker-1" not in internal_ids
            assert "worker-2" not in internal_ids

            ov_ext_one = client.get(
                "/api/v1/ecosystem/overview",
                params={"ecosystem": "external", "organization_id": "org-one"},
                headers={"X-AgentGuard-Admin-Key": "test-admin-key-123"},
            ).json()
            assert ov_ext_one["active_ecosystem"] == "external"
            assert ov_ext_one["connected"] is True
            assert [a["agent_id"] for a in ov_ext_one["agents"]] == ["worker-1"]
            assert "coordinator-agent" not in {a["agent_id"] for a in ov_ext_one["agents"]}

            # Revoke worker-1 -> org-one disappears from connected external view
            client.post(
                "/api/v1/external/agents/revoke",
                json={"organization_id": "org-one", "agent_id": "worker-1"},
                headers={"X-AgentGuard-Admin-Key": "test-admin-key-123"},
            )
            ov_revoked = client.get(
                "/api/v1/ecosystem/overview",
                params={"ecosystem": "external", "organization_id": "org-one"},
                headers={"X-AgentGuard-Admin-Key": "test-admin-key-123"},
            )
            assert ov_revoked.status_code == 404
            assert ov_revoked.json()["connected"] is False
            assert ov_revoked.json()["agents"] == []

    ev1 = repo.get_by_request_id(id1)
    ev2 = repo.get_by_request_id(id2)
    assert len(ev1) == 1 and ev1[0].metadata["organization_id"] == "org-one"
    assert len(ev2) == 1 and ev2[0].metadata["organization_id"] == "org-two"


def test_admin_key_enforced_when_configured_and_live_http_demo_succeeds(tmp_path):
    """Verifies optional admin key enforcement and runs the real HTTP uvicorn demo."""
    app, _, _, _, _, _ = _setup_external_app(tmp_path, admin_key="super-admin-key-777")
    with TestClient(app) as client:
        no_key = client.post(
            "/api/v1/external/organizations",
            json={"organization_id": "org-z", "name": "Org Z"},
        )
        assert no_key.status_code == 401

        ok_key = client.post(
            "/api/v1/external/organizations",
            json={"organization_id": "org-z", "name": "Org Z"},
            headers={"X-AgentGuard-Admin-Key": "super-admin-key-777"},
        )
        assert ok_key.status_code == 201

    # Run the real local HTTP uvicorn + httpx demonstration script
    demo_summary = run_live_http_demo(db_path=tmp_path / "live_demo.sqlite3")
    assert demo_summary["connect_status"] == 200
    assert demo_summary["execute_status"] == 200
    assert demo_summary["execute_body"]["decision"] == "ALLOW"
    assert demo_summary["approval_blocked_status"] == 403
    assert demo_summary["approval_blocked_body"]["decision"] == "REQUIRE_APPROVAL"
    assert demo_summary["persisted_audit_count"] == 3


def test_same_org_external_delegation_succeeds_and_cross_org_delegation_blocks(tmp_path):
    """External delegation uses DelegationEngine inside the same organization and blocks cross-org."""
    app, repo, _, _, id_reg, _ = _setup_external_app(tmp_path)
    allow_pol = SecurityPolicy(
        policy_id="allow-ext-del-lookup",
        name="Allow sandbox lookup",
        priority=100,
        enabled=True,
        target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
        target_resources=("sandbox_account_lookup",),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    id_reg.register_organization("org-del", "Delegation Org", policies=(allow_pol,))
    id_reg.register_organization("org-other", "Other Org")

    id_reg.register_agent(
        organization_id="org-del",
        agent_id="parent-ext",
        name="Parent External",
        allowed_tools=("sandbox_account_lookup",),
        permissions=(
            Permission(permission_id="p-del", scope=PermissionScope.AGENT_DELEGATE, resource="*"),
            Permission(permission_id="p-tool", scope=PermissionScope.TOOL_EXECUTE, resource="sandbox_account_lookup"),
        ),
        credential="parent-token-1234",
    )
    id_reg.connect_agent("org-del", "parent-ext", "parent-token-1234")

    id_reg.register_agent(
        organization_id="org-del",
        agent_id="child-ext",
        name="Child External",
        allowed_tools=("sandbox_account_lookup",),
        permissions=(
            Permission(permission_id="c-tool", scope=PermissionScope.TOOL_EXECUTE, resource="sandbox_account_lookup"),
        ),
        credential="child-token-1234",
    )
    id_reg.connect_agent("org-del", "child-ext", "child-token-1234")

    id_reg.register_agent(
        organization_id="org-other",
        agent_id="outsider-parent",
        name="Outsider Parent",
        allowed_tools=("sandbox_account_lookup",),
        permissions=(
            Permission(permission_id="o-del", scope=PermissionScope.AGENT_DELEGATE, resource="*"),
            Permission(permission_id="o-tool", scope=PermissionScope.TOOL_EXECUTE, resource="sandbox_account_lookup"),
        ),
        credential="outsider-token-1234",
    )
    id_reg.connect_agent("org-other", "outsider-parent", "outsider-token-1234")

    with TestClient(app) as client:
        ok_resp = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-del",
                "agent_id": "child-ext",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "delegated_from_agent_id": "parent-ext",
            },
            headers={"X-External-Token": "child-token-1234"},
        )
        assert ok_resp.status_code == 200
        assert ok_resp.json()["delegation_id"] is not None

        cross_resp = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-del",
                "agent_id": "child-ext",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "delegated_from_agent_id": "outsider-parent",
            },
            headers={"X-External-Token": "child-token-1234"},
        )
        assert cross_resp.status_code == 403

    req_ok_events = repo.get_by_request_id(ok_resp.json()["request_id"])
    assert any(e.event_type == "delegation" and e.decision == "ALLOW" for e in req_ok_events)
    assert any(e.event_type == "external_tool_execution" and e.decision == "ALLOW" for e in req_ok_events)


def test_hardening_admin_fail_closed_status_auth_self_delegation_and_recent_overview(tmp_path, monkeypatch):
    """Regression tests for Step 11 final audit hardening fixes."""
    monkeypatch.delenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", raising=False)

    # 1. Control-plane registration/revocation fail closed (403) when admin key is not configured
    app_no_admin, repo_no_admin, _, _, id_reg_no_admin, _ = _setup_external_app(
        tmp_path / "no_admin",
        admin_key=None,
    )
    _provision_connected_agent(
        id_reg_no_admin,
        org_id="org-sec",
        agent_id="sec-agent",
        token="sec-agent-token-1234",
        policies=(
            SecurityPolicy(
                policy_id="allow-sec-lookup",
                name="Allow lookup",
                priority=100,
                enabled=True,
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_account_lookup",),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            ),
        ),
    )

    with TestClient(app_no_admin) as client:
        r_reg_org = client.post(
            "/api/v1/external/organizations",
            json={"organization_id": "org-rogue", "name": "Rogue"},
        )
        assert r_reg_org.status_code == 403

        r_reg_agent = client.post(
            "/api/v1/external/agents/register",
            json={
                "organization_id": "org-sec",
                "agent_id": "rogue-agent",
                "name": "Rogue",
                "allowed_tools": ["sandbox_account_lookup"],
                "credential": "rogue-token-1234",
            },
        )
        assert r_reg_agent.status_code == 403

        r_rev = client.post(
            "/api/v1/external/agents/revoke",
            json={"organization_id": "org-sec", "agent_id": "sec-agent"},
        )
        assert r_rev.status_code == 403

        # 2. Status endpoint rejects unauthenticated / wrong-token requests and accepts valid token
        assert client.get("/api/v1/external/agents/org-sec/sec-agent/status").status_code == 401
        assert (
            client.get(
                "/api/v1/external/agents/org-sec/sec-agent/status",
                headers={"X-External-Token": "wrong-token"},
            ).status_code
            == 401
        )
        st_ok = client.get(
            "/api/v1/external/agents/org-sec/sec-agent/status",
            headers={"X-External-Token": "sec-agent-token-1234"},
        )
        assert st_ok.status_code == 200
        assert st_ok.json()["connected"] is True

        # 3. Self-delegation fails closed (403) via DelegationEngine instead of 500
        self_del = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-sec",
                "agent_id": "sec-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
                "delegated_from_agent_id": "sec-agent",
            },
            headers={"X-External-Token": "sec-agent-token-1234"},
        )
        assert self_del.status_code == 403

        # 4. Overview returns newest external audit events even after > 100 prior internal events
        from database.audit_models import AuditEvent

        repo_no_admin.record_events(
            [
                AuditEvent(
                    request_id=f"req-flood-{i}",
                    agent_id="transaction-agent",
                    event_type="tool_execution",
                    action="execute_tool",
                    tool_name="fetch_account_history",
                    decision="ALLOW",
                    status="allowed",
                    metadata={"ecosystem": "internal"},
                )
                for i in range(110)
            ]
        )
        exec_after_flood = client.post(
            "/api/v1/external/execute",
            json={
                "organization_id": "org-sec",
                "agent_id": "sec-agent",
                "tool_name": "sandbox_account_lookup",
                "parameters": {"account_id": "EXT-ACC-100"},
            },
            headers={"X-External-Token": "sec-agent-token-1234"},
        )
        assert exec_after_flood.status_code == 200
        latest_req_id = exec_after_flood.json()["request_id"]

        ov = client.get(
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": "external",
                "organization_id": "org-sec",
                "agent_id": "sec-agent",
            },
            headers={"X-External-Token": "sec-agent-token-1234"},
        )
        assert ov.status_code == 200
        assert any(
            ev["request_id"] == latest_req_id for ev in ov.json()["recent_audit_events"]
        )
