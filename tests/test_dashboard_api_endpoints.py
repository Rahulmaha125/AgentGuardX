"""Regression tests for the Step 12 approved read-only API endpoints."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import Mock

from fastapi.testclient import TestClient

from api.app import create_app
from api.dependencies import get_llm
from database.audit_models import AuditEvent
from database.audit_repository import SQLiteAuditRepository
from external_integration.adapters import build_default_external_adapter_registry
from external_integration.registry import ExternalIdentityRegistry
from external_integration.service import ExternalIntegrationService
from security.enums import PermissionScope, PolicyDecision
from security.identity import Permission
from security.policy import SecurityPolicy


def _make_backend_app(tmp_path, *, admin_key: str | None = "admin-secret-step12"):
    db_path = tmp_path / "step12_read_api.sqlite3"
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
    mock_llm.invoke.return_value = Mock(content="ok")
    app.dependency_overrides[get_llm] = lambda: mock_llm
    return app, audit_repo, identity_reg


def test_list_external_adapters_returns_registered_schemas_only(tmp_path):
    app, _, _ = _make_backend_app(tmp_path)
    with TestClient(app) as client:
        resp = client.get("/api/v1/external/adapters")
    assert resp.status_code == 200
    items = resp.json()
    names = {item["tool_name"] for item in items}
    assert names == {
        "sandbox_account_lookup",
        "sandbox_compliance_check",
        "sandbox_invoice_verify",
    }
    for item in items:
        assert "input_schema" in item
        assert item["execution_status"] == "registered"


def test_list_external_organizations_and_agents_enforce_auth_and_org_isolation(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", raising=False)
    app_no_admin, audit_repo, id_reg = _make_backend_app(tmp_path / "no_admin", admin_key=None)
    id_reg.register_organization("org-1", "Org One")
    id_reg.register_agent(
        organization_id="org-1",
        agent_id="a-1",
        name="Agent One",
        allowed_tools=("sandbox_account_lookup",),
        permissions=(Permission(permission_id="p1", scope=PermissionScope.TOOL_EXECUTE, resource="sandbox_account_lookup"),),
        credential="org1-secret-token-123",
    )

    with TestClient(app_no_admin) as client:
        # Unconfigured admin key -> fail closed (403) on org listing, 401 on unauth agents listing
        assert client.get("/api/v1/external/organizations").status_code == 403
        assert client.get("/api/v1/external/agents").status_code == 401

        # Authenticated agent token can list ONLY its own org's agents (no credential_hash exposed)
        ok_self = client.get(
            "/api/v1/external/agents",
            params={"organization_id": "org-1", "agent_id": "a-1"},
            headers={"X-External-Token": "org1-secret-token-123"},
        )
        assert ok_self.status_code == 200
        assert len(ok_self.json()) == 1
        assert "credential_hash" not in ok_self.text
        assert "org1-secret-token-123" not in ok_self.text
        cross_org_overview = client.get(
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": "external",
                "organization_id": "org-2",
                "agent_id": "a-1",
            },
            headers={"X-External-Token": "org1-secret-token-123"},
        )
        assert cross_org_overview.status_code == 401
        cross_org_status = client.get(
            "/api/v1/external/agents/org-2/a-1/status",
            headers={"X-External-Token": "org1-secret-token-123"},
        )
        assert cross_org_status.status_code == 401

    denial_events = audit_repo.list_events(
        agent_id="a-1",
        limit=10,
        descending=True,
    )
    assert len(denial_events) == 2
    assert all(event.decision == PolicyDecision.BLOCK.value for event in denial_events)
    assert "org1-secret-token-123" not in str(denial_events)

    # Configured admin key -> wrong key fails 401, valid key succeeds 200
    app_admin, _, id_reg2 = _make_backend_app(tmp_path / "with_admin", admin_key="admin-key-xyz")
    id_reg2.register_organization("org-alpha", "Alpha")
    id_reg2.register_organization("org-beta", "Beta")
    id_reg2.register_agent(
        organization_id="org-alpha",
        agent_id="alpha-1",
        name="Alpha 1",
        allowed_tools=("sandbox_account_lookup",),
        credential="alpha-cred-1234",
    )
    id_reg2.connect_agent("org-alpha", "alpha-1", "alpha-cred-1234")

    with TestClient(app_admin) as client:
        assert client.get("/api/v1/external/organizations").status_code == 401
        orgs_ok = client.get(
            "/api/v1/external/organizations",
            headers={"X-AgentGuard-Admin-Key": "admin-key-xyz"},
        )
        assert orgs_ok.status_code == 200
        by_id = {o["organization_id"]: o for o in orgs_ok.json()}
        assert by_id["org-alpha"]["total_agents"] == 1
        assert by_id["org-alpha"]["active_agents"] == 1
        assert by_id["org-beta"]["total_agents"] == 0

        # Cross-org agent token spoof rejected
        assert (
            client.get(
                "/api/v1/external/agents",
                params={"organization_id": "org-beta", "agent_id": "alpha-1"},
                headers={"X-External-Token": "alpha-cred-1234"},
            ).status_code
            == 401
        )
        agents_admin = client.get(
            "/api/v1/external/agents",
            params={"organization_id": "org-alpha"},
            headers={"X-AgentGuard-Admin-Key": "admin-key-xyz"},
        )
        assert agents_admin.status_code == 200
        assert [a["agent_id"] for a in agents_admin.json()] == ["alpha-1"]
        assert "alpha-cred-1234" not in agents_admin.text


def test_registered_overview_validates_and_isolates_external_organizations(tmp_path):
    app, repo, identity_reg = _make_backend_app(tmp_path)
    identity_reg.register_organization("org-alpha", "Alpha")
    identity_reg.register_organization("org-beta", "Beta")
    identity_reg.register_agent(
        organization_id="org-alpha",
        agent_id="alpha-registered",
        name="Alpha Registered",
        credential="alpha-registered-token",
    )
    identity_reg.register_agent(
        organization_id="org-beta",
        agent_id="beta-registered",
        name="Beta Registered",
        credential="beta-registered-token",
    )
    repo.record_events(
        [
            AuditEvent(
                request_id="alpha-audit",
                agent_id="alpha-registered",
                event_type="external_tool_execution",
                status="allowed",
                decision="ALLOW",
                metadata={"ecosystem": "external", "organization_id": "org-alpha"},
            ),
            AuditEvent(
                request_id="beta-audit",
                agent_id="beta-registered",
                event_type="external_tool_execution",
                status="blocked",
                decision="BLOCK",
                metadata={"ecosystem": "external", "organization_id": "org-beta"},
            ),
        ]
    )
    admin_headers = {"X-AgentGuard-Admin-Key": "admin-secret-step12"}

    with TestClient(app) as client:
        unauthorized = client.get(
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": "external",
                "organization_id": "org-alpha",
                "include_registered": "true",
            },
        )
        assert unauthorized.status_code == 401

        with ThreadPoolExecutor(max_workers=2) as pool:
            alpha_future = pool.submit(
                client.get,
                "/api/v1/ecosystem/overview",
                params={
                    "ecosystem": "external",
                    "organization_id": "org-alpha",
                    "include_registered": "true",
                },
                headers=admin_headers,
            )
            beta_future = pool.submit(
                client.get,
                "/api/v1/ecosystem/overview",
                params={
                    "ecosystem": "external",
                    "organization_id": "org-beta",
                    "include_registered": "true",
                },
                headers=admin_headers,
            )
            alpha = alpha_future.result(timeout=10)
            beta = beta_future.result(timeout=10)

        assert alpha.status_code == beta.status_code == 200
        assert [agent["agent_id"] for agent in alpha.json()["agents"]] == [
            "alpha-registered"
        ]
        assert [agent["agent_id"] for agent in beta.json()["agents"]] == [
            "beta-registered"
        ]

        cross_organization = client.get(
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": "external",
                "organization_id": "org-beta",
                "agent_id": "alpha-registered",
                "include_registered": "true",
            },
            headers={"X-External-Token": "alpha-registered-token"},
        )
        assert cross_organization.status_code == 401

        with ThreadPoolExecutor(max_workers=2) as pool:
            alpha_audit_future = pool.submit(
                client.get,
                "/api/v1/audit/events",
                params={"ecosystem": "external", "organization_id": "org-alpha"},
                headers=admin_headers,
            )
            beta_audit_future = pool.submit(
                client.get,
                "/api/v1/audit/events",
                params={"ecosystem": "external", "organization_id": "org-beta"},
                headers=admin_headers,
            )
            alpha_audit = alpha_audit_future.result(timeout=10)
            beta_audit = beta_audit_future.result(timeout=10)
        assert "alpha-audit" in {
            event["request_id"] for event in alpha_audit.json()["events"]
        }
        assert all(
            event["metadata"].get("organization_id") == "org-alpha"
            for event in alpha_audit.json()["events"]
        )
        assert "beta-audit" in {
            event["request_id"] for event in beta_audit.json()["events"]
        }
        assert all(
            event["metadata"].get("organization_id") == "org-beta"
            for event in beta_audit.json()["events"]
        )

        invalid = client.get(
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": "external",
                "organization_id": "org-missing",
                "include_registered": "true",
            },
            headers=admin_headers,
        )
        assert invalid.status_code == 404

        identity_reg.deactivate_organization("org-alpha")
        inactive = client.get(
            "/api/v1/ecosystem/overview",
            params={
                "ecosystem": "external",
                "organization_id": "org-alpha",
                "include_registered": "true",
            },
            headers=admin_headers,
        )
        assert inactive.status_code == 403

        mismatched_context = client.get(
            "/api/v1/audit/events",
            params={"ecosystem": "internal", "organization_id": "org-alpha"},
            headers=admin_headers,
        )
        assert mismatched_context.status_code == 400

        internal_registered = client.get(
            "/api/v1/ecosystem/overview",
            params={"ecosystem": "internal", "include_registered": "true"},
            headers=admin_headers,
        )
        assert internal_registered.status_code == 400


def test_audit_events_pagination_filtering_and_metrics_calculation(tmp_path):
    app, repo, _ = _make_backend_app(tmp_path, admin_key="admin-audit-123")

    with TestClient(app) as client:
        # Denied reads are audited and never count as successful executions.
        no_auth = client.get("/api/v1/audit/events")
        assert no_auth.status_code == 401
        empty_resp = client.get(
            "/api/v1/audit/events",
            headers={"X-AgentGuard-Admin-Key": "admin-audit-123"},
        )
        assert empty_resp.status_code == 200
        assert empty_resp.json()["total_count"] == 1
        assert empty_resp.json()["metrics"]["blocked_count"] == 1
        assert empty_resp.json()["metrics"]["success_rate"] == 0.0

        # Invalid admin key rejected if header provided
        bad_admin = client.get(
            "/api/v1/audit/events",
            headers={"X-AgentGuard-Admin-Key": "wrong-key"},
        )
        assert bad_admin.status_code == 401

        # Seed deterministic internal and external events
        repo.record_events(
            [
                AuditEvent(
                    request_id="r-int-1",
                    agent_id="transaction-agent",
                    event_type="tool_execution",
                    action="execute_tool",
                    tool_name="fetch_account_history",
                    decision=PolicyDecision.ALLOW.value,
                    status="allowed",
                    metadata={"ecosystem": "internal"},
                    timestamp=datetime(2026, 12, 13, 10, 0, 1, tzinfo=timezone.utc),
                ),
                AuditEvent(
                    request_id="r-ext-a1",
                    agent_id="org-a-agent",
                    event_type="external_tool_execution",
                    action="execute_tool",
                    tool_name="sandbox_account_lookup",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    metadata={"ecosystem": "external", "organization_id": "org-a"},
                    timestamp=datetime(2026, 12, 13, 10, 0, 2, tzinfo=timezone.utc),
                ),
                AuditEvent(
                    request_id="r-ext-b1",
                    agent_id="org-b-agent",
                    event_type="external_tool_execution",
                    action="execute_tool",
                    tool_name="sandbox_invoice_verify",
                    decision=PolicyDecision.REQUIRE_APPROVAL.value,
                    status="approval_required",
                    metadata={"ecosystem": "external", "organization_id": "org-b"},
                    timestamp=datetime(2026, 12, 13, 10, 0, 3, tzinfo=timezone.utc),
                ),
            ]
        )

        # Two authorization denials are also retained in the audit history.
        admin_headers = {"X-AgentGuard-Admin-Key": "admin-audit-123"}
        all_resp = client.get(
            "/api/v1/audit/events",
            params={"limit": 2, "offset": 0},
            headers=admin_headers,
        )
        assert all_resp.status_code == 200
        body = all_resp.json()
        assert body["total_count"] == 5
        assert len(body["events"]) == 2
        assert body["metrics"]["allowed_count"] == 1
        assert body["metrics"]["blocked_count"] == 3
        assert body["metrics"]["approval_required_count"] == 1
        assert body["metrics"]["success_rate"] == 20.0

        # Pagination page 2
        page2 = client.get(
            "/api/v1/audit/events",
            params={"limit": 2, "offset": 2},
            headers=admin_headers,
        )
        assert len(page2.json()["events"]) == 2

        # Strict organization filter isolates org-a from org-b and internal
        org_a_only = client.get(
            "/api/v1/audit/events",
            params={"organization_id": "org-a"},
            headers=admin_headers,
        )
        assert org_a_only.status_code == 200
        assert org_a_only.json()["total_count"] == 1
        assert org_a_only.json()["events"][0]["agent_id"] == "org-a-agent"


def test_audit_event_scopes_exclude_system_and_unknown_events_from_metrics(tmp_path):
    app, repo, _ = _make_backend_app(tmp_path, admin_key="strict-audit-key")
    repo.record_events(
        [
            AuditEvent(
                request_id="internal-explicit",
                agent_id="transaction-agent",
                event_type="tool_execution",
                status="allowed",
                decision="ALLOW",
                metadata={"ecosystem": "internal"},
            ),
            AuditEvent(
                request_id="internal-legacy",
                agent_id="risk-agent",
                event_type="tool_execution",
                status="blocked",
                decision="BLOCK",
            ),
            AuditEvent(
                request_id="external-org-a",
                agent_id="org-a-agent",
                event_type="external_tool_execution",
                status="blocked",
                decision="BLOCK",
                metadata={"ecosystem": "external", "organization_id": "org-a"},
            ),
            AuditEvent(
                request_id="external-org-b",
                agent_id="org-b-agent",
                event_type="external_tool_execution",
                status="approval_required",
                decision="REQUIRE_APPROVAL",
                metadata={"ecosystem": "external", "organization_id": "org-b"},
            ),
            AuditEvent(
                request_id="system-event",
                agent_id="api-admin",
                event_type="admin_auth",
                status="blocked",
                decision="BLOCK",
                metadata={"ecosystem": "system", "path": "/api/v1/external/agents"},
            ),
            AuditEvent(
                request_id="unclassified-event",
                agent_id="unknown-agent",
                event_type="tool_execution",
                status="allowed",
                decision="ALLOW",
                metadata={"ecosystem": "unexpected"},
            ),
        ]
    )
    headers = {"X-AgentGuard-Admin-Key": "strict-audit-key"}

    with TestClient(app) as client:
        internal = client.get(
            "/api/v1/audit/events",
            params={"ecosystem": "internal"},
            headers=headers,
        )
        assert internal.status_code == 200
        internal_body = internal.json()
        assert {event["request_id"] for event in internal_body["events"]} == {
            "internal-explicit",
            "internal-legacy",
        }
        assert internal_body["total_count"] == 2
        assert internal_body["metrics"] == {
            "total_events": 2,
            "allowed_count": 1,
            "blocked_count": 1,
            "approval_required_count": 0,
            "error_count": 0,
            "security_alerts_count": 1,
            "success_rate": 50.0,
        }

        external_without_org = client.get(
            "/api/v1/audit/events",
            params={"ecosystem": "external"},
            headers=headers,
        )
        assert external_without_org.status_code == 400

        org_a = client.get(
            "/api/v1/audit/events",
            params={"ecosystem": "external", "organization_id": "org-a"},
            headers=headers,
        )
        assert org_a.status_code == 200
        org_a_body = org_a.json()
        assert [event["request_id"] for event in org_a_body["events"]] == ["external-org-a"]
        assert org_a_body["total_count"] == 1
        assert org_a_body["metrics"]["total_events"] == 1
        assert org_a_body["metrics"]["blocked_count"] == 1
        assert org_a_body["metrics"]["approval_required_count"] == 0
        assert org_a_body["metrics"]["security_alerts_count"] == 1

        org_b = client.get(
            "/api/v1/audit/events",
            params={"ecosystem": "external", "organization_id": "org-b"},
            headers=headers,
        )
        assert org_b.status_code == 200
        assert [event["request_id"] for event in org_b.json()["events"]] == ["external-org-b"]

        internal_overview = client.get(
            "/api/v1/ecosystem/overview",
            params={"ecosystem": "internal"},
            headers=headers,
        )
        assert internal_overview.status_code == 200
        overview_events = internal_overview.json()["recent_audit_events"]
        assert {event["request_id"] for event in overview_events} == {
            "internal-explicit",
            "internal-legacy",
        }


def test_audit_events_require_configured_admin_key(tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", raising=False)
    app, _, _ = _make_backend_app(tmp_path, admin_key=None)

    with TestClient(app) as client:
        response = client.get(
            "/api/v1/audit/events",
            headers={"X-AgentGuard-Admin-Key": "unconfigured-key"},
        )

    assert response.status_code == 403
    assert response.json()["status"] == "admin_disabled"
