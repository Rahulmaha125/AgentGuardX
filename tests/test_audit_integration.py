"""Security audit and workflow/API integration tests for SQLite persistence (Step 10)."""

from __future__ import annotations

import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from api.app import create_app
from api.dependencies import build_default_security_baseline, get_llm
from database.audit_models import AuditEvent, AuditStorageError
from database.audit_repository import SQLiteAuditRepository
from security.delegation import DelegationEngine, DelegationRegistry, DelegationRequest
from security.engine import SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.gateway import ToolExecutionGateway
from security.identity import AgentPermissionProfile, Permission, PermissionRegistry
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy


def _demo_key_headers() -> dict[str, str]:
    """Return headers with the demo execution key for internal workflow tests."""
    key = os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY", "")
    if key:
        return {"X-AgentGuard-Demo-Key": key}
    return {}


def _build_gateway_env(audit_repo: SQLiteAuditRepository):
    agent_reg = AgentRegistry()
    perm_reg = PermissionRegistry()
    policy_reg = PolicyRegistry()
    agent_reg.register(
        AgentDefinition(
            agent_id="worker-1",
            name="Worker 1",
            role="worker",
            allowed_tools=["fetch_account_history", "calculate_risk_score"],
            status=AgentStatus.ACTIVE,
        )
    )
    perm_reg.register(
        AgentPermissionProfile(
            agent_id="worker-1",
            permissions=(
                Permission(permission_id="p1", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_account_history"),
                Permission(permission_id="p2", scope=PermissionScope.TOOL_EXECUTE, resource="calculate_risk_score"),
            ),
        )
    )
    engine = SecurityPolicyEngine(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_registry=policy_reg,
    )
    gateway = ToolExecutionGateway(
        engine=engine,
        audit_hook=lambda dec_out: audit_repo.record_event(AuditEvent.from_decision_output(dec_out)),
    )
    return agent_reg, perm_reg, policy_reg, engine, gateway


def _api_payload(tx_id: str = "tx-aud-001", amount: float = 2000.0, receiver: str = "ACC-2002", desc: str = "Standard payment") -> dict:
    return {
        "user_request": "Evaluate transaction for security compliance.",
        "transaction_data": {
            "transaction_id": tx_id,
            "amount": amount,
            "currency": "USD",
            "timestamp": datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc).isoformat(),
            "sender_account": "ACC-1001",
            "receiver_account": receiver,
            "description": desc,
        },
    }


def test_gateway_persists_allow_block_require_approval_and_unauthorized_attempts(tmp_path):
    db_path = tmp_path / "gw_audit.sqlite3"
    repo = SQLiteAuditRepository(db_path)
    _, _, policy_reg, _, gateway = _build_gateway_env(repo)

    policy_reg.register(
        SecurityPolicy(
            policy_id="allow-hist",
            name="Allow history",
            priority=100,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("fetch_account_history",),
            conditions=(),
            decision=PolicyDecision.ALLOW,
        )
    )
    policy_reg.register(
        SecurityPolicy(
            policy_id="req-appr-risk",
            name="Approval for risk",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("calculate_risk_score",),
            conditions=(),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )

    # 1. ALLOW executes tool once and persists ALLOW audit event (redacting sensitive context)
    allow_calls = 0

    def _allowed_tool(account_id: str) -> dict:
        nonlocal allow_calls
        allow_calls += 1
        return {"account_id": account_id}

    res = gateway.execute_tool(
        "req-allow-1",
        "worker-1",
        "fetch_account_history",
        {"account_id": "ACC-1001", "api_key": "secret-gw-key-999"},
        _allowed_tool,
        "ACC-1001",
    )
    assert res == {"account_id": "ACC-1001"}
    assert allow_calls == 1

    # 2. REQUIRE_APPROVAL never executes tool and persists REQUIRE_APPROVAL event
    appr_calls = 0

    def _appr_tool(*args, **kwargs):
        nonlocal appr_calls
        appr_calls += 1
        raise AssertionError("REQUIRE_APPROVAL tool must never run")

    with pytest.raises(AuthorizationBlockedError):
        gateway.execute_tool(
            "req-appr-1",
            "worker-1",
            "calculate_risk_score",
            {"amount": 75000.0, "password": "pw-secret"},
            _appr_tool,
        )
    assert appr_calls == 0

    # 3. BLOCK (unauthorized / unknown tool / missing profile) never executes tool and persists BLOCK with tool name
    unauth_calls = 0

    def _unauth_tool(*args, **kwargs):
        nonlocal unauth_calls
        unauth_calls += 1
        raise AssertionError("Unauthorized tool must never run")

    with pytest.raises(AuthorizationBlockedError):
        gateway.execute_tool(
            "req-unauth-1",
            "unknown-agent",
            "fetch_account_history",
            {"account_id": "ACC-1001"},
            _unauth_tool,
        )
    assert unauth_calls == 0

    # 4. Verify persisted records & no secret leaks
    allow_events = repo.get_by_request_id("req-allow-1")
    assert len(allow_events) == 1
    assert allow_events[0].decision == "ALLOW"
    assert allow_events[0].status == "allowed"
    assert allow_events[0].tool_name == "fetch_account_history"
    assert allow_events[0].agent_id == "worker-1"
    assert allow_events[0].metadata["context_snapshot"]["api_key"] == "[REDACTED]"

    appr_events = repo.get_by_request_id("req-appr-1")
    assert len(appr_events) == 1
    assert appr_events[0].decision == "REQUIRE_APPROVAL"
    assert appr_events[0].status == "approval_required"
    assert appr_events[0].tool_name == "calculate_risk_score"
    assert appr_events[0].metadata["context_snapshot"]["password"] == "[REDACTED]"

    unauth_events = repo.get_by_request_id("req-unauth-1")
    assert len(unauth_events) == 1
    assert unauth_events[0].decision == "BLOCK"
    assert unauth_events[0].status == "blocked"
    assert unauth_events[0].tool_name == "fetch_account_history"
    assert unauth_events[0].agent_id == "unknown-agent"

    raw_db = db_path.read_text(encoding="utf-8", errors="ignore")
    assert "secret-gw-key-999" not in raw_db
    assert "pw-secret" not in raw_db


def test_audit_storage_failure_never_creates_authorization_bypass(tmp_path):
    repo = SQLiteAuditRepository(tmp_path / "fail_audit.sqlite3")
    _, _, policy_reg, _, gateway = _build_gateway_env(repo)

    policy_reg.register(
        SecurityPolicy(
            policy_id="block-hist",
            name="Block history",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("fetch_account_history",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        )
    )
    policy_reg.register(
        SecurityPolicy(
            policy_id="appr-risk",
            name="Approve risk",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("calculate_risk_score",),
            conditions=(),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )

    tool_calls = 0

    def _forbidden(*args, **kwargs):
        nonlocal tool_calls
        tool_calls += 1
        raise AssertionError("Tool must never execute when blocked even if audit fails")

    with patch.object(repo, "record_event", side_effect=AuditStorageError("disk full")):
        with pytest.raises(AuthorizationBlockedError) as block_exc:
            gateway.execute_tool("req-b", "worker-1", "fetch_account_history", {}, _forbidden)
        assert block_exc.value.decision_output.decision == PolicyDecision.BLOCK

        with pytest.raises(AuthorizationBlockedError) as appr_exc:
            gateway.execute_tool("req-r", "worker-1", "calculate_risk_score", {}, _forbidden)
        assert appr_exc.value.decision_output.decision == PolicyDecision.REQUIRE_APPROVAL

    assert tool_calls == 0


def test_api_audit_failure_on_allow_does_not_silently_report_success(tmp_path):
    repo = SQLiteAuditRepository(tmp_path / "api_fail_audit.sqlite3")
    app = create_app(audit_repository=repo)
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="ok")
    app.dependency_overrides[get_llm] = lambda: mock_llm

    with TestClient(app) as client:
        with patch.object(repo, "record_event", side_effect=AuditStorageError("simulated disk error secret_path_hidden")):
            resp = client.post("/api/v1/workflows/run", json=_api_payload(), headers=_demo_key_headers())

    assert resp.status_code == 500
    assert resp.json()["status"] == "audit_error"
    assert "secret_path_hidden" not in resp.text


def test_workflow_persists_non_duplicate_delegation_and_tool_events(tmp_path):
    db_path = tmp_path / "workflow_audit.sqlite3"
    repo = SQLiteAuditRepository(db_path)
    app = create_app(audit_repository=repo)
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="Mocked LLM summary")
    app.dependency_overrides[get_llm] = lambda: mock_llm

    with TestClient(app) as client:
        # HIGH risk triggers investigation node too -> 3 delegations + 4 tool executions = 7 events
        resp = client.post(
            "/api/v1/workflows/run",
            json=_api_payload(tx_id="tx-high", amount=80000.0, receiver="ACC-2002", desc="Standard payment"),
            headers=_demo_key_headers(),
        )

    assert resp.status_code == 200
    request_id = resp.json()["request_id"]
    uuid.UUID(request_id)

    events = repo.get_by_request_id(request_id)
    assert len(events) == 7

    delegation_events = [e for e in events if e.event_type == "delegation"]
    tool_events = [e for e in events if e.event_type == "tool_execution"]
    assert len(delegation_events) == 3
    assert len(tool_events) == 4
    assert {e.child_agent_id for e in delegation_events} == {
        "transaction-agent",
        "risk-agent",
        "investigation-agent",
    }
    assert all(e.delegation_id and request_id in e.delegation_id for e in delegation_events)
    assert [e.tool_name for e in tool_events] == [
        "fetch_account_history",
        "check_velocity",
        "calculate_risk_score",
        "query_sanctions_list",
    ]
    assert all(e.decision == "ALLOW" for e in events)
    assert all(e.metadata.get("ecosystem") == "internal" for e in events)
    assert all(e.metadata.get("synthetic_demo") is True for e in events)


def test_failed_and_blocked_workflows_record_safe_audit_events(tmp_path):
    db_path = tmp_path / "blocked_workflow_audit.sqlite3"
    repo = SQLiteAuditRepository(db_path)
    baseline = build_default_security_baseline()
    baseline.policy_registry.register(
        SecurityPolicy(
            policy_id="appr-high-risk",
            name="Require approval above 50k",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("calculate_risk_score",),
            conditions=(PolicyCondition(field_path="amount", operator="gte", value=50000.0),),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )
    app = create_app(baseline=baseline, audit_repository=repo)
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="ok")
    app.dependency_overrides[get_llm] = lambda: mock_llm

    with TestClient(app) as client:
        # 1. Blocked by REQUIRE_APPROVAL at risk_node
        r_appr = client.post("/api/v1/workflows/run", json=_api_payload(tx_id="tx-appr", amount=60000.0), headers=_demo_key_headers())
        assert r_appr.status_code == 403
        req_appr = r_appr.json()["request_id"]

        # 2. Unexpected internal error
        with patch("api.routes.build_workflow_graph", side_effect=RuntimeError("INTERNAL_SECRET_999")):
            r_err = client.post("/api/v1/workflows/run", json=_api_payload(tx_id="tx-err", amount=2000.0), headers=_demo_key_headers())
        assert r_err.status_code == 500
        req_err = r_err.json()["request_id"]

    appr_events = repo.get_by_request_id(req_appr)
    assert any(
        e.event_type == "tool_execution"
        and e.tool_name == "calculate_risk_score"
        and e.decision == "REQUIRE_APPROVAL"
        and e.status == "approval_required"
        for e in appr_events
    )

    err_events = repo.get_by_request_id(req_err)
    assert len(err_events) == 1
    assert err_events[0].event_type == "workflow_error"
    assert err_events[0].status == "error"
    assert "INTERNAL_SECRET_999" not in db_path.read_text(encoding="utf-8", errors="ignore")


def test_concurrent_workflows_keep_isolated_persistent_audit_histories(tmp_path):
    repo = SQLiteAuditRepository(tmp_path / "concurrent_audit.sqlite3")
    app = create_app(audit_repository=repo)
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="ok")
    app.dependency_overrides[get_llm] = lambda: mock_llm

    from workflows.nodes import WorkflowNodes

    barrier = threading.Barrier(2, timeout=5.0)
    orig_coord = WorkflowNodes.coordinator_node

    def _synced_coord(self, state):
        res = orig_coord(self, state)
        barrier.wait()
        return res

    with patch.object(WorkflowNodes, "coordinator_node", _synced_coord):
        with TestClient(app) as client:
            with ThreadPoolExecutor(max_workers=2) as pool:
                f1 = pool.submit(
                    client.post,
                    "/api/v1/workflows/run",
                    json=_api_payload(tx_id="tx-conc-1", amount=2000.0),
                    headers=_demo_key_headers(),
                )
                f2 = pool.submit(
                    client.post,
                    "/api/v1/workflows/run",
                    json=_api_payload(tx_id="tx-conc-2", amount=80000.0, receiver="ACC-2002", desc="Standard payment"),
                    headers=_demo_key_headers(),
                )
                r1 = f1.result(timeout=10.0)
                r2 = f2.result(timeout=10.0)

    assert r1.status_code == 200
    assert r2.status_code == 200
    id1 = r1.json()["request_id"]
    id2 = r2.json()["request_id"]
    assert id1 != id2

    ev1 = repo.get_by_request_id(id1)
    ev2 = repo.get_by_request_id(id2)
    # Request 1 is LOW risk (skips investigation -> 3 delegations + 3 tools = 6 events)
    # Request 2 is HIGH risk (includes investigation -> 3 delegations + 4 tools = 7 events)
    assert len(ev1) == 6
    assert len(ev2) == 7
    assert all(e.request_id == id1 for e in ev1)
    assert all(e.request_id == id2 for e in ev2)
    assert {e.event_id for e in ev1}.isdisjoint({e.event_id for e in ev2})
