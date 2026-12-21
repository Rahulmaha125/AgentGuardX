"""FastAPI Core API tests for AgentGuard (Step 8)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from api.app import create_app
from api.dependencies import build_default_security_baseline, get_llm
from database.audit_repository import SQLiteAuditRepository
from security.enums import PermissionScope, PolicyDecision
from security.policy import PolicyCondition, SecurityPolicy


def _valid_payload(
    *,
    tx_id: str = "tx-api-001",
    amount: float = 12000.0,
    account_id: str = "ACC-1001",
    receiver: str = "ACC-2002",
    description: str = "Standard payment",
) -> dict:
    return {
        "user_request": "Evaluate this transaction for security and compliance risks.",
        "transaction_data": {
            "transaction_id": tx_id,
            "amount": amount,
            "currency": "USD",
            "timestamp": datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc).isoformat(),
            "sender_account": account_id,
            "receiver_account": receiver,
            "description": description,
        },
    }


def _make_test_client(baseline=None, mock_llm=None):
    audit_repo = SQLiteAuditRepository(":memory:")
    app = create_app(baseline=baseline, audit_repository=audit_repo)
    llm = mock_llm if mock_llm is not None else Mock()
    if not hasattr(llm.invoke, "return_value") or isinstance(llm.invoke.return_value, Mock):
        llm.invoke.return_value = Mock(content='{"summary": "mocked llm analysis"}')
    app.dependency_overrides[get_llm] = lambda: llm
    return TestClient(app), app, llm


def _demo_key_headers() -> dict[str, str]:
    """Return headers with the demo execution key for internal workflow tests."""
    import os
    key = os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY", "")
    if key:
        return {"X-AgentGuard-Demo-Key": key}
    return {}


def test_health_endpoint_ok_without_secrets():
    client, _, _ = _make_test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert "api_key" not in str(body).lower()
    assert "groq" not in str(body).lower()


def test_valid_workflow_request_executes_graph_and_uses_mock_llm():
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="Mocked LLM transaction summary")
    client, _, _ = _make_test_client(mock_llm=mock_llm)

    with patch("api.routes.build_workflow_graph", wraps=__import__("workflows.graph", fromlist=["build_workflow_graph"]).build_workflow_graph) as graph_spy:
        resp = client.post("/api/v1/workflows/run", json=_valid_payload(amount=80000.0), headers=_demo_key_headers())

    assert resp.status_code == 200
    graph_spy.assert_called_once()
    assert mock_llm.invoke.called

    data = resp.json()
    parsed = uuid.UUID(data["request_id"])
    assert str(parsed) == data["request_id"]
    assert data["workflow_status"] == "complete"
    assert data["approval_required"] is False
    assert data["delegation_chain"] == [
        "coordinator-agent",
        "transaction-agent",
        "risk-agent",
        "investigation-agent",
        "report-agent",
    ]
    assert data["risk_assessment"]["risk_level"] == "high"
    assert data["risk_assessment"]["risk_score"] >= 0.70
    assert len(data["investigation_findings"]) == 1
    assert data["investigation_findings"][0]["severity"] == "info"
    assert "# AGENTGUARD WORKFLOW INVESTIGATION REPORT" in data["final_report"]
    assert "SYNTHETIC DEMO" in data["final_report"]
    assert data["synthetic_demo"] is True


def test_get_llm_uses_get_groq_chat_without_live_network():
    from api.dependencies import get_llm as real_get_llm

    fake_chat = Mock()
    with patch("api.dependencies.get_groq_chat", return_value=fake_chat) as groq_spy:
        result = real_get_llm()
    groq_spy.assert_called_once()
    assert result is fake_chat


def test_internal_demo_execution_requires_machine_key_in_production(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_ENVIRONMENT", "production")
    monkeypatch.delenv("AGENTGUARD_DEMO_EXECUTION_KEY", raising=False)
    client, _, _ = _make_test_client()

    missing_key = client.post("/api/v1/workflows/run", json=_valid_payload(amount=2000.0))
    assert missing_key.status_code == 403
    assert missing_key.json()["status"] == "demo_execution_disabled"

    configured_key = "phase-b-demo-machine-key-with-at-least-32-chars"
    monkeypatch.setenv("AGENTGUARD_DEMO_EXECUTION_KEY", configured_key)
    invalid_key = client.post(
        "/api/v1/workflows/run",
        json=_valid_payload(amount=2000.0),
        headers={"X-AgentGuard-Demo-Key": "wrong-key"},
    )
    assert invalid_key.status_code == 401
    assert invalid_key.json()["status"] == "unauthorized"

    valid_key = client.post(
        "/api/v1/workflows/run",
        json=_valid_payload(amount=2000.0),
        headers={"X-AgentGuard-Demo-Key": configured_key},
    )
    assert valid_key.status_code == 200
    assert valid_key.json()["synthetic_demo"] is True


def test_invalid_workflow_request_rejected_422():
    client, _, _ = _make_test_client()

    # Negative amount
    bad_amount = _valid_payload(amount=-50.0)
    assert client.post("/api/v1/workflows/run", json=bad_amount).status_code == 422

    # Invalid currency
    bad_currency = _valid_payload()
    bad_currency["transaction_data"]["currency"] = "usd"
    assert client.post("/api/v1/workflows/run", json=bad_currency).status_code == 422

    # Blank user_request
    bad_user_req = _valid_payload()
    bad_user_req["user_request"] = "   "
    assert client.post("/api/v1/workflows/run", json=bad_user_req).status_code == 422

    # Unexpected extra field
    extra_field = _valid_payload()
    extra_field["bypass_security"] = True
    assert client.post("/api/v1/workflows/run", json=extra_field).status_code == 422


def test_separate_requests_receive_distinct_uuid_request_ids():
    client, _, _ = _make_test_client()
    r1 = client.post("/api/v1/workflows/run", json=_valid_payload(amount=2000.0, receiver="ACC-2002", description="Standard payment"), headers=_demo_key_headers())
    r2 = client.post("/api/v1/workflows/run", json=_valid_payload(amount=2000.0, receiver="ACC-2002", description="Standard payment"), headers=_demo_key_headers())

    assert r1.status_code == 200
    assert r2.status_code == 200
    id1 = r1.json()["request_id"]
    id2 = r2.json()["request_id"]
    uuid.UUID(id1)
    uuid.UUID(id2)
    assert id1 != id2


def test_security_block_returns_403_and_never_executes_tool():
    baseline = build_default_security_baseline()
    baseline.policy_registry.register(
        SecurityPolicy(
            policy_id="block-history-api",
            name="Block account history lookup",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("fetch_account_history",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        )
    )
    client, _, _ = _make_test_client(baseline=baseline)

    tool_calls = 0

    def _forbidden_tool(*args, **kwargs):
        nonlocal tool_calls
        tool_calls += 1
        raise AssertionError("Blocked tool must never execute")

    with patch("workflows.nodes.fetch_account_history", side_effect=_forbidden_tool):
        resp = client.post("/api/v1/workflows/run", json=_valid_payload(), headers=_demo_key_headers())

    assert resp.status_code == 403
    assert tool_calls == 0
    body = resp.json()
    uuid.UUID(body["request_id"])
    assert body["workflow_status"] == "blocked"
    assert body["approval_required"] is False
    assert "permissions" not in str(body).lower()


def test_require_approval_returns_403_with_approval_required_and_no_tool_execution():
    baseline = build_default_security_baseline()
    baseline.policy_registry.register(
        SecurityPolicy(
            policy_id="require-approval-risk-api",
            name="Require approval for high-value risk scoring",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("calculate_risk_score",),
            conditions=(PolicyCondition(field_path="amount", operator="gte", value=50000.0),),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )
    client, _, _ = _make_test_client(baseline=baseline)

    risk_calls = 0

    def _forbidden_risk_tool(*args, **kwargs):
        nonlocal risk_calls
        risk_calls += 1
        raise AssertionError("REQUIRE_APPROVAL tool must never execute")

    with patch("workflows.nodes.calculate_risk_score", side_effect=_forbidden_risk_tool):
        resp = client.post("/api/v1/workflows/run", json=_valid_payload(amount=75000.0), headers=_demo_key_headers())

    assert resp.status_code == 403
    assert risk_calls == 0
    body = resp.json()
    uuid.UUID(body["request_id"])
    assert body["workflow_status"] == "approval_required"
    assert body["approval_required"] is True
    assert "approval" in body["detail"].lower()
    assert "ticket" not in body["detail"].lower()


def test_unexpected_exception_returns_safe_500_without_secrets_or_traceback():
    client, _, _ = _make_test_client()
    secret_marker = "SECRET_GROQ_KEY_DO_NOT_LEAK_9988"

    with patch("api.routes.build_workflow_graph", side_effect=RuntimeError(f"boom {secret_marker}")):
        resp = client.post("/api/v1/workflows/run", json=_valid_payload(), headers=_demo_key_headers())

    assert resp.status_code == 500
    text = resp.text
    assert secret_marker not in text
    assert "Traceback" not in text
    assert "RuntimeError" not in text
    body = resp.json()
    uuid.UUID(body["request_id"])
    assert body["status"] == "internal_error"
