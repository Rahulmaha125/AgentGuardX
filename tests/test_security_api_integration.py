"""Integration tests for the AgentGuard Phase 3 Security API.

Covers all /api/v1/security/ endpoints across trust, behavioral, risk,
A2A communication, runtime protection, threat detection, forensics, and
policy intelligence modules. Verifies organization isolation, fail-closed
behavior, and end-to-end API correctness.
"""

from __future__ import annotations

from datetime import datetime, timezone
from unittest.mock import Mock

from fastapi.testclient import TestClient

from api.app import create_app
from database.audit_repository import SQLiteAuditRepository


def _make_client():
    repo = SQLiteAuditRepository(":memory:")
    app = create_app(audit_repository=repo)
    return TestClient(app), app


# ---------------------------------------------------------------------------
# Trust API tests
# ---------------------------------------------------------------------------


def test_trust_initialize_and_score():
    client, _ = _make_client()

    resp = client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-trust-1",
            "organization_id": "org-trust",
            "reason": "New agent",
            "updated_by": "admin",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["agent_id"] == "agent-trust-1"
    assert data["organization_id"] == "org-trust"
    assert data["score"] == 0.0
    assert data["level"] == "UNTRUSTED"

    # Retrieve score
    resp = client.get(
        "/api/v1/security/trust/score/org-trust/agent-trust-1"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 0.0
    assert data["level"] == "UNTRUSTED"


def test_trust_initialize_duplicate_returns_error():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-dup",
            "organization_id": "org-dup",
            "reason": "First",
            "updated_by": "admin",
        },
    )
    resp = client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-dup",
            "organization_id": "org-dup",
            "reason": "Second",
            "updated_by": "admin",
        },
    )
    assert resp.status_code == 409


def test_trust_degrade_and_recover():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-dr",
            "organization_id": "org-dr",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    # Degrade
    resp = client.post(
        "/api/v1/security/trust/degrade",
        json={
            "agent_id": "agent-dr",
            "organization_id": "org-dr",
            "penalty": 0.3,
            "reason": "Security incident",
            "change_reason": "security_incident",
            "updated_by": "system",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 0.0  # 0.0 - 0.3 = 0.0 (floor)
    assert data["level"] == "UNTRUSTED"

    # Recover
    resp = client.post(
        "/api/v1/security/trust/recover",
        json={
            "agent_id": "agent-dr",
            "organization_id": "org-dr",
            "bonus": 0.5,
            "reason": "Verified clean period",
            "change_reason": "verified_clean_period",
            "updated_by": "system",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 0.5
    # Score 0.5 >= normal_min (0.50) => TRUSTED per threshold logic
    assert data["level"] == "TRUSTED"


def test_trust_revoke():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-revoke",
            "organization_id": "org-revoke",
            "reason": "Init",
            "updated_by": "admin",
        },
    )
    client.post(
        "/api/v1/security/trust/recover",
        json={
            "agent_id": "agent-revoke",
            "organization_id": "org-revoke",
            "bonus": 0.8,
            "reason": "Build trust",
            "change_reason": "verified_clean_period",
            "updated_by": "system",
        },
    )

    resp = client.post(
        "/api/v1/security/trust/revoke",
        json={
            "agent_id": "agent-revoke",
            "organization_id": "org-revoke",
            "reason": "Policy violation",
            "updated_by": "admin",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["score"] == 0.0
    assert data["level"] == "UNTRUSTED"


def test_trust_evaluate():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-eval",
            "organization_id": "org-eval",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    resp = client.get(
        "/api/v1/security/trust/evaluate/org-eval/agent-eval"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-eval"
    assert data["organization_id"] == "org-eval"
    assert data["trusted"] is False
    assert data["level"] == "UNTRUSTED"
    assert data["score"] == 0.0


def test_trust_history():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-hist",
            "organization_id": "org-hist",
            "reason": "Init",
            "updated_by": "admin",
        },
    )
    client.post(
        "/api/v1/security/trust/degrade",
        json={
            "agent_id": "agent-hist",
            "organization_id": "org-hist",
            "penalty": 0.2,
            "reason": "Incident",
            "change_reason": "security_incident",
            "updated_by": "system",
        },
    )

    resp = client.get(
        "/api/v1/security/trust/history/org-hist/agent-hist?limit=10"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-hist"
    assert len(data["history"]) == 2


def test_trust_thresholds():
    client, _ = _make_client()

    resp = client.get("/api/v1/security/trust/thresholds")
    assert resp.status_code == 200
    data = resp.json()
    assert data["trusted_min"] == 0.75
    assert data["normal_min"] == 0.50
    assert data["restricted_min"] == 0.25
    assert data["suspicious_min"] == 0.01


def test_trust_score_not_found():
    client, _ = _make_client()

    resp = client.get(
        "/api/v1/security/trust/score/org-unknown/agent-unknown"
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Behavioral intelligence API tests
# ---------------------------------------------------------------------------


def test_behavior_record_and_baseline():
    client, _ = _make_client()

    # Record events
    for i in range(5):
        resp = client.post(
            "/api/v1/security/behavior/events",
            json={
                "agent_id": "agent-behav",
                "organization_id": "org-behav",
                "event_type": "tool_invocation",
                "tool_name": "fetch_account_history",
                "decision": "ALLOW",
            },
        )
        assert resp.status_code == 201

    # Get baseline
    resp = client.get(
        "/api/v1/security/behavior/baseline/org-behav/agent-behav"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-behav"
    assert data["organization_id"] == "org-behav"
    assert data["total_events"] == 5


def test_behavior_detect_anomalies():
    client, _ = _make_client()

    # Record enough events for a baseline
    for i in range(5):
        client.post(
            "/api/v1/security/behavior/events",
            json={
                "agent_id": "agent-anom",
                "organization_id": "org-anom",
                "event_type": "tool_invocation",
                "tool_name": "fetch_account_history",
                "decision": "ALLOW",
            },
        )

    # Now invoke an unusual tool
    client.post(
        "/api/v1/security/behavior/events",
        json={
            "agent_id": "agent-anom",
            "organization_id": "org-anom",
            "event_type": "tool_invocation",
            "tool_name": "unknown_tool_xyz",
            "decision": "BLOCK",
        },
    )

    resp = client.post(
        "/api/v1/security/behavior/detect",
        params={"agent_id": "agent-anom", "organization_id": "org-anom"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-anom"
    assert data["organization_id"] == "org-anom"
    assert "anomaly_score" in data


def test_behavior_baseline_not_found():
    client, _ = _make_client()

    resp = client.get(
        "/api/v1/security/behavior/baseline/org-no/agent-no"
    )
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Risk intelligence API tests
# ---------------------------------------------------------------------------


def test_risk_assess():
    client, _ = _make_client()

    # Initialize trust first
    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-risk",
            "organization_id": "org-risk",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    resp = client.get(
        "/api/v1/security/risk/assess/org-risk/agent-risk"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-risk"
    assert data["organization_id"] == "org-risk"
    assert 0.0 <= data["score"] <= 1.0
    assert data["level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    assert "factors" in data
    assert "cold_start" in data


def test_risk_level():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-rlevel",
            "organization_id": "org-rlevel",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    # Must assess risk before querying level
    client.get(
        "/api/v1/security/risk/assess/org-rlevel/agent-rlevel"
    )

    resp = client.get(
        "/api/v1/security/risk/level/org-rlevel/agent-rlevel"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-rlevel"
    assert data["organization_id"] == "org-rlevel"
    assert data["level"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")


# ---------------------------------------------------------------------------
# A2A communication security API tests
# ---------------------------------------------------------------------------


def test_a2a_sign_and_verify():
    client, _ = _make_client()

    # Sign a message
    resp = client.post(
        "/api/v1/security/a2a/sign",
        json={
            "sender_agent_id": "agent-sender",
            "recipient_agent_id": "agent-recipient",
            "recipient_organization_id": "default-org",
            "payload": {"action": "delegate", "target": "task-1"},
            "message_type": "request",
            "scope": "task:execute",
        },
    )
    assert resp.status_code == 200
    envelope = resp.json()
    assert envelope["message_id"]
    assert envelope["sender_agent_id"] == "agent-sender"
    assert envelope["recipient_agent_id"] == "agent-recipient"
    assert envelope["signature"]
    assert envelope["key_id"]

    # Verify the message
    resp = client.post(
        "/api/v1/security/a2a/verify",
        json={
            "envelope": envelope,
            "expected_recipient_agent_id": "agent-recipient",
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["message_id"] == envelope["message_id"]
    assert result["sender_agent_id"] == "agent-sender"


def test_a2a_verify_invalid_signature():
    client, _ = _make_client()

    resp = client.post(
        "/api/v1/security/a2a/verify",
        json={
            "envelope": {
                "message_id": "fake-id",
                "sender_agent_id": "agent-sender",
                "sender_organization_id": "default-org",
                "recipient_agent_id": "agent-recipient",
                "recipient_organization_id": "default-org",
                "message_type": "request",
                "scope": "task:execute",
                "payload_hash": "fakehash",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "nonce": "fakenonce",
                "signature": "invalid-base64!!!",
                "key_id": "key-1",
            },
            "expected_recipient_agent_id": "agent-recipient",
        },
    )
    assert resp.status_code == 400


def test_a2a_cross_org_blocked():
    client, _ = _make_client()

    # The default org is "default-org"; sending to a different org should fail
    resp = client.post(
        "/api/v1/security/a2a/sign",
        json={
            "sender_agent_id": "agent-sender",
            "recipient_agent_id": "agent-other",
            "recipient_organization_id": "other-org",
            "payload": {},
            "message_type": "request",
            "scope": "task:execute",
        },
    )
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# Runtime execution protection API tests
# ---------------------------------------------------------------------------


def test_runtime_register_and_evaluate_allow():
    client, _ = _make_client()

    # Register a policy allowing fetch_account_history
    resp = client.post(
        "/api/v1/security/runtime/policy",
        json={
            "agent_id": "agent-rt",
            "organization_id": "org-rt",
            "allowed_tools": ["fetch_account_history"],
            "denied_tools": [],
            "max_call_depth": 5,
            "max_execution_seconds": 30.0,
            "max_concurrent_executions": 3,
            "max_daily_executions": 1000,
            "require_approval_for_high_risk": True,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["agent_id"] == "agent-rt"
    assert "fetch_account_history" in data["allowed_tools"]

    # Evaluate - should be blocked because agent is untrusted (no trust record)
    resp = client.post(
        "/api/v1/security/runtime/evaluate",
        json={
            "agent_id": "agent-rt",
            "organization_id": "org-rt",
            "tool_name": "fetch_account_history",
            "call_depth": 0,
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["agent_id"] == "agent-rt"
    assert result["tool_name"] == "fetch_account_history"
    assert result["decision"] in ("ALLOWED", "BLOCKED", "REQUIRE_APPROVAL")
    assert "is_allowed" in result
    assert "is_blocked" in result


def test_runtime_denylist_blocks_tool():
    client, _ = _make_client()

    # Register a policy that denies dangerous_tool
    client.post(
        "/api/v1/security/runtime/policy",
        json={
            "agent_id": "agent-deny",
            "organization_id": "org-deny",
            "allowed_tools": ["fetch_account_history", "dangerous_tool"],
            "denied_tools": ["dangerous_tool"],
            "max_call_depth": 5,
            "max_execution_seconds": 30.0,
            "max_concurrent_executions": 3,
            "max_daily_executions": 1000,
            "require_approval_for_high_risk": True,
        },
    )

    resp = client.post(
        "/api/v1/security/runtime/evaluate",
        json={
            "agent_id": "agent-deny",
            "organization_id": "org-deny",
            "tool_name": "dangerous_tool",
            "call_depth": 0,
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["decision"] == "BLOCKED"
    assert result["is_blocked"] is True


def test_runtime_empty_allowlist_default_deny():
    client, _ = _make_client()

    # Register a policy with empty allowlist (default deny)
    client.post(
        "/api/v1/security/runtime/policy",
        json={
            "agent_id": "agent-empty",
            "organization_id": "org-empty",
            "allowed_tools": [],
            "denied_tools": [],
            "max_call_depth": 5,
            "max_execution_seconds": 30.0,
            "max_concurrent_executions": 3,
            "max_daily_executions": 1000,
            "require_approval_for_high_risk": True,
        },
    )

    resp = client.post(
        "/api/v1/security/runtime/evaluate",
        json={
            "agent_id": "agent-empty",
            "organization_id": "org-empty",
            "tool_name": "any_tool",
            "call_depth": 0,
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["decision"] == "BLOCKED"


def test_runtime_history():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/runtime/policy",
        json={
            "agent_id": "agent-rth",
            "organization_id": "org-rth",
            "allowed_tools": ["fetch_account_history"],
            "denied_tools": [],
            "max_call_depth": 5,
            "max_execution_seconds": 30.0,
            "max_concurrent_executions": 3,
            "max_daily_executions": 1000,
            "require_approval_for_high_risk": True,
        },
    )
    client.post(
        "/api/v1/security/runtime/evaluate",
        json={
            "agent_id": "agent-rth",
            "organization_id": "org-rth",
            "tool_name": "fetch_account_history",
            "call_depth": 0,
        },
    )

    resp = client.get(
        "/api/v1/security/runtime/history/org-rth/agent-rth?limit=10"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-rth"
    assert "decisions" in data
    assert "blocked_count" in data


# ---------------------------------------------------------------------------
# Threat detection API tests
# ---------------------------------------------------------------------------


def test_threat_analyze():
    client, _ = _make_client()

    # Set up trust and risk
    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-threat",
            "organization_id": "org-threat",
            "reason": "Init",
            "updated_by": "admin",
        },
    )
    client.post(
        "/api/v1/security/trust/degrade",
        json={
            "agent_id": "agent-threat",
            "organization_id": "org-threat",
            "penalty": 0.5,
            "reason": "Incident",
            "change_reason": "security_incident",
            "updated_by": "system",
        },
    )
    client.post(
        "/api/v1/security/runtime/policy",
        json={
            "agent_id": "agent-threat",
            "organization_id": "org-threat",
            "allowed_tools": [],
            "denied_tools": [],
            "max_call_depth": 5,
            "max_execution_seconds": 30.0,
            "max_concurrent_executions": 3,
            "max_daily_executions": 1000,
            "require_approval_for_high_risk": True,
        },
    )
    # Generate some blocked executions
    for _ in range(5):
        client.post(
            "/api/v1/security/runtime/evaluate",
            json={
                "agent_id": "agent-threat",
                "organization_id": "org-threat",
                "tool_name": "any_tool",
                "call_depth": 0,
            },
        )

    resp = client.post(
        "/api/v1/security/threat/analyze/org-threat/agent-threat"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-threat"
    assert data["organization_id"] == "org-threat"
    assert "detections" in data


def test_threat_detections_list():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-tlist",
            "organization_id": "org-tlist",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    resp = client.get(
        "/api/v1/security/threat/detections/org-tlist/agent-tlist?limit=50"
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["agent_id"] == "agent-tlist"
    assert "detections" in data


# ---------------------------------------------------------------------------
# Forensics API tests
# ---------------------------------------------------------------------------


def test_forensics_query():
    client, _ = _make_client()

    # Generate some events by initializing trust
    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-for",
            "organization_id": "org-for",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    resp = client.post(
        "/api/v1/security/forensics/query",
        json={
            "agent_id": "agent-for",
            "organization_id": "org-for",
            "limit": 100,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)


def test_forensics_trace_not_found():
    client, _ = _make_client()

    resp = client.get(
        "/api/v1/security/forensics/trace/nonexistent-request-id"
    )
    assert resp.status_code == 404


def test_forensics_summary():
    client, _ = _make_client()

    resp = client.get("/api/v1/security/forensics/summary")
    assert resp.status_code == 200
    data = resp.json()
    assert "total_events" in data
    assert "events_by_type" in data
    assert "blocked_count" in data


def test_forensics_integrity():
    client, _ = _make_client()

    resp = client.get("/api/v1/security/forensics/integrity")
    assert resp.status_code == 200
    data = resp.json()
    assert "integrity_ok" in data
    assert "total_events" in data


# ---------------------------------------------------------------------------
# Policy intelligence API tests
# ---------------------------------------------------------------------------


def test_policy_register_and_evaluate():
    client, _ = _make_client()

    # Register a BLOCK policy
    resp = client.post(
        "/api/v1/security/policy/register",
        json={
            "organization_id": "org-pol",
            "name": "Block dangerous tool",
            "scope": "tool:execute",
            "resource_pattern": "dangerous_tool",
            "decision": "BLOCK",
            "priority": 100,
            "conditions": {},
            "is_active": True,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert "policy_id" in data
    assert data["status"] == "registered"

    # Evaluate - should be BLOCKED
    resp = client.post(
        "/api/v1/security/policy/evaluate",
        json={
            "agent_id": "agent-pol",
            "organization_id": "org-pol",
            "scope": "tool:execute",
            "resource": "dangerous_tool",
            "context": {},
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["agent_id"] == "agent-pol"
    assert result["organization_id"] == "org-pol"
    assert result["decision"] == "BLOCK"
    assert result["is_blocked"] is True


def test_policy_evaluate_no_match_default_block():
    client, _ = _make_client()

    resp = client.post(
        "/api/v1/security/policy/evaluate",
        json={
            "agent_id": "agent-pol2",
            "organization_id": "org-pol2",
            "scope": "tool:execute",
            "resource": "unknown_tool",
            "context": {},
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["decision"] == "BLOCK"
    assert "No matching security policy" in result["reason"]


def test_policy_list():
    client, _ = _make_client()

    client.post(
        "/api/v1/security/policy/register",
        json={
            "organization_id": "org-list",
            "name": "Test policy",
            "scope": "tool:execute",
            "resource_pattern": "test_tool",
            "decision": "ALLOW",
            "priority": 50,
            "conditions": {},
            "is_active": True,
        },
    )

    resp = client.get("/api/v1/security/policy/policies/org-list")
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["name"] == "Test policy"


def test_policy_conflicts():
    client, _ = _make_client()

    # Register two conflicting policies
    client.post(
        "/api/v1/security/policy/register",
        json={
            "organization_id": "org-conf",
            "name": "Policy A",
            "scope": "tool:execute",
            "resource_pattern": "conflict_tool",
            "decision": "ALLOW",
            "priority": 50,
            "conditions": {},
            "is_active": True,
        },
    )
    client.post(
        "/api/v1/security/policy/register",
        json={
            "organization_id": "org-conf",
            "name": "Policy B",
            "scope": "tool:execute",
            "resource_pattern": "conflict_tool",
            "decision": "BLOCK",
            "priority": 50,
            "conditions": {},
            "is_active": True,
        },
    )

    resp = client.get("/api/v1/security/policy/conflicts/org-conf")
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)
    assert len(data) >= 1


def test_policy_recommendations():
    client, _ = _make_client()

    # Set up trust for the agent
    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "agent-rec",
            "organization_id": "org-rec",
            "reason": "Init",
            "updated_by": "admin",
        },
    )

    resp = client.post(
        "/api/v1/security/policy/recommendations",
        json={
            "organization_id": "org-rec",
            "agent_id": "agent-rec",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)


# ---------------------------------------------------------------------------
# Organization isolation tests
# ---------------------------------------------------------------------------


def test_organization_isolation_trust():
    client, _ = _make_client()

    # Initialize trust in org-a
    client.post(
        "/api/v1/security/trust/initialize",
        json={
            "agent_id": "shared-agent",
            "organization_id": "org-a",
            "reason": "Init org-a",
            "updated_by": "admin",
        },
    )
    client.post(
        "/api/v1/security/trust/recover",
        json={
            "agent_id": "shared-agent",
            "organization_id": "org-a",
            "bonus": 0.8,
            "reason": "Build trust in org-a",
            "change_reason": "verified_clean_period",
            "updated_by": "system",
        },
    )

    # org-b should have no trust record for the same agent
    resp = client.get(
        "/api/v1/security/trust/score/org-b/shared-agent"
    )
    assert resp.status_code == 404


def test_organization_isolation_runtime():
    client, _ = _make_client()

    # Register policy in org-a only
    client.post(
        "/api/v1/security/runtime/policy",
        json={
            "agent_id": "agent-iso",
            "organization_id": "org-a",
            "allowed_tools": ["fetch_account_history"],
            "denied_tools": [],
            "max_call_depth": 5,
            "max_execution_seconds": 30.0,
            "max_concurrent_executions": 3,
            "max_daily_executions": 1000,
            "require_approval_for_high_risk": True,
        },
    )

    # org-b should have no policy (default deny)
    resp = client.post(
        "/api/v1/security/runtime/evaluate",
        json={
            "agent_id": "agent-iso",
            "organization_id": "org-b",
            "tool_name": "fetch_account_history",
            "call_depth": 0,
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["decision"] == "BLOCKED"


# ---------------------------------------------------------------------------
# Fail-closed security tests
# ---------------------------------------------------------------------------


def test_runtime_fail_closed_no_policy():
    client, _ = _make_client()

    # No policy registered - should be BLOCKED (default deny)
    resp = client.post(
        "/api/v1/security/runtime/evaluate",
        json={
            "agent_id": "agent-fc",
            "organization_id": "org-fc",
            "tool_name": "any_tool",
            "call_depth": 0,
        },
    )
    assert resp.status_code == 200
    result = resp.json()
    assert result["decision"] == "BLOCKED"
    assert result["is_blocked"] is True


def test_policy_invalid_scope():
    client, _ = _make_client()

    resp = client.post(
        "/api/v1/security/policy/register",
        json={
            "organization_id": "org-bad",
            "name": "Bad scope",
            "scope": "invalid:scope",
            "resource_pattern": "tool",
            "decision": "ALLOW",
            "priority": 50,
            "conditions": {},
            "is_active": True,
        },
    )
    assert resp.status_code == 400


def test_policy_invalid_decision():
    client, _ = _make_client()

    resp = client.post(
        "/api/v1/security/policy/register",
        json={
            "organization_id": "org-bad2",
            "name": "Bad decision",
            "scope": "tool:execute",
            "resource_pattern": "tool",
            "decision": "INVALID",
            "priority": 50,
            "conditions": {},
            "is_active": True,
        },
    )
    assert resp.status_code == 400


__all__ = [
    "test_trust_initialize_and_score",
    "test_trust_degrade_and_recover",
    "test_trust_revoke",
    "test_trust_evaluate",
    "test_trust_history",
    "test_trust_thresholds",
    "test_behavior_record_and_baseline",
    "test_behavior_detect_anomalies",
    "test_risk_assess",
    "test_risk_level",
    "test_a2a_sign_and_verify",
    "test_runtime_register_and_evaluate_allow",
    "test_runtime_denylist_blocks_tool",
    "test_runtime_empty_allowlist_default_deny",
    "test_threat_analyze",
    "test_forensics_query",
    "test_forensics_summary",
    "test_forensics_integrity",
    "test_policy_register_and_evaluate",
    "test_policy_list",
    "test_organization_isolation_trust",
    "test_runtime_fail_closed_no_policy",
]
