"""Tests for request ID uniqueness and sequential workflow delegation isolation."""

import uuid

from workflows.graph import build_workflow_graph
from tests.test_workflow_nodes import make_test_state, workflow_env  # noqa: F401


def test_unique_request_id_generated(workflow_env):
    """Each fresh workflow run generates a unique UUID request ID when placeholder/blank is supplied."""
    context = workflow_env["context"]
    runner = build_workflow_graph(context)

    # First run – placeholder request_id supplied; input state must remain unmutated
    state1 = make_test_state()
    state1["request_id"] = "unknown-request"
    final1 = runner.invoke(state1)

    req_id1 = final1.get("request_id")
    assert state1["request_id"] == "unknown-request"
    assert req_id1 is not None and req_id1 != "unknown-request"
    parsed1 = uuid.UUID(req_id1)
    assert str(parsed1) == req_id1

    # Second run – blank request_id supplied
    state2 = make_test_state()
    state2["request_id"] = "   "
    final2 = runner.invoke(state2)

    req_id2 = final2.get("request_id")
    assert req_id2 is not None and req_id2.strip() != ""
    parsed2 = uuid.UUID(req_id2)
    assert str(parsed2) == req_id2

    # Distinct request IDs and propagation into security events
    assert req_id1 != req_id2
    assert all(ev.get("request_id") == req_id1 for ev in final1.get("security_events", []))
    assert all(ev.get("request_id") == req_id2 for ev in final2.get("security_events", []))


def test_delegation_ids_are_unique_and_profiles_isolated(workflow_env):
    """Delegation IDs incorporate the request ID and child profiles do not accumulate across runs."""
    context = workflow_env["context"]
    perm_reg = workflow_env["perm_reg"]
    runner = build_workflow_graph(context)

    # Run A
    state_a = make_test_state()
    state_a["request_id"] = "unknown-request"
    final_a = runner.invoke(state_a)
    req_a = final_a["request_id"]
    deleg_ids_a = [
        ev.get("delegation_id")
        for ev in final_a.get("security_events", [])
        if ev.get("action") == "delegate" and ev.get("delegation_id")
    ]
    assert len(deleg_ids_a) == 3  # transaction, risk, investigation
    assert all(req_a in did for did in deleg_ids_a)

    profile_a = perm_reg.get("transaction-agent")
    assert any(p.resource == "fetch_account_history" for p in profile_a.permissions)

    # Run B
    state_b = make_test_state()
    state_b["request_id"] = "unknown-request"
    final_b = runner.invoke(state_b)
    req_b = final_b["request_id"]
    deleg_ids_b = [
        ev.get("delegation_id")
        for ev in final_b.get("security_events", [])
        if ev.get("action") == "delegate" and ev.get("delegation_id")
    ]
    assert len(deleg_ids_b) == 3
    assert all(req_b in did for did in deleg_ids_b)

    # Request IDs and delegation IDs must differ across runs
    assert req_a != req_b
    assert set(deleg_ids_a).isdisjoint(set(deleg_ids_b))

    # Child profile should contain only the expected permissions (overwritten, not accumulated)
    profile_b = perm_reg.get("transaction-agent")
    assert {p.resource for p in profile_b.permissions} == {"fetch_account_history", "check_velocity"}
    assert len(profile_b.permissions) == len(profile_a.permissions)
