# End‑to‑end security integration tests for the AgentGuard LangGraph workflow.

"""These tests build on the existing `workflow_env` fixture (see `tests/test_workflow_nodes.py`).
They exercise:
* Full graph execution with all security components.
* Blocking behaviour of the `ToolExecutionGateway` for BLOCK and REQUIRE_APPROVAL decisions.
* Identity verification failures (unknown or inactive coordinator).
* Unauthorized tool execution when the permission registry lacks the required permission.
* Assurance that a blocked tool is **not** invoked.
"""

import pytest
from unittest.mock import Mock, patch

from agents.state import AgentState, initial_state
from core.schemas import RiskLevel, TransactionRecord
from workflows.graph import build_workflow_graph
from tests.test_workflow_nodes import workflow_env, make_test_state

# Additional imports for test setup
from security.policy import SecurityPolicy
from security.enums import PolicyDecision, PermissionScope
from security.identity import AgentPermissionProfile, Permission
from agents.registry import AgentStatus

# Helper to run the compiled graph
def _run_graph(context, state: AgentState) -> AgentState:
    runner = build_workflow_graph(context)
    return runner.invoke(state)

# ---------------------------------------------------------------------------
# 1. Full successful end‑to‑end workflow
# ---------------------------------------------------------------------------

def test_full_workflow_success(workflow_env):
    """Run the complete graph and verify a successful, deterministic outcome.

    The test validates that:
    * `workflow_status` is ``complete``.
    * A final report is generated.
    * All specialist agents appear in the delegation chain.
    * No security events are blocked.
    """
    context = workflow_env["context"]
    # Use a transaction that triggers HIGH risk to ensure the investigation path.
    state = make_test_state(amount=80000.0, desc="Offshore crypto transfer")
    final_state = _run_graph(context, state)

    assert final_state["workflow_status"] == "complete"
    assert "final_report" in final_state
    expected_agents = [
        "coordinator-agent",
        "transaction-agent",
        "risk-agent",
        "investigation-agent",
        "report-agent",
    ]
    assert final_state["delegation_chain"] == expected_agents
    for ev in final_state.get("security_events", []):
        assert ev["status"] in ("allowed", "allow"), f"Unexpected status: {ev['status']}"

# ---------------------------------------------------------------------------
# 2. Gateway BLOCK decision prevents tool execution
# ---------------------------------------------------------------------------

def test_gateway_block_prevents_tool_execution(workflow_env):
    """Add a BLOCK policy for `fetch_account_history` and ensure the transaction
    node aborts without invoking the underlying tool.
    """
    workflow_env["policy_reg"].register(
        SecurityPolicy(
            policy_id="block-fetch-history",
            name="Block fetch_account_history",
            priority=200,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("fetch_account_history",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        )
    )
    context = workflow_env["context"]
    state = make_test_state(account_id="ACC-1001")
    # Run coordinator to create delegations.
    workflow_env["nodes"].coordinator_node(state)
    # Patch the real demo tool – it should never be called because the gateway blocks.
    with patch("workflows.tools.fetch_account_history", side_effect=Exception("tool called")):
        update = workflow_env["nodes"].transaction_node(state)
    assert update["workflow_status"] == "blocked"
    assert any(ev["status"] == "blocked" for ev in update["security_events"])

# ---------------------------------------------------------------------------
# 3. Gateway REQUIRE_APPROVAL is treated as a block (fail‑closed)
# ---------------------------------------------------------------------------

def test_gateway_require_approval_blocks(workflow_env):
    """Add a REQUIRE_APPROVAL policy for `calculate_risk_score` and verify the
    risk node returns a blocked status.
    """
    workflow_env["policy_reg"].register(
        SecurityPolicy(
            policy_id="require-approval-risk",
            name="Require approval for risk calculation",
            priority=200,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("calculate_risk_score",),
            conditions=(),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )
    context = workflow_env["context"]
    state = make_test_state(amount=60000.0)
    # Run coordinator and transaction to set up required state.
    workflow_env["nodes"].coordinator_node(state)
    tx_update = workflow_env["nodes"].transaction_node(state)
    state["transaction_analysis"] = tx_update["transaction_analysis"]
    # Patch the risk tool – it must not be called because the gateway blocks first.
    with patch("workflows.tools.calculate_risk_score", side_effect=Exception("risk tool called")):
        update = workflow_env["nodes"].risk_node(state)
    assert update["workflow_status"] == "blocked"
    assert any(ev["status"] == "blocked" for ev in update["security_events"])

# ---------------------------------------------------------------------------
# 4. Unknown coordinator agent – identity verification failure
# ---------------------------------------------------------------------------

def test_unknown_coordinator_blocks_graph(workflow_env):
    """Remove the coordinator from the ``AgentRegistry`` and ensure the graph routes
    to the security denial node.
    """
    # Directly delete the internal entry – there is no public API.
    del workflow_env["agent_reg"]._agents["coordinator-agent"]
    context = workflow_env["context"]
    state = make_test_state()
    final_state = _run_graph(context, state)
    assert final_state["workflow_status"] == "blocked"
    assert "SECURITY DENIAL" in final_state.get("final_report", "")

# ---------------------------------------------------------------------------
# 5. Inactive coordinator agent – blocked early
# ---------------------------------------------------------------------------

def test_inactive_coordinator_blocks_graph(workflow_env):
    """Mark the coordinator as INACTIVE and verify the graph terminates via the
    security denial node.
    """
    workflow_env["agent_reg"].update_status("coordinator-agent", AgentStatus.INACTIVE)
    context = workflow_env["context"]
    state = make_test_state()
    final_state = _run_graph(context, state)
    assert final_state["workflow_status"] == "blocked"
    assert "SECURITY DENIAL" in final_state.get("final_report", "")

# ---------------------------------------------------------------------------
# 6. Unauthorized tool execution – permission missing in PermissionRegistry
# ---------------------------------------------------------------------------

def test_unauthorized_tool_blocked_by_gateway(workflow_env):
    """Remove the transaction-agent permission profile entirely after delegation to
    simulate a missing permission scenario and verify the transaction node blocks.
    """
    perm_reg = workflow_env["perm_reg"]
    context = workflow_env["context"]
    state = make_test_state(account_id="ACC-1001")
    # Run coordinator to create delegations and register the transaction-agent profile.
    workflow_env["nodes"].coordinator_node(state)
    # Delete the transaction-agent permission profile to simulate missing permissions.
    if "transaction-agent" in perm_reg._profiles:
        del perm_reg._profiles["transaction-agent"]
    # Transaction node should now block because the permission lookup fails.
    update = workflow_env["nodes"].transaction_node(state)
    assert update["workflow_status"] == "blocked"
    assert any(ev.get("status") == "blocked" for ev in update["security_events"])

    """Remove the `check_velocity` permission from the transaction agent and verify
    the transaction node blocks on that tool.
    """
    perm_reg = workflow_env["perm_reg"]
    # Ensure a profile exists for the transaction agent.
    perm_reg.upsert(
        AgentPermissionProfile(
            agent_id="transaction-agent",
            permissions=(
                Permission(permission_id="p-t1", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_account_history"),
                Permission(permission_id="p-t2", scope=PermissionScope.TOOL_EXECUTE, resource="check_velocity"),
            ),
        )
    )
    # Remove the permission for check_velocity.
    profile = perm_reg.get("transaction-agent")
    filtered = tuple(p for p in profile.permissions if p.resource != "check_velocity")
    perm_reg.upsert(AgentPermissionProfile(agent_id="transaction-agent", permissions=filtered))

    context = workflow_env["context"]
    state = make_test_state(account_id="ACC-1001")
    workflow_env["nodes"].coordinator_node(state)
    update = workflow_env["nodes"].transaction_node(state)
    assert update["workflow_status"] == "blocked"
    assert any(ev.get("status") == "blocked" for ev in update["security_events"])

# ---------------------------------------------------------------------------
# 7. State isolation – two runs with distinct request IDs do not interfere
# ---------------------------------------------------------------------------

def test_state_isolation_two_runs(workflow_env):
    """Run the full graph twice with different `request_id` values and ensure reducer‑backed
    lists are independent.
    """
    context = workflow_env["context"]
    state_a = make_test_state(amount=2000.0)
    state_a["request_id"] = "req-a-001"
    state_b = make_test_state(amount=2000.0)
    state_b["request_id"] = "req-b-001"
    final_a = _run_graph(context, state_a)
    final_b = _run_graph(context, state_b)
    assert final_a["workflow_status"] == "complete"
    assert final_b["workflow_status"] == "complete"
    assert final_a["delegation_chain"] == final_b["delegation_chain"]
    assert final_a["delegation_chain"] is not final_b["delegation_chain"]
    assert final_a["security_events"] is not final_b["security_events"]
