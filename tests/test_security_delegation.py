"""Comprehensive tests for AgentGuard Secure Delegation Control (Step 6).

Covers all 22 required scenarios and edge cases:
1. Valid delegation
2. Unknown parent agent
3. Unknown child agent
4. Inactive parent
5. Inactive child
6. Missing AGENT_DELEGATE permission
7. Permission escalation attempt
8. Resource expansion attempt
9. Tool expansion attempt
10. Scope expansion attempt
11. Constraint weakening attempt
12. Wildcard escalation attempt
13. Nested delegation attenuation
14. Original user scope preservation
15. Circular delegation
16. Maximum delegation depth
17. Duplicate delegation ID
18. Missing delegation record
19. Tampered delegation chain
20. Registry mutation isolation
21. Immutable delegation records
22. Invalid input and fail-closed behavior
+ Additional edge cases
"""

import copy
import uuid
from datetime import datetime, timezone
import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.policy import (
    PolicyCondition,
    PolicyRegistry,
    SecurityPolicy,
)
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.delegation import (
    MAX_GLOBAL_DELEGATION_DEPTH,
    DelegatedPermissionProfile,
    DelegationChain,
    DelegationDecision,
    DelegationEngine,
    DelegationRecord,
    DelegationRegistry,
    DelegationRequest,
)


# ---------------------------------------------------------------------------
# Helpers & Fixtures
# ---------------------------------------------------------------------------

def make_permission(
    permission_id: str,
    scope: PermissionScope = PermissionScope.TOOL_EXECUTE,
    resource: str = "ls",
    constraints: dict | None = None,
) -> Permission:
    return Permission(
        permission_id=permission_id,
        scope=scope,
        resource=resource,
        constraints=constraints or {},
    )


def make_agent(
    agent_id: str,
    active: bool = True,
    allowed_tools: list[str] | None = None,
) -> AgentDefinition:
    return AgentDefinition(
        agent_id=agent_id,
        name=f"Agent {agent_id}",
        role="worker",
        capabilities=["execution"],
        allowed_tools=allowed_tools if allowed_tools is not None else ["*"],
        status=AgentStatus.ACTIVE if active else AgentStatus.INACTIVE,
    )


@pytest.fixture(scope="function")
def env():
    """Create fresh, isolated registries and engine for each test."""
    agent_reg = AgentRegistry()
    perm_reg = PermissionRegistry()
    policy_reg = PolicyRegistry()
    sec_engine = SecurityPolicyEngine(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_registry=policy_reg,
    )
    delegation_reg = DelegationRegistry()
    delegation_engine = DelegationEngine(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_engine=sec_engine,
        delegation_registry=delegation_reg,
    )
    return {
        "agent_registry": agent_reg,
        "permission_registry": perm_reg,
        "policy_registry": policy_reg,
        "security_engine": sec_engine,
        "delegation_registry": delegation_reg,
        "delegation_engine": delegation_engine,
    }


def register_agent_with_perms(
    env: dict,
    agent_id: str,
    active: bool = True,
    allowed_tools: list[str] | None = None,
    permissions: list[Permission] | None = None,
) -> None:
    agent = make_agent(agent_id=agent_id, active=active, allowed_tools=allowed_tools)
    env["agent_registry"].register(agent)
    if permissions is not None:
        profile = AgentPermissionProfile(
            agent_id=agent_id,
            permissions=tuple(permissions),
        )
        env["permission_registry"].register(profile)


# ---------------------------------------------------------------------------
# Test Cases 1 - 22
# ---------------------------------------------------------------------------

def test_1_valid_delegation(env):
    """Scenario 1: Valid delegation from active parent with AGENT_DELEGATE to active child."""
    parent_perms = [
        make_permission("p_delegate", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "query_db", {"max_rows": 100}),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req = DelegationRequest(
        delegation_id="del-1",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[
            make_permission("p_child_tool", PermissionScope.TOOL_EXECUTE, "query_db", {"max_rows": 50})
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is True
    assert decision.decision == PolicyDecision.ALLOW
    assert "successfully" in decision.reason.lower()
    assert decision.record is not None
    assert decision.record.delegation_id == "del-1"
    assert decision.record.depth == 1

    # Verify record in registry
    stored = env["delegation_registry"].get_by_id("del-1")
    assert stored is not None
    assert len(stored.effective_permissions) == 1
    assert stored.effective_permissions[0].resource == "query_db"
    assert stored.effective_permissions[0].constraints["max_rows"] == 50


def test_2_unknown_parent_agent(env):
    """Scenario 2: Delegation attempt from an unregistered parent agent fails closed."""
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req = DelegationRequest(
        delegation_id="del-unknown-p",
        parent_agent_id="unknown-parent",
        child_agent_id="child-1",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "unknown parent" in decision.reason.lower()
    assert decision.record is None
    assert decision.parent_agent_id == "unknown-parent"


def test_3_unknown_child_agent(env):
    """Scenario 3: Delegation attempt to an unregistered child agent fails closed."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)

    req = DelegationRequest(
        delegation_id="del-unknown-c",
        parent_agent_id="parent-1",
        child_agent_id="unknown-child",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "unknown child" in decision.reason.lower()
    assert decision.record is None


def test_4_inactive_parent(env):
    """Scenario 4: Delegation attempt by an inactive parent agent fails closed."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "parent-inactive", active=False, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req = DelegationRequest(
        delegation_id="del-inactive-p",
        parent_agent_id="parent-inactive",
        child_agent_id="child-1",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "inactive" in decision.reason.lower()
    assert "parent" in decision.reason.lower()


def test_5_inactive_child(env):
    """Scenario 5: Delegation attempt to an inactive child agent fails closed."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-inactive", active=False, permissions=[])

    req = DelegationRequest(
        delegation_id="del-inactive-c",
        parent_agent_id="parent-1",
        child_agent_id="child-inactive",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "inactive" in decision.reason.lower()
    assert "child" in decision.reason.lower()


def test_6_missing_agent_delegate_permission(env):
    """Scenario 6: Parent agent without explicit AGENT_DELEGATE permission is blocked."""
    # Parent has tool permission but NO AGENT_DELEGATE permission
    parent_perms = [make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "query_db")]
    register_agent_with_perms(env, "parent-nodelegate", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req = DelegationRequest(
        delegation_id="del-nodeleg",
        parent_agent_id="parent-nodelegate",
        child_agent_id="child-1",
        requested_permissions=[make_permission("p_tool_c", PermissionScope.TOOL_EXECUTE, "query_db")],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "agent_delegate" in decision.reason.lower()


def test_7_permission_escalation_attempt(env):
    """Scenario 7: Child requests permission not granted to parent (privilege escalation)."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "read_logs"),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    # Child requests write_logs which parent does not possess
    req = DelegationRequest(
        delegation_id="del-escalate",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[
            make_permission("p_escalate", PermissionScope.TOOL_EXECUTE, "write_logs")
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "resource" in decision.reason.lower() or "expansion" in decision.reason.lower()


def test_8_resource_expansion_attempt(env):
    """Scenario 8: Child requests additional resources beyond parent's concrete resources."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool1", PermissionScope.TOOL_EXECUTE, "db_read"),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req = DelegationRequest(
        delegation_id="del-res-expand",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[
            make_permission("p1", PermissionScope.TOOL_EXECUTE, "db_read"),
            make_permission("p2", PermissionScope.TOOL_EXECUTE, "db_write"),
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "resource" in decision.reason.lower()


def test_9_tool_expansion_attempt(env):
    """Scenario 9: Child agent requests tool outside its own allowed_tools boundary."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "secret_tool"),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    # Child's allowed_tools is explicitly restricted to ["safe_tool"] only
    register_agent_with_perms(
        env, "child-restricted", active=True, allowed_tools=["safe_tool"], permissions=[]
    )

    req = DelegationRequest(
        delegation_id="del-tool-expand",
        parent_agent_id="parent-1",
        child_agent_id="child-restricted",
        requested_permissions=[
            make_permission("p_secret", PermissionScope.TOOL_EXECUTE, "secret_tool")
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "tool" in decision.reason.lower()


def test_10_scope_expansion_attempt(env):
    """Scenario 10: Child requests scope not granted to parent."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "read_data"),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    # Child attempts to obtain DATA_WRITE scope
    req = DelegationRequest(
        delegation_id="del-scope-expand",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[
            make_permission("p_scope", PermissionScope.DATA_WRITE, "read_data")
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "scope" in decision.reason.lower()


def test_11_constraint_weakening_attempt(env):
    """Scenario 11: Child attempts to relax constraints (e.g. max_calls: 20 vs parent: 10)."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "api_call", {"max_calls": 10}),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    # Child requests max_calls: 20 (weaker)
    req = DelegationRequest(
        delegation_id="del-weaken",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[
            make_permission("p_child", PermissionScope.TOOL_EXECUTE, "api_call", {"max_calls": 20})
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "constraint" in decision.reason.lower()


def test_12_wildcard_escalation_attempt(env):
    """Scenario 12: Child requests '*' wildcard resource when parent only has concrete resource."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "query_db"),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    # Child attempts to expand query_db to '*'
    req = DelegationRequest(
        delegation_id="del-wildcard",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[
            make_permission("p_wildcard", PermissionScope.TOOL_EXECUTE, "*")
        ],
    )
    decision = env["delegation_engine"].delegate(req)

    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "wildcard" in decision.reason.lower()


def test_13_nested_delegation_attenuation(env):
    """Scenario 13: Grandparent -> Parent -> Child chain attenuates restrictions progressively."""
    root_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "query_db", {"max_rows": 100}),
    ]
    register_agent_with_perms(env, "grandparent", active=True, permissions=root_perms)
    register_agent_with_perms(env, "parent", active=True, permissions=[
        make_permission("p_del2", PermissionScope.AGENT_DELEGATE, "*"),
    ])
    register_agent_with_perms(env, "child", active=True, permissions=[])

    # 1. Grandparent -> Parent (max_rows: 50, depth: 1, subdelegation depth: 2)
    req1 = DelegationRequest(
        delegation_id="del-gp-p",
        parent_agent_id="grandparent",
        child_agent_id="parent",
        requested_permissions=[
            make_permission("p_p", PermissionScope.TOOL_EXECUTE, "query_db", {"max_rows": 50})
        ],
        max_subdelegation_depth=2,
    )
    dec1 = env["delegation_engine"].delegate(req1)
    assert dec1.allowed is True
    assert dec1.record.depth == 1

    # 2. Parent -> Child (max_rows: 25, depth: 2)
    req2 = DelegationRequest(
        delegation_id="del-p-c",
        parent_agent_id="parent",
        child_agent_id="child",
        requested_permissions=[
            make_permission("p_c", PermissionScope.TOOL_EXECUTE, "query_db", {"max_rows": 25})
        ],
    )
    dec2 = env["delegation_engine"].delegate(req2)
    assert dec2.allowed is True
    assert dec2.record.depth == 2
    assert dec2.record.effective_permissions[0].constraints["max_rows"] == 25

    # 3. Parent -> Child attempting to exceed Parent's limit (e.g. max_rows: 75 > 50) fails
    req_bad = DelegationRequest(
        delegation_id="del-p-c-bad",
        parent_agent_id="parent",
        child_agent_id="child",
        requested_permissions=[
            make_permission("p_c_bad", PermissionScope.TOOL_EXECUTE, "query_db", {"max_rows": 75})
        ],
    )
    dec_bad = env["delegation_engine"].delegate(req_bad)
    assert dec_bad.allowed is False
    assert "constraint" in dec_bad.reason.lower()


def test_14_original_user_scope_preservation(env):
    """Scenario 14: Requested permissions cannot exceed explicit original_user_scope."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool1", PermissionScope.TOOL_EXECUTE, "tool_a"),
        make_permission("p_tool2", PermissionScope.TOOL_EXECUTE, "tool_b"),
    ]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    # User explicitly authorized ONLY tool_a
    user_scope = (make_permission("user_scope_1", PermissionScope.TOOL_EXECUTE, "tool_a"),)

    # Child requests tool_a -> allowed
    req_ok = DelegationRequest(
        delegation_id="del-scope-ok",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[make_permission("p_ok", PermissionScope.TOOL_EXECUTE, "tool_a")],
        original_user_scope=user_scope,
    )
    dec_ok = env["delegation_engine"].delegate(req_ok)
    assert dec_ok.allowed is True

    # Child requests tool_b -> blocked by original user scope
    req_blocked = DelegationRequest(
        delegation_id="del-scope-blocked",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[make_permission("p_bad", PermissionScope.TOOL_EXECUTE, "tool_b")],
        original_user_scope=user_scope,
    )
    dec_blocked = env["delegation_engine"].delegate(req_blocked)
    assert dec_blocked.allowed is False
    assert dec_blocked.decision == PolicyDecision.BLOCK
    assert "resource" in dec_blocked.reason.lower() or "user scope" in dec_blocked.reason.lower()


def test_15_circular_delegation(env):
    """Scenario 15: Circular delegation attempt (A -> B -> A) is rejected."""
    register_agent_with_perms(
        env, "agent-A", active=True,
        permissions=[make_permission("p_delA", PermissionScope.AGENT_DELEGATE, "*")]
    )
    register_agent_with_perms(
        env, "agent-B", active=True,
        permissions=[make_permission("p_delB", PermissionScope.AGENT_DELEGATE, "*")]
    )

    # 1. A delegates to B
    req1 = DelegationRequest(
        delegation_id="del-A-B",
        parent_agent_id="agent-A",
        child_agent_id="agent-B",
        requested_permissions=[],
        max_subdelegation_depth=2,
    )
    assert env["delegation_engine"].delegate(req1).allowed is True

    # 2. B attempts to delegate back to A (Cycle!)
    req2 = DelegationRequest(
        delegation_id="del-B-A",
        parent_agent_id="agent-B",
        child_agent_id="agent-A",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req2)
    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "circular" in decision.reason.lower()


def test_16_maximum_delegation_depth(env):
    """Scenario 16: Chain exceeding MAX_GLOBAL_DELEGATION_DEPTH is blocked."""
    max_d = MAX_GLOBAL_DELEGATION_DEPTH  # 5
    agents = [f"chain-agent-{i}" for i in range(max_d + 2)]

    for a in agents:
        register_agent_with_perms(
            env, a, active=True,
            permissions=[make_permission(f"p_{a}", PermissionScope.AGENT_DELEGATE, "*")]
        )

    # Build chain: 0->1 (depth 1), 1->2 (depth 2), ..., 4->5 (depth 5)
    for i in range(max_d):
        req = DelegationRequest(
            delegation_id=f"del-depth-{i}",
            parent_agent_id=agents[i],
            child_agent_id=agents[i + 1],
            requested_permissions=[],
            max_subdelegation_depth=max_d,
        )
        dec = env["delegation_engine"].delegate(req)
        assert dec.allowed is True
        assert dec.record.depth == i + 1

    # 6th delegation (depth 6) must exceed max limit of 5
    req_exceed = DelegationRequest(
        delegation_id="del-depth-exceed",
        parent_agent_id=agents[max_d],
        child_agent_id=agents[max_d + 1],
        requested_permissions=[],
    )
    dec_exceed = env["delegation_engine"].delegate(req_exceed)
    assert dec_exceed.allowed is False
    assert dec_exceed.decision == PolicyDecision.BLOCK
    assert "depth" in dec_exceed.reason.lower()


def test_17_duplicate_delegation_id(env):
    """Scenario 17: Reusing an existing delegation ID is rejected."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req1 = DelegationRequest(
        delegation_id="del-dup-test",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[],
    )
    assert env["delegation_engine"].delegate(req1).allowed is True

    # Re-submit with identical delegation_id
    req2 = DelegationRequest(
        delegation_id="del-dup-test",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req2)
    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "duplicate" in decision.reason.lower()


def test_18_missing_delegation_record(env):
    """Scenario 18: Inquiring for non-existent delegation ID returns None."""
    missing = env["delegation_registry"].get_by_id("non-existent-id")
    assert missing is None
    assert env["delegation_registry"].exists("non-existent-id") is False


def test_19_tampered_delegation_chain(env):
    """Scenario 19: An inconsistent or tampered delegation chain is detected and blocked."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])
    register_agent_with_perms(env, "grandchild-1", active=True, permissions=[])

    # Valid delegation parent-1 -> child-1
    req1 = DelegationRequest(
        delegation_id="del-chain-1",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[],
        max_subdelegation_depth=2,
    )
    assert env["delegation_engine"].delegate(req1).allowed is True

    # Inject a tampered record with an unknown parent into the child's chain in registry
    tampered_rec = DelegationRecord(
        delegation_id="del-chain-1",
        parent_agent_id="rogue-parent",  # Unknown in AgentRegistry!
        child_agent_id="child-1",
        requested_permissions=(),
        effective_permissions=(),
        child_permission_profile=DelegatedPermissionProfile(agent_id="child-1"),
        depth=1,
    )
    env["delegation_registry"]._records["del-chain-1"] = tampered_rec
    env["delegation_registry"]._by_child["child-1"] = [tampered_rec]

    # Now attempt child-1 -> grandchild-1
    req2 = DelegationRequest(
        delegation_id="del-chain-2",
        parent_agent_id="child-1",
        child_agent_id="grandchild-1",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req2)
    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "tampered" in decision.reason.lower() or "inconsistent" in decision.reason.lower()


def test_20_registry_mutation_isolation(env):
    """Scenario 20: Stored registry records are deep-copied and cannot be corrupted from outside."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "parent-1", active=True, permissions=parent_perms)
    register_agent_with_perms(env, "child-1", active=True, permissions=[])

    req = DelegationRequest(
        delegation_id="del-iso",
        parent_agent_id="parent-1",
        child_agent_id="child-1",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req)
    assert decision.allowed is True

    # Mutating the return from get_by_id or list_records must not mutate internal registry
    rec1 = env["delegation_registry"].get_by_id("del-iso")
    # Record is frozen so attribute setting raises TypeError
    with pytest.raises(TypeError):
        rec1.child_permission_profile.permissions = ()

    # Verify original in registry remains intact
    rec_fresh = env["delegation_registry"].get_by_id("del-iso")
    assert rec_fresh.delegation_id == "del-iso"


def test_21_immutable_delegation_records(env):
    """Scenario 21: Delegation models reject in-place attribute mutations."""
    profile = DelegatedPermissionProfile(agent_id="child-1")
    with pytest.raises(TypeError, match="immutable"):
        profile.agent_id = "hacked"

    req = DelegationRequest(
        delegation_id="del-immut",
        parent_agent_id="p1",
        child_agent_id="c1",
    )
    with pytest.raises(TypeError, match="immutable"):
        req.delegation_id = "hacked"

    record = DelegationRecord(
        delegation_id="rec-immut",
        parent_agent_id="p1",
        child_agent_id="c1",
        child_permission_profile=profile,
        depth=1,
    )
    with pytest.raises(TypeError, match="immutable"):
        record.depth = 999

    dec = DelegationDecision(
        allowed=True,
        decision=PolicyDecision.ALLOW,
        reason="ok",
        parent_agent_id="p1",
        child_agent_id="c1",
    )
    with pytest.raises(TypeError, match="immutable"):
        dec.allowed = False


def test_22_invalid_input_fail_closed(env):
    """Scenario 22: Invalid inputs (empty strings, naive datetimes) raise ValueError immediately."""
    # Empty delegation_id
    with pytest.raises(ValueError):
        DelegationRequest(
            delegation_id="   ",
            parent_agent_id="p1",
            child_agent_id="c1",
        )

    # Empty parent_agent_id
    with pytest.raises(ValueError):
        DelegationRequest(
            delegation_id="del-1",
            parent_agent_id="",
            child_agent_id="c1",
        )

    # Empty child_agent_id
    with pytest.raises(ValueError):
        DelegationRequest(
            delegation_id="del-1",
            parent_agent_id="p1",
            child_agent_id="",
        )

    # Naive timestamp without timezone
    with pytest.raises(ValueError, match="timezone-aware"):
        DelegationRequest(
            delegation_id="del-1",
            parent_agent_id="p1",
            child_agent_id="c1",
            timestamp=datetime.now(),  # naive!
        )


# ---------------------------------------------------------------------------
# Additional Edge-Case Tests
# ---------------------------------------------------------------------------

def test_self_delegation_rejected(env):
    """Verify an agent cannot delegate to itself."""
    parent_perms = [make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*")]
    register_agent_with_perms(env, "agent-self", active=True, permissions=parent_perms)

    req = DelegationRequest(
        delegation_id="del-self",
        parent_agent_id="agent-self",
        child_agent_id="agent-self",
        requested_permissions=[],
    )
    decision = env["delegation_engine"].delegate(req)
    assert decision.allowed is False
    assert decision.decision == PolicyDecision.BLOCK
    assert "cannot delegate to itself" in decision.reason.lower()


def test_subdelegation_blocked_when_max_depth_zero(env):
    """Verify child cannot further delegate if max_subdelegation_depth was 0."""
    root_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_tool", PermissionScope.TOOL_EXECUTE, "db_read"),
    ]
    register_agent_with_perms(env, "root", active=True, permissions=root_perms)
    register_agent_with_perms(env, "child", active=True, permissions=[
        make_permission("p_del2", PermissionScope.AGENT_DELEGATE, "*"),
    ])
    register_agent_with_perms(env, "grandchild", active=True, permissions=[])

    # Root delegates to Child with max_subdelegation_depth = 0
    req1 = DelegationRequest(
        delegation_id="del-root-child",
        parent_agent_id="root",
        child_agent_id="child",
        requested_permissions=[make_permission("p1", PermissionScope.TOOL_EXECUTE, "db_read")],
        max_subdelegation_depth=0,
    )
    dec1 = env["delegation_engine"].delegate(req1)
    assert dec1.allowed is True

    # Child attempts to delegate to Grandchild -> blocked because max_subdelegation_depth is 0
    req2 = DelegationRequest(
        delegation_id="del-child-grandchild",
        parent_agent_id="child",
        child_agent_id="grandchild",
        requested_permissions=[make_permission("p2", PermissionScope.TOOL_EXECUTE, "db_read")],
    )
    dec2 = env["delegation_engine"].delegate(req2)
    assert dec2.allowed is False
    assert "not authorized to sub-delegate" in dec2.reason.lower()


def test_delegation_chain_model():
    """Verify DelegationChain properties and helper methods."""
    profile = DelegatedPermissionProfile(agent_id="child-1")
    rec1 = DelegationRecord(
        delegation_id="r1",
        parent_agent_id="root",
        child_agent_id="mid",
        child_permission_profile=profile,
        depth=1,
    )
    rec2 = DelegationRecord(
        delegation_id="r2",
        parent_agent_id="mid",
        child_agent_id="leaf",
        child_permission_profile=profile,
        depth=2,
    )
    chain = DelegationChain(records=[rec1, rec2])
    assert chain.depth == 2
    assert chain.root_agent_id == "root"
    assert chain.leaf_agent_id == "leaf"
    assert len(chain) == 2
    assert chain[0].delegation_id == "r1"
    assert list(chain) == [rec1, rec2]


def test_policy_engine_whitelist_policy_integration(env):
    """Verify that SecurityPolicy in PolicyRegistry is respected during delegation."""
    parent_perms = [
        make_permission("p_del", PermissionScope.AGENT_DELEGATE, "*"),
        make_permission("p_t1", PermissionScope.TOOL_EXECUTE, "allowed_tool"),
        make_permission("p_t2", PermissionScope.TOOL_EXECUTE, "forbidden_tool"),
    ]
    register_agent_with_perms(
        env, "parent-org", active=True, allowed_tools=["allowed_tool", "forbidden_tool"], permissions=parent_perms
    )
    register_agent_with_perms(
        env, "child-org", active=True, allowed_tools=["allowed_tool", "forbidden_tool"], permissions=[]
    )

    # Register an organizational security policy that ONLY allows 'allowed_tool'
    whitelist_policy = SecurityPolicy(
        policy_id="whitelist-policy",
        name="Whitelist Allowed Tool",
        enabled=True,
        priority=100,
        target_scopes=("tool:execute",),
        target_resources=("allowed_tool",),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    env["policy_registry"].register(whitelist_policy)

    # 1. Delegating allowed_tool succeeds
    req_ok = DelegationRequest(
        delegation_id="del-org-ok",
        parent_agent_id="parent-org",
        child_agent_id="child-org",
        requested_permissions=[make_permission("p1", PermissionScope.TOOL_EXECUTE, "allowed_tool")],
    )
    dec_ok = env["delegation_engine"].delegate(req_ok)
    assert dec_ok.allowed is True

    # 2. Delegating forbidden_tool is blocked by organization security policy
    req_bad = DelegationRequest(
        delegation_id="del-org-bad",
        parent_agent_id="parent-org",
        child_agent_id="child-org",
        requested_permissions=[make_permission("p2", PermissionScope.TOOL_EXECUTE, "forbidden_tool")],
    )
    dec_bad = env["delegation_engine"].delegate(req_bad)
    assert dec_bad.allowed is False
    assert "security policy" in dec_bad.reason.lower()
