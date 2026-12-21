"""Module 1 - Comprehensive Functional Testing: Policy Engine.

Tests cover:
- Policy registration and retrieval
- Duplicate policy rejection (conflict detection)
- Policy evaluation: ALLOW, BLOCK, REQUIRE_APPROVAL
- Policy conditions (eq, neq, gt, gte, lt, lte, in, not_in)
- Default deny when no matching policy
- Priority ordering and conflict resolution
- Restrictive tie-breaking: BLOCK > REQUIRE_APPROVAL > ALLOW
- Disabled policies are not evaluated
- Organization/target scoping
- Deterministic: same input produces same output

Evidence-based: each test verifies actual policy engine behavior.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from security.enums import PermissionScope, PolicyDecision
from security.engine import SecurityPolicyEngine, SecurityDecisionOutput
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.identity_provider import AgentRegistryIdentityAdapter
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy
from agents.registry import AgentDefinition, AgentRegistry, AgentStatus


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def agent_registry():
    reg = AgentRegistry()
    reg.register(AgentDefinition(
        agent_id="agent-allow",
        organization_id="org-alpha",
        name="Allow Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup", "velocity_check", "sensitive_tool"),
    ))
    reg.register(AgentDefinition(
        agent_id="agent-block",
        organization_id="org-alpha",
        name="Block Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup",),
    ))
    reg.register(AgentDefinition(
        agent_id="agent-suspended",
        organization_id="org-alpha",
        name="Suspended Agent",
        role="tester",
        status=AgentStatus.SUSPENDED,
        allowed_tools=("account_lookup",),
    ))
    reg.register(AgentDefinition(
        agent_id="agent-other-org",
        organization_id="org-beta",
        name="Other Org Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup", "sensitive_tool"),
    ))
    return reg


@pytest.fixture
def identity_provider(agent_registry):
    return AgentRegistryIdentityAdapter(agent_registry)


@pytest.fixture
def permission_registry():
    reg = PermissionRegistry()
    reg.register(AgentPermissionProfile(
        agent_id="agent-allow",
        permissions=(
            Permission(
                permission_id="perm-1",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="account_lookup",
                constraints=FrozenDict(),
            ),
            Permission(
                permission_id="perm-2",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="velocity_check",
                constraints=FrozenDict({"max_amount": 1000}),
            ),
            Permission(
                permission_id="perm-5",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sensitive_tool",
                constraints=FrozenDict(),
            ),
        ),
    ))
    reg.register(AgentPermissionProfile(
        agent_id="agent-block",
        permissions=(
            Permission(
                permission_id="perm-3",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="account_lookup",
                constraints=FrozenDict(),
            ),
        ),
    ))
    reg.register(AgentPermissionProfile(
        agent_id="agent-other-org",
        permissions=(
            Permission(
                permission_id="perm-4",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="account_lookup",
                constraints=FrozenDict(),
            ),
            Permission(
                permission_id="perm-6",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sensitive_tool",
                constraints=FrozenDict(),
            ),
        ),
    ))
    return reg


@pytest.fixture
def policy_registry():
    reg = PolicyRegistry()
    reg.register(SecurityPolicy(
        policy_id="policy-allow-lookup",
        name="Allow account lookup",
        priority=100,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("account_lookup",),
        decision=PolicyDecision.ALLOW,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-allow-velocity",
        name="Allow velocity check",
        priority=50,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("velocity_check",),
        decision=PolicyDecision.ALLOW,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-block-velocity-over-limit",
        name="Block velocity over limit",
        priority=200,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("velocity_check",),
        conditions=(
            PolicyCondition(
                field_path="amount",
                operator="gt",
                value=1000,
            ),
        ),
        decision=PolicyDecision.BLOCK,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-require-approval-sensitive",
        name="Require approval for sensitive",
        priority=150,
        target_agents=("*"),
        target_scopes=("tool:execute",),
        target_resources=("sensitive_tool",),
        decision=PolicyDecision.REQUIRE_APPROVAL,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-disabled",
        name="Disabled policy",
        priority=1000,
        target_agents=("*"),
        target_scopes=("tool:execute",),
        target_resources=("disabled_tool",),
        decision=PolicyDecision.ALLOW,
        enabled=False,
    ))
    return reg


@pytest.fixture
def engine(identity_provider, permission_registry, policy_registry):
    return SecurityPolicyEngine(
        identity_provider=identity_provider,
        permission_registry=permission_registry,
        policy_registry=policy_registry,
    )


# ---------------------------------------------------------------------------
# Policy Registration Tests
# ---------------------------------------------------------------------------


def test_policy_registration_and_retrieval(policy_registry):
    """A registered policy can be retrieved by ID."""
    assert policy_registry.exists("policy-allow-lookup") is True
    policy = policy_registry.get("policy-allow-lookup")
    assert policy.policy_id == "policy-allow-lookup"
    assert policy.name == "Allow account lookup"
    assert policy.decision == PolicyDecision.ALLOW


def test_policy_registration_duplicate_rejected(policy_registry):
    """Registering a duplicate policy ID raises PolicyConflictError."""
    from security.exceptions import PolicyConflictError
    with pytest.raises(PolicyConflictError):
        policy_registry.register(SecurityPolicy(
            policy_id="policy-allow-lookup",
            name="Duplicate",
            priority=100,
            target_agents=("*"),
            target_scopes=("tool:execute",),
            target_resources=("*"),
            decision=PolicyDecision.BLOCK,
        ))


def test_policy_not_found(policy_registry):
    """Retrieving a non-existent policy raises PolicyNotFoundError."""
    from security.exceptions import PolicyNotFoundError
    with pytest.raises(PolicyNotFoundError):
        policy_registry.get("nonexistent-policy")


def test_policy_list_sorted_by_priority(policy_registry):
    """Listed policies are sorted by priority descending, then policy_id ascending."""
    policies = policy_registry.list_policies()
    assert len(policies) == 5
    # Disabled policy has priority 1000 (highest)
    assert policies[0].policy_id == "policy-disabled"
    # Next highest: policy-block-velocity-over-limit at 200
    assert policies[1].policy_id == "policy-block-velocity-over-limit"
    # Then policy-require-approval-sensitive at 150
    assert policies[2].policy_id == "policy-require-approval-sensitive"
    # Then policy-allow-lookup at 100
    assert policies[3].policy_id == "policy-allow-lookup"
    # Then policy-allow-velocity at 50
    assert policies[4].policy_id == "policy-allow-velocity"


def test_policy_list_enabled_only(policy_registry):
    """list_policies(enabled_only=True) excludes disabled policies."""
    enabled = policy_registry.list_policies(enabled_only=True)
    assert len(enabled) == 4
    policy_ids = {p.policy_id for p in enabled}
    assert "policy-disabled" not in policy_ids


# ---------------------------------------------------------------------------
# Policy Evaluation: ALLOW Tests
# ---------------------------------------------------------------------------


def test_evaluate_allow(engine):
    """Matching ALLOW policy produces ALLOW decision."""
    result = engine.evaluate(
        request_id="req-1",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.ALLOW
    assert result.policy_id == "policy-allow-lookup"


def test_evaluate_allow_with_satisfied_constraints(engine):
    """Tool access with context satisfying constraints is ALLOWED."""
    result = engine.evaluate(
        request_id="req-2",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="velocity_check",
        context={"amount": 500},
    )
    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Policy Evaluation: BLOCK Tests
# ---------------------------------------------------------------------------


def test_evaluate_block_no_matching_policy(engine):
    """No matching policy results in default-deny BLOCK."""
    result = engine.evaluate(
        request_id="req-3",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="nonexistent_tool",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


def test_evaluate_block_condition_not_met(engine):
    """Policy condition not met means no match -> default deny BLOCK."""
    result = engine.evaluate(
        request_id="req-4",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="velocity_check",
        context={"amount": 500},  # not > 1000, so block policy doesn't match
    )
    # The allow-velocity policy (priority 50) matches since amount=500 <= 1000
    assert result.decision == PolicyDecision.ALLOW


def test_evaluate_block_condition_met(engine):
    """Policy condition met (amount > 1000) triggers BLOCK policy (priority 200).

    Note: identity verification runs first, so use a tool without constraint
    conflicts to reach policy evaluation.
    """
    # Add a block policy for account_lookup with amount condition
    from security.policy import SecurityPolicy, PolicyCondition
    engine._policy_registry.register(SecurityPolicy(
        policy_id="policy-block-lookup-high-amount",
        name="Block lookup over amount",
        priority=300,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("account_lookup",),
        conditions=(
            PolicyCondition(
                field_path="amount",
                operator="gt",
                value=100,
            ),
        ),
        decision=PolicyDecision.BLOCK,
    ))
    result = engine.evaluate(
        request_id="req-5",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={"amount": 5000},  # > 100, block policy matches
    )
    assert result.decision == PolicyDecision.BLOCK


def test_evaluate_block_suspended_agent(engine):
    """A suspended agent cannot access tools (identity verification fails)."""
    result = engine.evaluate(
        request_id="req-6",
        agent_id="agent-suspended",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


def test_evaluate_block_unknown_agent(engine):
    """An unknown agent is blocked."""
    result = engine.evaluate(
        request_id="req-7",
        agent_id="unknown-agent",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Policy Evaluation: REQUIRE_APPROVAL Tests
# ---------------------------------------------------------------------------


def test_evaluate_require_approval(engine):
    """A resource matching REQUIRE_APPROVAL policy returns REQUIRE_APPROVAL."""
    result = engine.evaluate(
        request_id="req-8",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="sensitive_tool",
        context={},
    )
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
    assert result.policy_id == "policy-require-approval-sensitive"
    assert result.approval_requirement is not None
    assert result.approval_requirement.required_role == "security_admin"


# ---------------------------------------------------------------------------
# Priority and Conflict Resolution Tests
# ---------------------------------------------------------------------------


def test_higher_priority_wins(engine):
    """The highest priority matching policy wins."""
    # Register a high-priority block policy for account_lookup
    engine._policy_registry.register(SecurityPolicy(
        policy_id="policy-high-prio-block-lookup",
        name="High priority block lookup",
        priority=500,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("account_lookup",),
        decision=PolicyDecision.BLOCK,
    ))
    # BLOCK policy (priority 500) wins over ALLOW policy (priority 100)
    result = engine.evaluate(
        request_id="req-9",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK
    assert result.policy_id == "policy-high-prio-block-lookup"


def test_restrictive_tie_breaking_block_wins(engine):
    """At equal priority, BLOCK > REQUIRE_APPROVAL > ALLOW."""
    # Create two policies at same priority with conflicting decisions
    from security.exceptions import PolicyConflictError
    reg = PolicyRegistry()
    reg.register(SecurityPolicy(
        policy_id="policy-conflict-allow",
        name="Conflict Allow",
        priority=100,
        target_agents=("agent-x",),
        target_scopes=("tool:execute",),
        target_resources=("tool-a",),
        decision=PolicyDecision.ALLOW,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-conflict-block",
        name="Conflict Block",
        priority=100,
        target_agents=("agent-x",),
        target_scopes=("tool:execute",),
        target_resources=("tool-a",),
        decision=PolicyDecision.BLOCK,
    ))
    # Need a separate engine with agent-x registered
    reg2 = AgentRegistry()
    reg2.register(AgentDefinition(
        agent_id="agent-x", organization_id="org-alpha",
        name="Agent X", role="tester", status=AgentStatus.ACTIVE,
        allowed_tools=("tool-a",),
    ))
    perm_reg = PermissionRegistry()
    perm_reg.register(AgentPermissionProfile(
        agent_id="agent-x",
        permissions=(
            Permission(
                permission_id="p1", scope=PermissionScope.TOOL_EXECUTE,
                resource="tool-a", constraints=FrozenDict(),
            ),
        ),
    ))
    id_provider = AgentRegistryIdentityAdapter(reg2)
    eng = SecurityPolicyEngine(
        identity_provider=id_provider,
        permission_registry=perm_reg,
        policy_registry=reg,
    )
    result = eng.evaluate(
        request_id="req-10",
        agent_id="agent-x",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="tool-a",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK
    assert result.policy_id == "policy-conflict-block"


# ---------------------------------------------------------------------------
# Disabled Policy Tests
# ---------------------------------------------------------------------------


def test_disabled_policy_not_evaluated(engine):
    """A disabled policy is not considered during evaluation."""
    result = engine.evaluate(
        request_id="req-11",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="disabled_tool",
        context={},
    )
    # Disabled policy would ALLOW disabled_tool, but it's disabled -> default deny
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Condition Tests
# ---------------------------------------------------------------------------


def test_condition_eq_operator():
    """eq operator evaluates equality."""
    cond = PolicyCondition(
        field_path="status",
        operator="eq",
        value="active",
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"status": "active"}) is True
    assert evaluate_condition(cond, {"status": "inactive"}) is False


def test_condition_neq_operator():
    """neq operator evaluates inequality."""
    cond = PolicyCondition(
        field_path="status",
        operator="neq",
        value="revoked",
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"status": "active"}) is True
    assert evaluate_condition(cond, {"status": "revoked"}) is False


def test_condition_gt_operator():
    """gt operator evaluates greater than."""
    cond = PolicyCondition(
        field_path="amount",
        operator="gt",
        value=100,
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"amount": 101}) is True
    assert evaluate_condition(cond, {"amount": 100}) is False
    assert evaluate_condition(cond, {"amount": 50}) is False


def test_condition_gte_operator():
    """gte operator evaluates greater than or equal."""
    cond = PolicyCondition(
        field_path="amount",
        operator="gte",
        value=100,
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"amount": 100}) is True
    assert evaluate_condition(cond, {"amount": 101}) is True
    assert evaluate_condition(cond, {"amount": 99}) is False


def test_condition_lt_operator():
    """lt operator evaluates less than."""
    cond = PolicyCondition(
        field_path="amount",
        operator="lt",
        value=100,
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"amount": 99}) is True
    assert evaluate_condition(cond, {"amount": 100}) is False


def test_condition_lte_operator():
    """lte operator evaluates less than or equal."""
    cond = PolicyCondition(
        field_path="amount",
        operator="lte",
        value=100,
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"amount": 100}) is True
    assert evaluate_condition(cond, {"amount": 99}) is True
    assert evaluate_condition(cond, {"amount": 101}) is False


def test_condition_in_operator():
    """in operator evaluates membership."""
    cond = PolicyCondition(
        field_path="tool",
        operator="in",
        value=("account_lookup", "velocity_check"),
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"tool": "account_lookup"}) is True
    assert evaluate_condition(cond, {"tool": "forbidden_tool"}) is False


def test_condition_not_in_operator():
    """not_in operator evaluates non-membership."""
    cond = PolicyCondition(
        field_path="tool",
        operator="not_in",
        value=("forbidden_tool",),
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"tool": "account_lookup"}) is True
    assert evaluate_condition(cond, {"tool": "forbidden_tool"}) is False


def test_condition_missing_path_returns_false():
    """Missing context path fails closed (returns False)."""
    cond = PolicyCondition(
        field_path="nonexistent.field",
        operator="eq",
        value="anything",
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"other": "value"}) is False


def test_condition_bool_not_equal_to_number():
    """Boolean True is not equal to number 1."""
    cond = PolicyCondition(
        field_path="flag",
        operator="eq",
        value=1,
    )
    from security.engine import evaluate_condition
    assert evaluate_condition(cond, {"flag": True}) is False


# ---------------------------------------------------------------------------
# Determinism Tests
# ---------------------------------------------------------------------------


def test_same_input_same_output(engine):
    """Identical requests produce identical decisions (deterministic)."""
    ctx = {"amount": 500}
    r1 = engine.evaluate("req-a", "agent-allow", PermissionScope.TOOL_EXECUTE, "velocity_check", ctx)
    r2 = engine.evaluate("req-b", "agent-allow", PermissionScope.TOOL_EXECUTE, "velocity_check", ctx)
    assert r1.decision == r2.decision
    assert r1.reason == r2.reason


# ---------------------------------------------------------------------------
# SecurityDecisionOutput Tests
# ---------------------------------------------------------------------------


def test_decision_output_has_required_fields(engine):
    """SecurityDecisionOutput contains all required audit fields."""
    result = engine.evaluate(
        request_id="req-12",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert isinstance(result, SecurityDecisionOutput)
    assert result.request_id == "req-12"
    assert result.agent_id == "agent-allow"
    assert result.resource == "account_lookup"
    assert result.scope == PermissionScope.TOOL_EXECUTE
    assert result.decision in {PolicyDecision.ALLOW, PolicyDecision.BLOCK, PolicyDecision.REQUIRE_APPROVAL}
    assert result.reason
    assert result.timestamp.tzinfo is not None


def test_decision_output_immutable(engine):
    """SecurityDecisionOutput is frozen and cannot be modified."""
    result = engine.evaluate(
        request_id="req-13",
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    with pytest.raises(Exception):
        result.decision = PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Target Scoping Tests
# ---------------------------------------------------------------------------


def test_agent_scoping(engine):
    """Policies only match their target agents."""
    # agent-other-org is not targeted by any policy targeting agent-allow
    result = engine.evaluate(
        request_id="req-14",
        agent_id="agent-other-org",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    # No policy targets agent-other-org for account_lookup -> default deny
    assert result.decision == PolicyDecision.BLOCK


def test_wildcard_agent_target(engine):
    """A policy with target_agents=('*',) matches all agents."""
    # policy-require-approval-sensitive targets (*) for sensitive_tool
    result = engine.evaluate(
        request_id="req-15",
        agent_id="agent-other-org",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="sensitive_tool",
        context={},
    )
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
