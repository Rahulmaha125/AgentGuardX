"""Tests for AgentGuard Identity & Permission Foundation."""

import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from security.enums import PermissionScope
from security.exceptions import (
    InactiveAgentError,
    PermissionDeniedError,
    ToolBoundaryExceededError,
    UnknownAgentError,
)
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)


# ---------------------------------------------------------------------------
# Fixtures & Helpers
# ---------------------------------------------------------------------------

def make_test_agent(
    agent_id: str = "agent-1",
    status: AgentStatus = AgentStatus.ACTIVE,
    allowed_tools: list[str] | None = None,
) -> AgentDefinition:
    return AgentDefinition(
        agent_id=agent_id,
        name=f"Agent {agent_id}",
        role="fraud_investigation",
        capabilities=["transaction_analysis"],
        allowed_tools=allowed_tools if allowed_tools is not None else ["fetch_history", "flag_account"],
        status=status,
    )


# ---------------------------------------------------------------------------
# 1. Permission Model & Constraint Immutability Tests
# ---------------------------------------------------------------------------

def test_permission_model_validation():
    """Verify non-empty strings and valid scope types in Permission."""
    with pytest.raises(ValueError, match="must be a non-empty string"):
        Permission(permission_id="  ", scope=PermissionScope.TOOL_EXECUTE, resource="toolA")

    with pytest.raises(ValueError, match="must be a non-empty string"):
        Permission(permission_id="p1", scope=PermissionScope.TOOL_EXECUTE, resource="")

    with pytest.raises(ValueError, match="Invalid permission scope"):
        Permission(permission_id="p1", scope="unsupported:scope", resource="toolA")

    # Valid construction
    perm = Permission(
        permission_id="p1",
        scope="tool:execute",
        resource="fetch_history",
        constraints={"max_amount": 5000, "currencies": ["USD", "EUR"]},
    )
    assert perm.scope == PermissionScope.TOOL_EXECUTE
    assert perm.resource == "fetch_history"
    assert isinstance(perm.constraints, FrozenDict)
    assert perm.constraints["max_amount"] == 5000
    assert perm.constraints["currencies"] == ("USD", "EUR")


def test_permission_recursive_nested_immutability():
    """Verify that nested lists and mappings in constraints cannot be mutated."""
    raw_dict = {"tags": ["finance", "internal"], "meta": {"dept": "compliance"}}
    perm = Permission(
        permission_id="p1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        constraints=raw_dict,
    )

    # 1. Mutating the original raw dict post-creation must not alter the permission
    raw_dict["tags"].append("external")
    raw_dict["meta"]["dept"] = "hacked"
    assert perm.constraints["tags"] == ("finance", "internal")
    assert perm.constraints["meta"]["dept"] == "compliance"

    # 2. Mutating top-level FrozenDict must raise TypeError
    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        perm.constraints["new_key"] = "val"

    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        perm.constraints.clear()

    # 3. Mutating nested sequence must raise AttributeError (converted to tuple)
    with pytest.raises(AttributeError):
        perm.constraints["tags"].append("new_tag")

    # 4. Mutating nested FrozenDict must raise TypeError
    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        perm.constraints["meta"]["dept"] = "modified"

    # 5. In-place dictionary merge operator (|=) must be rejected
    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        perm.constraints |= {"new_param": 123}

    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        perm.constraints["meta"] |= {"new_nested": "val"}


def test_frozen_dict_inplace_merge_rejected():
    """Verify that in-place dictionary merge operator (|=) is rejected without mutating data."""
    fd = FrozenDict({"a": 1, "nested": FrozenDict({"b": 2})})

    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        fd |= {"c": 3}
    assert "c" not in fd
    assert fd == {"a": 1, "nested": {"b": 2}}

    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        fd["nested"] |= {"d": 4}
    assert "d" not in fd["nested"]
    assert fd["nested"] == {"b": 2}


def test_permission_rejects_unsupported_constraint_types():
    """Verify that complex or unsupported mutable objects in constraints are rejected."""
    class CustomObject:
        pass

    with pytest.raises(ValueError, match="Unsupported constraint value type"):
        Permission(
            permission_id="p1",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="toolA",
            constraints={"custom": CustomObject()},
        )

    with pytest.raises(ValueError, match="constraints must be a mapping"):
        Permission(
            permission_id="p1",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="toolA",
            constraints=["not", "a", "dict"],
        )


# ---------------------------------------------------------------------------
# 2. AgentPermissionProfile Tests
# ---------------------------------------------------------------------------

def test_agent_permission_profile_validation():
    """Verify AgentPermissionProfile fields and immutability."""
    with pytest.raises(ValueError, match="agent_id must be a non-empty string"):
        AgentPermissionProfile(agent_id="   ")

    perm = Permission(permission_id="p1", scope=PermissionScope.TOOL_EXECUTE, resource="toolA")
    profile = AgentPermissionProfile(agent_id="agent-1", permissions=[perm])

    assert profile.agent_id == "agent-1"
    assert profile.permissions == (perm,)
    assert isinstance(profile.permissions, tuple)


# ---------------------------------------------------------------------------
# 3. PermissionRegistry Tests
# ---------------------------------------------------------------------------

def test_permission_registry_operations():
    """Verify register, get, list_profiles, and exists."""
    registry = PermissionRegistry()
    perm = Permission(permission_id="p1", scope=PermissionScope.TOOL_EXECUTE, resource="toolA")
    profile = AgentPermissionProfile(agent_id="agent-1", permissions=[perm])

    # Register
    registry.register(profile)
    assert registry.exists("agent-1") is True
    assert registry.exists("agent-unknown") is False

    # Get
    fetched = registry.get("agent-1")
    assert fetched.agent_id == "agent-1"
    assert fetched.permissions == (perm,)

    # List
    all_profiles = registry.list_profiles()
    assert len(all_profiles) == 1
    assert all_profiles[0].agent_id == "agent-1"

    # Duplicate registration raises ValueError
    with pytest.raises(ValueError, match="already registered"):
        registry.register(profile)

    # Unknown agent lookup raises UnknownAgentError
    with pytest.raises(UnknownAgentError, match="not found"):
        registry.get("unknown-agent")


def test_permission_registry_mutation_isolation():
    """Verify registry stores deep copies and prevents mutation."""
    registry = PermissionRegistry()
    perm = Permission(permission_id="p1", scope=PermissionScope.TOOL_EXECUTE, resource="toolA")
    profile = AgentPermissionProfile(agent_id="agent-1", permissions=[perm])
    registry.register(profile)

    # Modify retrieved list should not affect internal storage
    listed = registry.list_profiles()
    listed.clear()
    assert registry.exists("agent-1") is True

    # Independent registry instances
    another_registry = PermissionRegistry()
    assert another_registry.exists("agent-1") is False


# ---------------------------------------------------------------------------
# 4. IdentityVerifier Tests
# ---------------------------------------------------------------------------

@pytest.fixture
def identity_env():
    agent_reg = AgentRegistry()
    perm_reg = PermissionRegistry()

    active_agent = make_test_agent("active-1", AgentStatus.ACTIVE, ["fetch_history", "flag_account"])
    inactive_agent = make_test_agent("inactive-1", AgentStatus.INACTIVE, ["fetch_history"])
    agent_no_profile = make_test_agent("no-profile-1", AgentStatus.ACTIVE, ["fetch_history"])

    agent_reg.register(active_agent)
    agent_reg.register(inactive_agent)
    agent_reg.register(agent_no_profile)

    # Permissions for active-1
    perm1 = Permission(
        permission_id="p-fetch",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        constraints={"max_amount": 50000, "allowed_currencies": ("USD", "EUR")},
    )
    perm2 = Permission(
        permission_id="p-flag",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="flag_account",
    )
    # Permission for an unauthorized tool (to test boundary invariant)
    perm_unauthorized = Permission(
        permission_id="p-transfer",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="transfer_funds",
    )

    profile = AgentPermissionProfile(
        agent_id="active-1",
        permissions=[perm1, perm2, perm_unauthorized],
    )
    perm_reg.register(profile)

    verifier = IdentityVerifier(agent_reg, perm_reg)
    return verifier, agent_reg, perm_reg


def test_verifier_valid_active_agent_with_permission(identity_env):
    """Verify active agent with matching permission and valid constraints succeeds."""
    verifier, _, _ = identity_env
    context = {"amount": 10000, "allowed_currencies": "USD"}

    result = verifier.verify("active-1", PermissionScope.TOOL_EXECUTE, "fetch_history", context)
    assert result.is_valid is True
    assert result.matched_permission_id == "p-fetch"
    assert "verified successfully" in result.reason

    # verify_or_raise passes
    verified = verifier.verify_or_raise("active-1", PermissionScope.TOOL_EXECUTE, "fetch_history", context)
    assert verified.is_valid is True

    # has_permission returns True
    assert verifier.has_permission("active-1", PermissionScope.TOOL_EXECUTE, "fetch_history", context) is True


def test_verifier_unknown_agent(identity_env):
    """Verify unknown agent fails closed."""
    verifier, _, _ = identity_env
    result = verifier.verify("unknown-agent", PermissionScope.TOOL_EXECUTE, "fetch_history")
    assert result.is_valid is False
    assert "not registered in AgentRegistry" in result.reason

    with pytest.raises(UnknownAgentError, match="not registered in AgentRegistry"):
        verifier.verify_or_raise("unknown-agent", PermissionScope.TOOL_EXECUTE, "fetch_history")


def test_verifier_inactive_agent(identity_env):
    """Verify inactive agent fails closed."""
    verifier, _, _ = identity_env
    result = verifier.verify("inactive-1", PermissionScope.TOOL_EXECUTE, "fetch_history")
    assert result.is_valid is False
    assert "is inactive" in result.reason

    with pytest.raises(InactiveAgentError, match="is inactive"):
        verifier.verify_or_raise("inactive-1", PermissionScope.TOOL_EXECUTE, "fetch_history")


def test_verifier_tool_outside_allowed_tools_boundary(identity_env):
    """Verify permission CANNOT expand allowed_tools (boundary invariant)."""
    verifier, _, _ = identity_env
    # "transfer_funds" is in the permission profile, but NOT in agent's allowed_tools
    result = verifier.verify("active-1", PermissionScope.TOOL_EXECUTE, "transfer_funds")
    assert result.is_valid is False
    assert "allowed_tools boundary" in result.reason

    with pytest.raises(ToolBoundaryExceededError, match="allowed_tools boundary"):
        verifier.verify_or_raise("active-1", PermissionScope.TOOL_EXECUTE, "transfer_funds")


def test_verifier_missing_permission_profile(identity_env):
    """Verify agent with no permission profile fails verification."""
    verifier, _, _ = identity_env
    result = verifier.verify("no-profile-1", PermissionScope.TOOL_EXECUTE, "fetch_history")
    assert result.is_valid is False
    assert "No permission profile registered" in result.reason

    with pytest.raises(UnknownAgentError, match="No permission profile registered"):
        verifier.verify_or_raise("no-profile-1", PermissionScope.TOOL_EXECUTE, "fetch_history")


def test_verifier_missing_matching_permission(identity_env):
    """Verify agent requesting a tool without a permission grant fails."""
    verifier, agent_reg, perm_reg = identity_env
    # Register an active agent with tool allowed, but profile has no permission for it
    agent = make_test_agent("agent-test", AgentStatus.ACTIVE, ["allowed_tool_1", "allowed_tool_2"])
    agent_reg.register(agent)

    perm = Permission(permission_id="p-1", scope=PermissionScope.TOOL_EXECUTE, resource="allowed_tool_1")
    perm_reg.register(AgentPermissionProfile(agent_id="agent-test", permissions=[perm]))

    # Request tool_2 which has no permission
    result = verifier.verify("agent-test", PermissionScope.TOOL_EXECUTE, "allowed_tool_2")
    assert result.is_valid is False
    assert "No matching permission found" in result.reason

    with pytest.raises(PermissionDeniedError, match="No matching permission found"):
        verifier.verify_or_raise("agent-test", PermissionScope.TOOL_EXECUTE, "allowed_tool_2")


def test_verifier_parameter_constraint_mismatches(identity_env):
    """Verify numeric bound and option set constraint failures."""
    verifier, _, _ = identity_env

    # Exceeding numeric bound (max_amount: 50000)
    result_high = verifier.verify(
        "active-1",
        PermissionScope.TOOL_EXECUTE,
        "fetch_history",
        context={"amount": 75000, "allowed_currencies": "USD"},
    )
    assert result_high.is_valid is False
    assert "exceeds maximum allowed" in result_high.reason

    # Invalid currency option
    result_curr = verifier.verify(
        "active-1",
        PermissionScope.TOOL_EXECUTE,
        "fetch_history",
        context={"amount": 1000, "allowed_currencies": "JPY"},
    )
    assert result_curr.is_valid is False
    assert "not in allowed options" in result_curr.reason

    # Missing context entirely
    result_no_ctx = verifier.verify(
        "active-1",
        PermissionScope.TOOL_EXECUTE,
        "fetch_history",
        context=None,
    )
    assert result_no_ctx.is_valid is False
    assert "Context required" in result_no_ctx.reason


def test_verifier_invalid_inputs_and_fail_closed(identity_env):
    """Verify handling of invalid scope, empty resource, and fail-closed safety."""
    verifier, _, _ = identity_env

    # Empty agent ID
    assert verifier.verify("   ", PermissionScope.TOOL_EXECUTE, "fetch_history").is_valid is False

    # Invalid scope
    assert verifier.verify("active-1", "invalid:scope", "fetch_history").is_valid is False

    # Empty resource
    assert verifier.verify("active-1", PermissionScope.TOOL_EXECUTE, "   ").is_valid is False
