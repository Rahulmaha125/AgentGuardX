"""Tests for AgentGuard Security Policy Models & Policy Registry."""

from datetime import datetime, timedelta, timezone
import pytest

from security.enums import PolicyDecision
from security.exceptions import PolicyConflictError, PolicyNotFoundError
from security.identity import FrozenDict
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_policy(
    policy_id: str = "pol-1",
    name: str = "Test Policy",
    priority: int = 100,
    decision: PolicyDecision = PolicyDecision.ALLOW,
    enabled: bool = True,
    **overrides,
) -> SecurityPolicy:
    base = {
        "policy_id": policy_id,
        "name": name,
        "priority": priority,
        "decision": decision,
        "enabled": enabled,
    }
    base.update(overrides)
    return SecurityPolicy(**base)


# ---------------------------------------------------------------------------
# 1. PolicyCondition Tests
# ---------------------------------------------------------------------------

def test_policy_condition_supported_operators_and_paths():
    """Verify supported operators, path validation, and invalid path rejections."""
    # Valid operators
    for op in ("eq", "neq", "gt", "gte", "lt", "lte"):
        cond = PolicyCondition(field_path="transaction.amount", operator=op, value=500.0)
        assert cond.operator == op

    for op in ("in", "not_in"):
        cond = PolicyCondition(field_path="transaction.currency", operator=op, value=["USD", "EUR"])
        assert cond.operator == op
        assert isinstance(cond.value, tuple)

    # Unsupported operators
    for bad_op in ("regex", "like", "contains", "matches", "", "eval"):
        with pytest.raises(ValueError, match="Unsupported operator"):
            PolicyCondition(field_path="amount", operator=bad_op, value=100)

    # Invalid field paths
    for bad_path in ("", "   ", "amount..val", ".amount", "amount.", "amount-val", "1amount"):
        with pytest.raises(ValueError, match="field_path"):
            PolicyCondition(field_path=bad_path, operator="eq", value=100)

    # Valid dotted paths
    assert PolicyCondition(field_path="amount", operator="eq", value=10).field_path == "amount"
    assert PolicyCondition(field_path="user.profile.role", operator="eq", value="admin").field_path == "user.profile.role"


def test_policy_condition_operator_value_compatibility():
    """Verify operator-value type compatibility (e.g. 'in' requires sequence)."""
    # 'in' requires a collection
    with pytest.raises(ValueError, match="requires a collection value"):
        PolicyCondition(field_path="currency", operator="in", value=123)

    # 'gt' requires numeric
    with pytest.raises(ValueError, match="requires a numeric value"):
        PolicyCondition(field_path="amount", operator="gt", value=["not", "numeric"])

    # Boolean values must be rejected for numeric comparison operators
    for op in ("gt", "gte", "lt", "lte"):
        with pytest.raises(ValueError, match="excluding bool"):
            PolicyCondition(field_path="amount", operator=op, value=True)
        with pytest.raises(ValueError, match="excluding bool"):
            PolicyCondition(field_path="amount", operator=op, value=False)

        # Valid int and float values must still succeed
        cond_int = PolicyCondition(field_path="amount", operator=op, value=100)
        assert cond_int.value == 100
        cond_float = PolicyCondition(field_path="amount", operator=op, value=99.5)
        assert cond_float.value == 99.5


def test_policy_condition_recursive_nested_immutability():
    """Verify condition values are recursively frozen and reject mutation."""
    raw_list = ["admin", "compliance"]
    raw_dict = {"limits": {"daily": 10000}}

    cond_list = PolicyCondition(field_path="role", operator="in", value=raw_list)
    cond_dict = PolicyCondition(field_path="meta", operator="eq", value=raw_dict)

    # Mutating raw list post-creation must not alter condition
    raw_list.append("guest")
    assert cond_list.value == ("admin", "compliance")

    # Mutating frozen tuple raises AttributeError
    with pytest.raises(AttributeError):
        cond_list.value.append("malicious")

    # Mutating nested FrozenDict raises TypeError
    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        cond_dict.value["limits"]["daily"] = 999999


# ---------------------------------------------------------------------------
# 2. SecurityPolicy Model Tests
# ---------------------------------------------------------------------------

def test_security_policy_creation_and_defaults():
    """Verify valid policy creation and default fields."""
    policy = make_policy(
        policy_id="pol-1",
        name="Allow Low Risk",
        description="Allows transactions under 1000",
        priority=250,
        decision=PolicyDecision.ALLOW,
    )
    assert policy.policy_id == "pol-1"
    assert policy.name == "Allow Low Risk"
    assert policy.priority == 250
    assert policy.decision == PolicyDecision.ALLOW
    assert policy.target_agents == ("*",)
    assert policy.target_scopes == ("*",)
    assert policy.target_resources == ("*",)
    assert policy.conditions == ()
    assert policy.enabled is True
    assert policy.created_at.tzinfo == timezone.utc


def test_security_policy_validation_errors():
    """Verify empty ID/name, priority bounds, and invalid decisions."""
    # Empty ID / name
    with pytest.raises(ValueError, match="must be a non-empty string"):
        make_policy(policy_id="   ")

    with pytest.raises(ValueError, match="must be a non-empty string"):
        make_policy(name="")

    # Priority bounds (0 - 1000)
    with pytest.raises(ValueError):
        make_policy(priority=-1)

    with pytest.raises(ValueError):
        make_policy(priority=1001)

    # Valid priority boundaries
    assert make_policy(priority=0).priority == 0
    assert make_policy(priority=1000).priority == 1000

    # Decision validation
    with pytest.raises(ValueError, match="Invalid policy decision"):
        make_policy(decision="INVALID_DECISION")

    with pytest.raises(ValueError, match="Invalid decision type"):
        make_policy(decision=999)

    # Decision string coercion
    pol_str = make_policy(decision="BLOCK")
    assert pol_str.decision == PolicyDecision.BLOCK


def test_security_policy_timestamp_handling():
    """Verify naive timestamp rejection and UTC timezone normalization."""
    # Naive timestamp rejected
    naive_dt = datetime(2026, 1, 1, 10, 0, 0)
    with pytest.raises(ValueError, match="created_at must be timezone-aware"):
        make_policy(created_at=naive_dt)

    # Aware timestamp normalized to UTC
    aware_dt = datetime(2026, 1, 1, 15, 0, 0, tzinfo=timezone(timedelta(hours=5)))
    policy = make_policy(created_at=aware_dt)
    assert policy.created_at.tzinfo == timezone.utc
    assert policy.created_at == datetime(2026, 1, 1, 10, 0, 0, tzinfo=timezone.utc)


def test_security_policy_target_validation():
    """Verify target collections are immutable tuples and reject empty entries."""
    pol = make_policy(target_agents=["agent-1", "agent-2"])
    assert pol.target_agents == ("agent-1", "agent-2")
    assert isinstance(pol.target_agents, tuple)

    with pytest.raises(ValueError, match="Target items must be non-empty strings"):
        make_policy(target_agents=["agent-1", "  "])

    with pytest.raises(ValueError, match="Target collection cannot be empty"):
        make_policy(target_agents=[])


# ---------------------------------------------------------------------------
# 3. PolicyRegistry Tests
# ---------------------------------------------------------------------------

def test_policy_registry_operations():
    """Verify register, get, exists, and exception handling."""
    registry = PolicyRegistry()
    policy = make_policy("pol-alpha", "Alpha Policy")

    # Register & exists
    registry.register(policy)
    assert registry.exists("pol-alpha") is True
    assert registry.exists("unknown") is False

    # Get
    fetched = registry.get("pol-alpha")
    assert fetched.policy_id == "pol-alpha"
    assert fetched.name == "Alpha Policy"

    # Duplicate registration raises PolicyConflictError (and ValueError)
    with pytest.raises(PolicyConflictError, match="already registered"):
        registry.register(policy)

    with pytest.raises(ValueError, match="already registered"):
        registry.register(policy)

    # Unknown policy lookup raises PolicyNotFoundError (and KeyError)
    with pytest.raises(PolicyNotFoundError, match="not found"):
        registry.get("missing-policy")

    with pytest.raises(KeyError, match="not found"):
        registry.get("missing-policy")


def test_policy_registry_priority_ordering():
    """Verify policies are returned sorted by priority DESC with policy_id tie-breaker."""
    registry = PolicyRegistry()

    p_low = make_policy(policy_id="p-low", priority=10)
    p_high = make_policy(policy_id="p-high", priority=900)
    p_mid2 = make_policy(policy_id="p-mid-b", priority=500)
    p_mid1 = make_policy(policy_id="p-mid-a", priority=500)
    p_max = make_policy(policy_id="p-max", priority=1000)

    # Register in random order
    for p in (p_low, p_high, p_mid2, p_mid1, p_max):
        registry.register(p)

    ordered = registry.list_policies()
    ordered_ids = [p.policy_id for p in ordered]

    # Expected: p-max (1000), p-high (900), p-mid-a (500, a<b), p-mid-b (500), p-low (10)
    assert ordered_ids == ["p-max", "p-high", "p-mid-a", "p-mid-b", "p-low"]


def test_policy_registry_disabled_policies():
    """Verify enabled_only filtering preserves disabled policies when False."""
    registry = PolicyRegistry()
    p_enabled = make_policy("p-on", priority=100, enabled=True)
    p_disabled = make_policy("p-off", priority=200, enabled=False)

    registry.register(p_enabled)
    registry.register(p_disabled)

    all_policies = registry.list_policies(enabled_only=False)
    assert len(all_policies) == 2

    enabled_only = registry.list_policies(enabled_only=True)
    assert len(enabled_only) == 1
    assert enabled_only[0].policy_id == "p-on"


def test_policy_registry_isolation():
    """Verify separate registry instances do not share state."""
    reg1 = PolicyRegistry()
    reg2 = PolicyRegistry()

    reg1.register(make_policy("p-1"))
    assert reg1.exists("p-1") is True
    assert reg2.exists("p-1") is False


def test_policy_registry_mutation_protection():
    """Verify deep-copy isolation prevents mutation of stored policies."""
    registry = PolicyRegistry()
    cond = PolicyCondition(field_path="amount", operator="lt", value=1000)
    original = make_policy(policy_id="p-sec", conditions=[cond])
    registry.register(original)

    # Modifying retrieved list does not affect registry
    listed = registry.list_policies()
    listed.clear()
    assert registry.exists("p-sec") is True

    # Retrieved policy conditions are immutable
    fetched = registry.get("p-sec")
    assert len(fetched.conditions) == 1
    with pytest.raises(AttributeError):
        fetched.conditions.append(cond)
