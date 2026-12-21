"""Tests for AgentGuard Deterministic Security Policy Engine."""

from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from security.engine import (
    ApprovalRequirement,
    SecurityDecisionOutput,
    SecurityPolicyEngine,
    evaluate_condition,
    resolve_field_path,
    sanitize_context,
)
from security.enums import PermissionScope, PolicyDecision
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy


# ---------------------------------------------------------------------------
# Test Fixtures & Helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def engine_setup():
    """Sets up an isolated environment with AgentRegistry, PermissionRegistry, and PolicyRegistry."""
    agent_reg = AgentRegistry()
    perm_reg = PermissionRegistry()
    policy_reg = PolicyRegistry()

    # Active agent with allowed tools
    agent = AgentDefinition(
        agent_id="analyst-1",
        name="Security Analyst 1",
        role="investigator",
        capabilities=["transaction_investigation"],
        allowed_tools=["fetch_history", "flag_transaction"],
        status=AgentStatus.ACTIVE,
    )
    agent_reg.register(agent)

    # Inactive agent
    inactive_agent = AgentDefinition(
        agent_id="inactive-1",
        name="Inactive Analyst",
        role="investigator",
        capabilities=["transaction_investigation"],
        allowed_tools=["fetch_history"],
        status=AgentStatus.INACTIVE,
    )
    agent_reg.register(inactive_agent)

    # Permissions for analyst-1
    p_fetch = Permission(
        permission_id="perm-fetch",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        constraints={"max_amount": 50000},
    )
    p_flag = Permission(
        permission_id="perm-flag",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="flag_transaction",
    )
    perm_reg.register(
        AgentPermissionProfile(
            agent_id="analyst-1",
            permissions=[p_fetch, p_flag],
        )
    )

    engine = SecurityPolicyEngine(agent_reg, perm_reg, policy_reg)
    return engine, agent_reg, perm_reg, policy_reg


def make_policy(
    policy_id: str,
    name: str = "Test Policy",
    priority: int = 100,
    decision: PolicyDecision = PolicyDecision.ALLOW,
    enabled: bool = True,
    target_agents: tuple[str, ...] = ("*",),
    target_scopes: tuple[str, ...] = ("*",),
    target_resources: tuple[str, ...] = ("*",),
    conditions: tuple[PolicyCondition, ...] = (),
    description: str | None = None,
) -> SecurityPolicy:
    return SecurityPolicy(
        policy_id=policy_id,
        name=name,
        priority=priority,
        decision=decision,
        enabled=enabled,
        target_agents=target_agents,
        target_scopes=target_scopes,
        target_resources=target_resources,
        conditions=conditions,
        description=description or f"Policy {policy_id}",
    )


# ---------------------------------------------------------------------------
# 1. Models: ApprovalRequirement & SecurityDecisionOutput Tests
# ---------------------------------------------------------------------------

def test_approval_requirement_model():
    """Verify ApprovalRequirement field validation and optional ticket_id."""
    req = ApprovalRequirement(required_role="security_lead", reason="Amount exceeds threshold")
    assert req.required_role == "security_lead"
    assert req.reason == "Amount exceeds threshold"
    assert req.ticket_id is None

    req_with_ticket = ApprovalRequirement(
        ticket_id="TICKET-1234",
        required_role="admin",
        reason="Manual sign-off required",
    )
    assert req_with_ticket.ticket_id == "TICKET-1234"

    # Reject empty required_role or reason
    with pytest.raises(ValueError, match="must be a non-empty string"):
        ApprovalRequirement(required_role="   ", reason="some reason")

    with pytest.raises(ValueError, match="must be a non-empty string"):
        ApprovalRequirement(required_role="admin", reason="")

    # Reject empty ticket_id if supplied
    with pytest.raises(ValueError, match="must be a non-empty string"):
        ApprovalRequirement(ticket_id="  ", required_role="admin", reason="valid")


def test_security_decision_output_validation_and_immutability():
    """Verify SecurityDecisionOutput fields, UTC normalization, and context immutability."""
    output = SecurityDecisionOutput(
        request_id="req-1",
        decision=PolicyDecision.ALLOW,
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Permitted by default policy",
        context_snapshot={"amount": 100, "tags": ["a", "b"], "meta": {"dept": "sec"}},
    )
    assert output.decision == PolicyDecision.ALLOW
    assert output.timestamp.tzinfo == timezone.utc
    assert isinstance(output.context_snapshot, FrozenDict)

    # Context snapshot is recursively frozen
    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        output.context_snapshot["amount"] = 999

    with pytest.raises(AttributeError):
        output.context_snapshot["tags"].append("c")

    with pytest.raises(TypeError, match="FrozenDict is immutable"):
        output.context_snapshot["meta"]["dept"] = "hacked"

    # Naive timestamp is rejected
    naive_dt = datetime(2026, 1, 1, 12, 0, 0)
    with pytest.raises(ValueError, match="timestamp must be timezone-aware"):
        SecurityDecisionOutput(
            request_id="req-2",
            decision=PolicyDecision.BLOCK,
            agent_id="analyst-1",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="fetch_history",
            reason="Blocked",
            timestamp=naive_dt,
        )


def test_context_sanitization_redacts_credentials():
    """Verify sensitive keys are redacted from context snapshot."""
    raw_ctx = {
        "amount": 500,
        "api_key": "secret_key_123",
        "nested": {"user_password": "plain_password", "safe_field": "visible"},
        "token_list": ["bearer_xyz"],
    }
    output = SecurityDecisionOutput(
        request_id="req-clean",
        decision=PolicyDecision.ALLOW,
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Allowed",
        context_snapshot=raw_ctx,
    )
    assert output.context_snapshot["api_key"] == "[REDACTED]"
    assert output.context_snapshot["nested"]["user_password"] == "[REDACTED]"
    assert output.context_snapshot["nested"]["safe_field"] == "visible"
    assert output.context_snapshot["amount"] == 500


# ---------------------------------------------------------------------------
# 2. Condition Evaluation & Field Path Resolution Tests
# ---------------------------------------------------------------------------

def test_resolve_field_path():
    """Verify safe dot-path resolution on nested dicts and missing paths."""
    context = {
        "amount": 1000,
        "transaction": {"currency": "USD", "details": {"score": 0.85}},
    }
    found, val = resolve_field_path(context, "amount")
    assert found is True and val == 1000

    found, val = resolve_field_path(context, "transaction.currency")
    assert found is True and val == "USD"

    found, val = resolve_field_path(context, "transaction.details.score")
    assert found is True and val == 0.85

    # Missing paths
    assert resolve_field_path(context, "nonexistent") == (False, None)
    assert resolve_field_path(context, "transaction.missing") == (False, None)
    assert resolve_field_path(context, "transaction.details.missing.deep") == (False, None)
    assert resolve_field_path({}, "amount") == (False, None)


def test_evaluate_condition_all_operators():
    """Verify all 8 operators evaluate deterministically."""
    ctx = {
        "amount": 2500,
        "currency": "USD",
        "score": 0.9,
        "country": "US",
        "tags": ["retail", "online"],
    }

    # eq & neq
    assert evaluate_condition(PolicyCondition(field_path="currency", operator="eq", value="USD"), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="currency", operator="eq", value="EUR"), ctx) is False
    assert evaluate_condition(PolicyCondition(field_path="currency", operator="neq", value="EUR"), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="currency", operator="neq", value="USD"), ctx) is False

    # gt, gte, lt, lte
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="gt", value=2000), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="gt", value=3000), ctx) is False
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="gte", value=2500), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="lt", value=3000), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="lt", value=2500), ctx) is False
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="lte", value=2500), ctx) is True

    # in & not_in
    assert evaluate_condition(PolicyCondition(field_path="country", operator="in", value=["US", "CA"]), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="country", operator="in", value=["GB", "FR"]), ctx) is False
    assert evaluate_condition(PolicyCondition(field_path="country", operator="not_in", value=["GB", "FR"]), ctx) is True
    assert evaluate_condition(PolicyCondition(field_path="country", operator="not_in", value=["US", "CA"]), ctx) is False


def test_evaluate_condition_fail_closed_edge_cases():
    """Verify missing paths, type incompatibilities, and boolean comparisons fail closed."""
    ctx = {"amount": 500, "is_flagged": True, "code": "ABC"}

    # Missing path fails closed (returns False)
    assert evaluate_condition(PolicyCondition(field_path="missing_field", operator="eq", value=500), ctx) is False

    # Comparison against incompatible types fails closed
    assert evaluate_condition(PolicyCondition(field_path="code", operator="gt", value=100), ctx) is False

    # Boolean values are NOT treated as numeric in gt/gte/lt/lte
    assert evaluate_condition(PolicyCondition(field_path="is_flagged", operator="gt", value=0), ctx) is False
    assert evaluate_condition(PolicyCondition(field_path="is_flagged", operator="gte", value=1), ctx) is False

    # True == 1 equality must fail closed (boolean vs numeric guard)
    assert evaluate_condition(PolicyCondition(field_path="is_flagged", operator="eq", value=1), ctx) is False
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="eq", value=True), ctx) is False

    # None context fails closed
    assert evaluate_condition(PolicyCondition(field_path="amount", operator="eq", value=500), None) is False


# ---------------------------------------------------------------------------
# 3. SecurityPolicyEngine Evaluation Tests
# ---------------------------------------------------------------------------

def test_engine_valid_identity_matching_allow(engine_setup):
    """Verify that a valid identity with a matching ALLOW policy produces an ALLOW decision."""
    engine, _, _, policy_reg = engine_setup
    policy_reg.register(
        make_policy(
            policy_id="allow-fetch",
            priority=100,
            decision=PolicyDecision.ALLOW,
            target_resources=("fetch_history",),
        )
    )
    result = engine.evaluate(
        request_id="req-101",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        context={"amount": 1000},
    )
    assert result.decision == PolicyDecision.ALLOW
    assert result.policy_id == "allow-fetch"
    assert result.agent_id == "analyst-1"
    assert result.resource == "fetch_history"
    assert "Allowed by policy" in result.reason


def test_engine_identity_rejection_returns_block(engine_setup):
    """Verify that identity verification failures immediately produce BLOCK without policy evaluation."""
    engine, _, _, policy_reg = engine_setup
    # Add a global allow policy
    policy_reg.register(make_policy("global-allow", priority=1000, decision=PolicyDecision.ALLOW))

    # 1. Unknown agent
    res_unknown = engine.evaluate("req-1", "unknown-agent", PermissionScope.TOOL_EXECUTE, "fetch_history")
    assert res_unknown.decision == PolicyDecision.BLOCK
    assert "not registered in AgentRegistry" in res_unknown.reason
    assert res_unknown.policy_id is None

    # 2. Inactive agent
    res_inactive = engine.evaluate("req-2", "inactive-1", PermissionScope.TOOL_EXECUTE, "fetch_history")
    assert res_inactive.decision == PolicyDecision.BLOCK
    assert "is inactive" in res_inactive.reason
    assert res_inactive.policy_id is None

    # 3. Tool outside allowed_tools boundary
    res_tool = engine.evaluate("req-3", "analyst-1", PermissionScope.TOOL_EXECUTE, "unauthorized_tool")
    assert res_tool.decision == PolicyDecision.BLOCK
    assert "allowed_tools boundary" in res_tool.reason
    assert res_tool.policy_id is None

    # 4. Explicit permission constraint violation
    res_perm = engine.evaluate(
        "req-4", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", context={"amount": 999999}
    )
    assert res_perm.decision == PolicyDecision.BLOCK
    assert "Permission constraint evaluation failed" in res_perm.reason


def test_engine_matching_block_policy(engine_setup):
    """Verify that a matching policy with decision=BLOCK blocks the request."""
    engine, _, _, policy_reg = engine_setup
    policy_reg.register(
        make_policy(
            policy_id="block-flag",
            priority=200,
            decision=PolicyDecision.BLOCK,
            target_resources=("flag_transaction",),
            description="Transaction flagging temporarily suspended",
        )
    )
    result = engine.evaluate(
        request_id="req-201",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="flag_transaction",
    )
    assert result.decision == PolicyDecision.BLOCK
    assert result.policy_id == "block-flag"
    assert "Transaction flagging temporarily suspended" in result.reason


def test_engine_require_approval_decision(engine_setup):
    """Verify that REQUIRE_APPROVAL attaches ApprovalRequirement and returns approval decision."""
    engine, _, _, policy_reg = engine_setup
    cond = PolicyCondition(field_path="amount", operator="gt", value=10000)
    policy_reg.register(
        make_policy(
            policy_id="approval-high-amount",
            priority=300,
            decision=PolicyDecision.REQUIRE_APPROVAL,
            conditions=(cond,),
            description="High value transaction requires supervisor authorization",
        )
    )
    result = engine.evaluate(
        request_id="req-appr-1",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        context={"amount": 25000},
    )
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL
    assert result.policy_id == "approval-high-amount"
    assert result.approval_requirement is not None
    assert result.approval_requirement.required_role == "security_admin"
    assert "High value transaction" in result.approval_requirement.reason


def test_engine_default_deny_when_no_policy_matches(engine_setup):
    """Verify default-deny when no policies exist or none match."""
    engine, _, _, _ = engine_setup
    result = engine.evaluate(
        request_id="req-none",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        context={"amount": 100},
    )
    assert result.decision == PolicyDecision.BLOCK
    assert result.policy_id is None
    assert "Default deny" in result.reason


def test_engine_disabled_policy_is_ignored(engine_setup):
    """Verify that disabled policies are never evaluated."""
    engine, _, _, policy_reg = engine_setup
    policy_reg.register(
        make_policy(
            policy_id="disabled-allow",
            priority=500,
            decision=PolicyDecision.ALLOW,
            enabled=False,
        )
    )
    # With only disabled policy registered, default-deny must trigger
    result = engine.evaluate(
        request_id="req-dis",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        context={"amount": 100},
    )
    assert result.decision == PolicyDecision.BLOCK
    assert "Default deny" in result.reason


def test_engine_exact_and_wildcard_target_matching(engine_setup):
    """Verify exact targeting vs wildcard '*' matching."""
    engine, _, _, policy_reg = engine_setup

    # Wildcard agent, specific resource
    policy_reg.register(
        make_policy(
            policy_id="pol-wildcard-agent",
            priority=100,
            decision=PolicyDecision.ALLOW,
            target_agents=("*",),
            target_resources=("fetch_history",),
        )
    )
    res_wildcard = engine.evaluate("req-w", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", {"amount": 10})
    assert res_wildcard.decision == PolicyDecision.ALLOW
    assert res_wildcard.policy_id == "pol-wildcard-agent"

    # Specific agent mismatch
    policy_reg.register(
        make_policy(
            policy_id="pol-specific-other",
            priority=200,
            decision=PolicyDecision.BLOCK,
            target_agents=("other-agent",),
        )
    )
    # The higher priority policy for "other-agent" should not match "analyst-1"
    res_specific = engine.evaluate("req-s", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", {"amount": 10})
    assert res_specific.decision == PolicyDecision.ALLOW
    assert res_specific.policy_id == "pol-wildcard-agent"


def test_engine_higher_priority_takes_precedence(engine_setup):
    """Verify that a higher priority policy overrides a lower priority policy."""
    engine, _, _, policy_reg = engine_setup
    # Priority 100: ALLOW
    policy_reg.register(make_policy("pol-low-allow", priority=100, decision=PolicyDecision.ALLOW))
    # Priority 200: BLOCK
    policy_reg.register(make_policy("pol-high-block", priority=200, decision=PolicyDecision.BLOCK))

    result = engine.evaluate("req-prio", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", {"amount": 100})
    assert result.decision == PolicyDecision.BLOCK
    assert result.policy_id == "pol-high-block"


def test_engine_lower_priority_allow_cannot_override_higher_block(engine_setup):
    """Verify that a lower priority ALLOW cannot override higher priority BLOCK."""
    engine, _, _, policy_reg = engine_setup
    policy_reg.register(make_policy("high-block", priority=800, decision=PolicyDecision.BLOCK))
    policy_reg.register(make_policy("low-allow", priority=400, decision=PolicyDecision.ALLOW))

    result = engine.evaluate("req-prio-rev", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", {"amount": 100})
    assert result.decision == PolicyDecision.BLOCK
    assert result.policy_id == "high-block"


def test_engine_equal_priority_restrictive_precedence(engine_setup):
    """Verify tie-breaking rule at equal priority: BLOCK > REQUIRE_APPROVAL > ALLOW."""
    engine, _, _, policy_reg = engine_setup

    # Register equal priority ALLOW and REQUIRE_APPROVAL
    p_allow = make_policy("p-eq-allow", priority=500, decision=PolicyDecision.ALLOW)
    p_appr = make_policy("p-eq-appr", priority=500, decision=PolicyDecision.REQUIRE_APPROVAL)
    policy_reg.register(p_allow)
    policy_reg.register(p_appr)

    # REQUIRE_APPROVAL beats ALLOW
    res_appr_beats_allow = engine.evaluate("req-tie-1", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", {"amount": 100})
    assert res_appr_beats_allow.decision == PolicyDecision.REQUIRE_APPROVAL

    # Register equal priority BLOCK
    p_block = make_policy("p-eq-block", priority=500, decision=PolicyDecision.BLOCK)
    policy_reg.register(p_block)

    # BLOCK beats both REQUIRE_APPROVAL and ALLOW
    res_block_beats_all = engine.evaluate("req-tie-2", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", {"amount": 100})
    assert res_block_beats_all.decision == PolicyDecision.BLOCK


def test_engine_deterministic_regardless_of_insertion_order():
    """Verify that order of policy registration does not alter evaluation outcome."""
    p_allow = make_policy("p-allow", priority=300, decision=PolicyDecision.ALLOW)
    p_block = make_policy("p-block", priority=300, decision=PolicyDecision.BLOCK)

    # Setup 1: register ALLOW then BLOCK
    agent_reg1 = AgentRegistry()
    perm_reg1 = PermissionRegistry()
    policy_reg1 = PolicyRegistry()
    agent_reg1.register(make_test_agent("analyst-1"))
    perm_reg1.register(AgentPermissionProfile(agent_id="analyst-1", permissions=[Permission(permission_id="p", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_history")]))
    policy_reg1.register(p_allow)
    policy_reg1.register(p_block)
    engine1 = SecurityPolicyEngine(agent_reg1, perm_reg1, policy_reg1)
    res1 = engine1.evaluate("req-1", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history")

    # Setup 2: register BLOCK then ALLOW
    agent_reg2 = AgentRegistry()
    perm_reg2 = PermissionRegistry()
    policy_reg2 = PolicyRegistry()
    agent_reg2.register(make_test_agent("analyst-1"))
    perm_reg2.register(AgentPermissionProfile(agent_id="analyst-1", permissions=[Permission(permission_id="p", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_history")]))
    policy_reg2.register(p_block)
    policy_reg2.register(p_allow)
    engine2 = SecurityPolicyEngine(agent_reg2, perm_reg2, policy_reg2)
    res2 = engine2.evaluate("req-1", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history")

    assert res1.decision == PolicyDecision.BLOCK
    assert res2.decision == PolicyDecision.BLOCK
    assert res1.decision == res2.decision


def test_engine_fail_closed_on_unexpected_error(engine_setup):
    """Verify that unexpected exceptions inside evaluation fail closed to BLOCK."""
    engine, _, _, policy_reg = engine_setup
    policy_reg.register(make_policy("p-crash", priority=100, decision=PolicyDecision.ALLOW))

    # Mock list_policies to raise an unexpected runtime error
    with patch.object(policy_reg, "list_policies", side_effect=RuntimeError("Database corruption simulator")):
        result = engine.evaluate(
            request_id="req-crash",
            agent_id="analyst-1",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="fetch_history",
            context={"amount": 100},
        )
        assert result.decision == PolicyDecision.BLOCK
        assert "Fail-closed: Unexpected security evaluation error" in result.reason
        assert result.decision != PolicyDecision.ALLOW


def test_engine_nested_condition_path_evaluation(engine_setup):
    """Verify deep dotted field paths evaluated inside engine."""
    engine, _, _, policy_reg = engine_setup
    cond = PolicyCondition(
        field_path="transaction.analysis.risk_score",
        operator="lt",
        value=0.75,
    )
    policy_reg.register(
        make_policy(
            policy_id="low-risk-score-allow",
            priority=200,
            decision=PolicyDecision.ALLOW,
            conditions=(cond,),
        )
    )

    # Context with matching nested score (< 0.75)
    ctx_pass = {"transaction": {"analysis": {"risk_score": 0.45}}, "amount": 100}
    res_pass = engine.evaluate("req-deep-1", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", ctx_pass)
    assert res_pass.decision == PolicyDecision.ALLOW

    # Context with failing nested score (>= 0.75) -> default deny
    ctx_fail = {"transaction": {"analysis": {"risk_score": 0.90}}, "amount": 100}
    res_fail = engine.evaluate("req-deep-2", "analyst-1", PermissionScope.TOOL_EXECUTE, "fetch_history", ctx_fail)
    assert res_fail.decision == PolicyDecision.BLOCK
    assert "Default deny" in res_fail.reason


# ---------------------------------------------------------------------------
# 4. Audit Regression Tests: Resource, Scope, Nested Context, & Tie-Breaking
# ---------------------------------------------------------------------------

def test_engine_empty_or_whitespace_or_none_resource_fails_closed(engine_setup):
    """Verify empty, whitespace-only, and None resource inputs return BLOCK without crashing."""
    engine, _, _, policy_reg = engine_setup
    policy_reg.register(make_policy("global-allow", priority=1000, decision=PolicyDecision.ALLOW))

    # Empty string resource
    res_empty = engine.evaluate(
        request_id="req-res-empty",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="",
    )
    assert res_empty.decision == PolicyDecision.BLOCK
    assert res_empty.resource == "unknown"
    assert "Invalid or empty resource" in res_empty.reason

    # Whitespace-only resource
    res_ws = engine.evaluate(
        request_id="req-res-ws",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="   ",
    )
    assert res_ws.decision == PolicyDecision.BLOCK
    assert res_ws.resource == "unknown"
    assert "Invalid or empty resource" in res_ws.reason

    # None resource
    res_none = engine.evaluate(
        request_id="req-res-none",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource=None,  # type: ignore[arg-type]
    )
    assert res_none.decision == PolicyDecision.BLOCK
    assert res_none.resource == "unknown"
    assert "Invalid or empty resource" in res_none.reason


def test_engine_invalid_scope_fails_closed_without_coercion(engine_setup):
    """Verify unknown scope strings and unsupported types return BLOCK without being coerced to TOOL_EXECUTE."""
    engine, _, _, policy_reg = engine_setup
    # Register an open allow policy for analyst-1 and fetch_history
    policy_reg.register(
        make_policy(
            policy_id="allow-all",
            priority=1000,
            decision=PolicyDecision.ALLOW,
            target_resources=("fetch_history",),
        )
    )

    # 1. Unknown scope string
    res_str = engine.evaluate(
        request_id="req-scope-str",
        agent_id="analyst-1",
        scope="unrecognized:scope",
        resource="fetch_history",
        context={"amount": 100},
    )
    assert res_str.decision == PolicyDecision.BLOCK
    assert "Invalid scope 'unrecognized:scope'" in res_str.reason
    assert res_str.policy_id is None

    # 2. Unsupported scope type (e.g., int, None)
    res_type = engine.evaluate(
        request_id="req-scope-type",
        agent_id="analyst-1",
        scope=12345,  # type: ignore[arg-type]
        resource="fetch_history",
        context={"amount": 100},
    )
    assert res_type.decision == PolicyDecision.BLOCK
    assert "Unsupported scope type: int" in res_type.reason
    assert res_type.policy_id is None

    res_none = engine.evaluate(
        request_id="req-scope-none",
        agent_id="analyst-1",
        scope=None,  # type: ignore[arg-type]
        resource="fetch_history",
        context={"amount": 100},
    )
    assert res_none.decision == PolicyDecision.BLOCK
    assert "Unsupported scope type: NoneType" in res_none.reason


def test_engine_invalid_scope_does_not_invoke_policy_evaluation(engine_setup):
    """Verify that policy evaluation is never performed when scope is invalid."""
    engine, _, _, policy_reg = engine_setup
    with patch.object(policy_reg, "list_policies") as mock_list:
        res = engine.evaluate(
            request_id="req-no-eval",
            agent_id="analyst-1",
            scope="bogus_scope",
            resource="fetch_history",
        )
        assert res.decision == PolicyDecision.BLOCK
        mock_list.assert_not_called()


def test_context_sanitization_nested_sequences():
    """Verify recursive sanitization inside nested sequences of dictionaries without modifying original."""
    raw_ctx = {
        "records": [
            [
                {"api_key": "secret-key-1", "user_token": "token-1", "note": "safe-1"},
                {"user_password": "plain-password", "level": 2},
            ]
        ],
        "metadata": (
            {"secret": "hush", "public_id": "pub-123"},
        ),
    }

    sanitized = sanitize_context(raw_ctx)

    # Verify nested sequence redaction
    assert sanitized["records"][0][0]["api_key"] == "[REDACTED]"
    assert sanitized["records"][0][0]["user_token"] == "[REDACTED]"
    assert sanitized["records"][0][0]["note"] == "safe-1"
    assert sanitized["records"][0][1]["user_password"] == "[REDACTED]"
    assert sanitized["records"][0][1]["level"] == 2
    assert sanitized["metadata"][0]["secret"] == "[REDACTED]"
    assert sanitized["metadata"][0]["public_id"] == "pub-123"

    # Verify original dictionary is untouched (not mutated)
    assert raw_ctx["records"][0][0]["api_key"] == "secret-key-1"
    assert raw_ctx["records"][0][0]["user_token"] == "token-1"
    assert raw_ctx["records"][0][1]["user_password"] == "plain-password"
    assert raw_ctx["metadata"][0]["secret"] == "hush"


def test_engine_equal_priority_allow_policies_tie_breaking(engine_setup):
    """Verify deterministic tie-breaking among equal priority ALLOW policies using policy_id ascending."""
    engine, _, _, policy_reg = engine_setup

    pol_b = make_policy(policy_id="pol-b-allow", name="Policy B", priority=500, decision=PolicyDecision.ALLOW)
    pol_a = make_policy(policy_id="pol-a-allow", name="Policy A", priority=500, decision=PolicyDecision.ALLOW)

    # Register in reverse order (B then A)
    policy_reg.register(pol_b)
    policy_reg.register(pol_a)

    result = engine.evaluate(
        request_id="req-tie-allow",
        agent_id="analyst-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        context={"amount": 100},
    )
    assert result.decision == PolicyDecision.ALLOW
    # "pol-a-allow" < "pol-b-allow" alphabetically, so A must win deterministically
    assert result.policy_id == "pol-a-allow"
    assert "Policy A" in result.reason


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def make_test_agent(agent_id: str) -> AgentDefinition:
    return AgentDefinition(
        agent_id=agent_id,
        name=f"Agent {agent_id}",
        role="investigator",
        capabilities=["transaction_investigation"],
        allowed_tools=["fetch_history"],
        status=AgentStatus.ACTIVE,
    )
