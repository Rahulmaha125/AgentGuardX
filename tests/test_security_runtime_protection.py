"""Tests for security.runtime_protection - Phase 3 Module 5."""

import pytest

from security.advanced_trust import AdvancedTrustLevel, AdvancedTrustManager
from security.risk_intelligence import DynamicRiskIntelligenceEngine, RiskLevel
from security.runtime_protection import (
    ExecutionDecision,
    ExecutionPolicy,
    ExecutionResult,
    RuntimeProtectionEngine,
    RuntimeProtectionError,
)


# ---------------------------------------------------------------------------
# Engine defaults
# ---------------------------------------------------------------------------


def test_default_deny():
    eng = RuntimeProtectionEngine()
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="any_tool"
    )
    assert result.decision == ExecutionDecision.BLOCKED
    assert result.is_blocked


def test_default_policy_applied():
    eng = RuntimeProtectionEngine(
        default_policy=ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
        )
    )
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert result.decision == ExecutionDecision.ALLOWED


# ---------------------------------------------------------------------------
# Policy: allowlist / denylist
# ---------------------------------------------------------------------------


def test_allowlist_permits_listed_tool():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a", "tool_b"},
        )
    )
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert result.decision == ExecutionDecision.ALLOWED


def test_allowlist_blocks_unlisted_tool():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
        )
    )
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_b"
    )
    assert result.decision == ExecutionDecision.BLOCKED


def test_denylist_overrides_allowlist():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a", "tool_b"},
            denied_tools={"tool_b"},
        )
    )
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_b"
    )
    assert result.decision == ExecutionDecision.BLOCKED


def test_empty_allowlist_blocks_all():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools=set(),
        )
    )
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert result.decision == ExecutionDecision.BLOCKED


# ---------------------------------------------------------------------------
# Policy: resource limits
# ---------------------------------------------------------------------------


def test_max_call_depth_enforced():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
            max_call_depth=2,
        )
    )
    ok = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a", call_depth=1
    )
    assert ok.decision == ExecutionDecision.ALLOWED
    deep = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a", call_depth=3
    )
    assert deep.decision == ExecutionDecision.BLOCKED


def test_max_execution_seconds_enforced():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
            max_execution_seconds=10.0,
        )
    )
    ok = eng.evaluate_execution(
        agent_id="agent-1",
        organization_id="org-1",
        tool_name="tool_a",
        estimated_seconds=5.0,
    )
    assert ok.decision == ExecutionDecision.ALLOWED
    too_long = eng.evaluate_execution(
        agent_id="agent-1",
        organization_id="org-1",
        tool_name="tool_a",
        estimated_seconds=60.0,
    )
    assert too_long.decision == ExecutionDecision.BLOCKED


# ---------------------------------------------------------------------------
# Risk gating
# ---------------------------------------------------------------------------


def test_trusted_low_risk_agent_allowed():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    trust.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.95,
        reason="clean", updated_by="sys",
    )
    risk = DynamicRiskIntelligenceEngine(trust_manager=trust)
    eng = RuntimeProtectionEngine(
        trust_manager=trust, risk_engine=risk,
        default_policy=ExecutionPolicy(
            agent_id="agent-1", organization_id="org-1", allowed_tools={"tool_a"}
        ),
    )
    # high trust => low risk => allowed
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert result.decision == ExecutionDecision.ALLOWED


# ---------------------------------------------------------------------------
# Trust gating: untrusted blocked
# ---------------------------------------------------------------------------


def test_untrusted_agent_blocked():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    # trust stays 0.0 => UNTRUSTED
    eng = RuntimeProtectionEngine(
        trust_manager=trust,
        default_policy=ExecutionPolicy(
            agent_id="agent-1", organization_id="org-1", allowed_tools={"tool_a"}
        ),
    )
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert result.decision == ExecutionDecision.BLOCKED


# ---------------------------------------------------------------------------
# Concurrency and daily quota
# ---------------------------------------------------------------------------


def test_max_concurrent_executions():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
            max_concurrent_executions=1,
        )
    )
    # first allowed (concurrency 0 < 1)
    r1 = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert r1.decision == ExecutionDecision.ALLOWED
    eng.execution_started(agent_id="agent-1", organization_id="org-1")
    # now concurrency 1 >= max 1 => blocked
    r2 = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    assert r2.decision == ExecutionDecision.BLOCKED
    eng.execution_completed(agent_id="agent-1", organization_id="org-1")


# ---------------------------------------------------------------------------
# Decision history
# ---------------------------------------------------------------------------


def test_decision_history():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
        )
    )
    eng.evaluate_execution(agent_id="agent-1", organization_id="org-1", tool_name="tool_a")
    eng.evaluate_execution(agent_id="agent-1", organization_id="org-1", tool_name="tool_b")
    history = eng.get_decision_history(
        agent_id="agent-1", organization_id="org-1"
    )
    assert len(history) == 2
    assert history[0].tool_name == "tool_b"  # most recent first


def test_blocked_count():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
        )
    )
    eng.evaluate_execution(agent_id="agent-1", organization_id="org-1", tool_name="tool_a")
    eng.evaluate_execution(agent_id="agent-1", organization_id="org-1", tool_name="tool_b")
    eng.evaluate_execution(agent_id="agent-1", organization_id="org-1", tool_name="tool_c")
    assert eng.get_blocked_count(
        agent_id="agent-1", organization_id="org-1"
    ) == 2


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_organization_isolation():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
        )
    )
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-2",
            allowed_tools=set(),
        )
    )
    r1 = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    r2 = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-2", tool_name="tool_a"
    )
    assert r1.decision == ExecutionDecision.ALLOWED
    assert r2.decision == ExecutionDecision.BLOCKED


# ---------------------------------------------------------------------------
# Result never grants implicitly
# ---------------------------------------------------------------------------


def test_result_no_implicit_grant():
    eng = RuntimeProtectionEngine()
    result = eng.evaluate_execution(
        agent_id="agent-1", organization_id="org-1", tool_name="tool_a"
    )
    # No decision means ALLOWED implicitly; only explicit ALLOWED counts.
    assert result.decision == ExecutionDecision.BLOCKED
