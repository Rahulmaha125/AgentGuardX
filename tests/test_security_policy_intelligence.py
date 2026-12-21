"""Tests for security.policy_intelligence - Phase 3 Module 8."""

import pytest

from security.advanced_trust import AdvancedTrustLevel, AdvancedTrustManager
from security.contracts import PermissionScope, SecurityRequest, create_security_request
from security.enums import PolicyDecision
from security.policy_intelligence import (
    PolicyRecommendationAction,
    SecurityPolicy,
    SecurityPolicyIntelligenceEngine,
)
from security.risk_intelligence import DynamicRiskIntelligenceEngine, RiskLevel


# ---------------------------------------------------------------------------
# Default deny
# ---------------------------------------------------------------------------


def test_default_deny_no_matching_policy():
    eng = SecurityPolicyIntelligenceEngine()
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.BLOCK
    assert result.is_blocked
    assert "default deny" in result.reason.lower()


# ---------------------------------------------------------------------------
# ALLOW policy
# ---------------------------------------------------------------------------


def test_allow_policy_permits():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.ALLOW
    assert result.is_allowed


def test_allow_policy_blocks_different_tool():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_b",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# BLOCK policy (most restrictive wins)
# ---------------------------------------------------------------------------


def test_block_policy_blocks():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="block-tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.BLOCK,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# REQUIRE_APPROVAL
# ---------------------------------------------------------------------------


def test_require_approval():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="approve-tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL


# ---------------------------------------------------------------------------
# Priority tie-breaking
# ---------------------------------------------------------------------------


def test_higher_priority_wins_on_tie():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="low-prio-allow",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
            priority=0,
        )
    )
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="high-prio-block",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.BLOCK,
            priority=10,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Resource pattern prefix match
# ---------------------------------------------------------------------------


def test_resource_prefix_match():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-data-prefix",
            scope=PermissionScope.DATA_READ,
            resource_pattern="data:",
            decision=PolicyDecision.ALLOW,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.DATA_READ, resource="data:read/file1",
    )
    result = eng.evaluate(request=req)
    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Conflict detection
# ---------------------------------------------------------------------------


def test_conflict_detected():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="block-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.BLOCK,
        )
    )
    conflicts = eng.detect_conflicts(organization_id="org-1")
    assert len(conflicts) == 1
    assert conflicts[0].severity.value == "CRITICAL"


def test_no_conflict_same_decision():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a-1",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a-2",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    conflicts = eng.detect_conflicts(organization_id="org-1")
    assert len(conflicts) == 0


# ---------------------------------------------------------------------------
# Recommendations based on risk/trust
# ---------------------------------------------------------------------------


def test_low_risk_no_tighten_recommendation():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    trust.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.95,
        reason="clean", updated_by="sys",
    )
    risk = DynamicRiskIntelligenceEngine(trust_manager=trust)
    eng = SecurityPolicyIntelligenceEngine(
        trust_manager=trust, risk_engine=risk,
    )
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    recs = eng.recommend_adjustments(
        organization_id="org-1", agent_id="agent-1"
    )
    # high trust => low risk => no add-require-approval recommendation
    assert not any(
        r.action == PolicyRecommendationAction.ADD_REQUIRE_APPROVAL for r in recs
    )


def test_untrusted_recommends_monitor():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    # trust 0.0 => UNTRUSTED
    eng = SecurityPolicyIntelligenceEngine(trust_manager=trust)
    recs = eng.recommend_adjustments(
        organization_id="org-1", agent_id="agent-1"
    )
    assert any(
        r.action == PolicyRecommendationAction.MONITOR for r in recs
    )


def test_conflict_recommends_review():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="block-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.BLOCK,
        )
    )
    recs = eng.recommend_adjustments(organization_id="org-1")
    assert any(
        r.action == PolicyRecommendationAction.MONITOR
        and "conflict" in r.reason.lower() for r in recs
    )


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_organization_isolation():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    req1 = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    req2 = create_security_request(
        agent_id="agent-1", organization_id="org-2",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    assert eng.evaluate(request=req1).decision == PolicyDecision.ALLOW
    assert eng.evaluate(request=req2).decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Advisory only: no auto-apply
# ---------------------------------------------------------------------------


def test_recommendations_are_advisory():
    eng = SecurityPolicyIntelligenceEngine()
    before = len(eng.get_policies(organization_id="org-1"))
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    recs = eng.recommend_adjustments(organization_id="org-1")
    # Recommendations should not change the registered policies
    after = len(eng.get_policies(organization_id="org-1"))
    assert after == before + 1  # only our registered policy


# ---------------------------------------------------------------------------
# Evaluation record
# ---------------------------------------------------------------------------


def test_evaluation_record_fields():
    eng = SecurityPolicyIntelligenceEngine()
    eng.register_policy(
        SecurityPolicy(
            organization_id="org-1",
            name="allow-a",
            scope=PermissionScope.TOOL_EXECUTE,
            resource_pattern="tool_a",
            decision=PolicyDecision.ALLOW,
        )
    )
    req = create_security_request(
        agent_id="agent-1", organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE, resource="tool_a",
    )
    result = eng.evaluate(request=req)
    assert result.request_id == req.request_id
    assert result.agent_id == "agent-1"
    assert result.organization_id == "org-1"
    assert result.scope == PermissionScope.TOOL_EXECUTE
    assert result.resource == "tool_a"
    assert result.decision == PolicyDecision.ALLOW
    assert len(result.matched_policies) == 1
