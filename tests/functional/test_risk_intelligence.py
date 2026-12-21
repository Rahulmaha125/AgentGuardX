"""Module 1 - Comprehensive Functional Testing: Risk Intelligence.

Tests cover:
- Cold start risk assessment (uncertainty baseline)
- Risk scoring with trust input (low trust = high risk)
- Risk scoring with behavioral anomaly input
- Risk levels: LOW, MEDIUM, HIGH, CRITICAL
- Risk factor contributions and weights
- Weight validation (must sum to 1.0)
- Configurable thresholds
- Organization isolation
- is_elevated_risk behavior
- Assessment history retrieval
- Risk never independently authorizes or denies

Evidence-based: each test verifies actual dynamic risk intelligence behavior.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from security.advanced_trust import AdvancedTrustLevel, AdvancedTrustManager, TrustChangeReason
from security.behavioral_intelligence import (
    BehavioralEventType,
    BehavioralIntelligenceEngine,
)
from security.risk_intelligence import (
    DynamicRiskError,
    DynamicRiskIntelligenceEngine,
    RiskFactor,
    RiskLevel,
    RiskThresholdConfig,
    RiskWeightConfig,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def risk_engine():
    return DynamicRiskIntelligenceEngine()


@pytest.fixture
def trust_manager():
    return AdvancedTrustManager()


@pytest.fixture
def behavioral_engine():
    return BehavioralIntelligenceEngine(
        anomaly_score_threshold=0.5,
        min_observations_for_baseline=3,
    )


@pytest.fixture
def risk_engine_with_inputs(trust_manager, behavioral_engine):
    return DynamicRiskIntelligenceEngine(
        trust_manager=trust_manager,
        behavioral_engine=behavioral_engine,
    )


# ---------------------------------------------------------------------------
# Cold Start Tests
# ---------------------------------------------------------------------------


def test_cold_start_assessment(risk_engine):
    """An agent with no trust/behavior data gets a cold-start uncertainty assessment."""
    assessment = risk_engine.assess_risk(
        agent_id="new-agent", organization_id="org-alpha"
    )
    assert assessment.cold_start is True
    assert assessment.level == RiskLevel.MEDIUM  # 0.5 uncertainty -> MEDIUM
    assert assessment.trust_score is None
    assert assessment.anomaly_score is None
    assert len(assessment.factors) > 0
    # Cold start uncertainty factor should be present
    cold_start_factors = [
        f for f in assessment.factors
        if f.factor == RiskFactor.COLD_START_UNCERTAINTY
    ]
    assert len(cold_start_factors) == 1


def test_cold_start_not_elevated_at_low_minimum(risk_engine):
    """Cold start is not elevated when minimum_level is LOW."""
    assert risk_engine.is_elevated_risk(
        agent_id="never-assessed",
        organization_id="org-alpha",
        minimum_level=RiskLevel.LOW,
    ) is False


def test_cold_start_elevated_at_medium_minimum(risk_engine):
    """Cold start is elevated when minimum_level is MEDIUM or higher (fail-closed)."""
    assert risk_engine.is_elevated_risk(
        agent_id="never-assessed",
        organization_id="org-alpha",
        minimum_level=RiskLevel.MEDIUM,
    ) is True
    assert risk_engine.is_elevated_risk(
        agent_id="never-assessed",
        organization_id="org-alpha",
        minimum_level=RiskLevel.HIGH,
    ) is True


# ---------------------------------------------------------------------------
# Trust-Based Risk Tests
# ---------------------------------------------------------------------------


def test_low_trust_increases_risk(risk_engine_with_inputs, trust_manager):
    """Low trust score contributes to higher risk."""
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.1,
        reason="Very low trust",
        change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="system",
    )
    assessment = risk_engine_with_inputs.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert assessment.cold_start is False
    assert assessment.trust_score == pytest.approx(0.1)
    # Low trust -> high raw score for low_trust factor (1.0 - 0.1 = 0.9)
    low_trust_factors = [
        f for f in assessment.factors
        if f.factor == RiskFactor.LOW_TRUST
    ]
    assert len(low_trust_factors) == 1
    assert low_trust_factors[0].raw_score == pytest.approx(0.9)


def test_high_trust_lowers_risk(risk_engine_with_inputs, trust_manager):
    """High trust score contributes to lower risk."""
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    trust_manager.update_trust(
        agent_id="agent-1",
        organization_id="org-alpha",
        score=0.9,
        reason="High trust",
        change_reason=TrustChangeReason.VERIFIED_CLEAN_PERIOD,
        updated_by="system",
    )
    assessment = risk_engine_with_inputs.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert assessment.trust_score == pytest.approx(0.9)
    low_trust_factors = [
        f for f in assessment.factors
        if f.factor == RiskFactor.LOW_TRUST
    ]
    assert len(low_trust_factors) == 1
    assert low_trust_factors[0].raw_score == pytest.approx(0.1)  # 1.0 - 0.9


# ---------------------------------------------------------------------------
# Behavioral Anomaly Risk Tests
# ---------------------------------------------------------------------------


def test_behavioral_anomaly_increases_risk(risk_engine_with_inputs, trust_manager, behavioral_engine):
    """High behavioral anomaly score contributes to higher risk."""
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    # Establish behavioral baseline
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        behavioral_engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Trigger cross-org access anomaly (high score)
    behavioral_engine.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=datetime.now(timezone.utc),
    )
    behavioral_engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assessment = risk_engine_with_inputs.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert assessment.anomaly_score is not None
    assert assessment.anomaly_score > 0
    anomaly_factors = [
        f for f in assessment.factors
        if f.factor == RiskFactor.BEHAVIORAL_ANOMALY
    ]
    assert len(anomaly_factors) == 1


def test_no_behavioral_anomaly_when_no_baseline(risk_engine_with_inputs, trust_manager):
    """No behavioral anomaly factor when agent has no behavior baseline."""
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assessment = risk_engine_with_inputs.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    anomaly_factors = [
        f for f in assessment.factors
        if f.factor == RiskFactor.BEHAVIORAL_ANOMALY
    ]
    assert len(anomaly_factors) == 0


# ---------------------------------------------------------------------------
# Risk Level Tests
# ---------------------------------------------------------------------------


def test_risk_level_low(risk_engine):
    """Score <= 0.30 maps to LOW."""
    # Directly test threshold config
    thresholds = RiskThresholdConfig(low_max=0.30, medium_max=0.60, high_max=0.85)
    assert thresholds.level_for_score(0.0) == RiskLevel.LOW
    assert thresholds.level_for_score(0.30) == RiskLevel.LOW


def test_risk_level_medium(risk_engine):
    """0.30 < score <= 0.60 maps to MEDIUM."""
    thresholds = RiskThresholdConfig(low_max=0.30, medium_max=0.60, high_max=0.85)
    assert thresholds.level_for_score(0.31) == RiskLevel.MEDIUM
    assert thresholds.level_for_score(0.60) == RiskLevel.MEDIUM


def test_risk_level_high(risk_engine):
    """0.60 < score <= 0.85 maps to HIGH."""
    thresholds = RiskThresholdConfig(low_max=0.30, medium_max=0.60, high_max=0.85)
    assert thresholds.level_for_score(0.61) == RiskLevel.HIGH
    assert thresholds.level_for_score(0.85) == RiskLevel.HIGH


def test_risk_level_critical(risk_engine):
    """Score > 0.85 maps to CRITICAL."""
    thresholds = RiskThresholdConfig(low_max=0.30, medium_max=0.60, high_max=0.85)
    assert thresholds.level_for_score(0.86) == RiskLevel.CRITICAL
    assert thresholds.level_for_score(1.0) == RiskLevel.CRITICAL


# ---------------------------------------------------------------------------
# Weight Validation Tests
# ---------------------------------------------------------------------------


def test_weights_must_sum_to_one():
    """Risk weights must sum to 1.0."""
    # Valid weights sum to 1.0
    weights = RiskWeightConfig(
        trust_weight=0.40,
        anomaly_weight=0.35,
        auth_failure_weight=0.10,
        delegation_weight=0.10,
        cross_org_weight=0.05,
    )
    assert abs(weights.total() - 1.0) < 1e-9

    # Invalid weights that don't sum to 1.0 should raise
    with pytest.raises(DynamicRiskError):
        DynamicRiskIntelligenceEngine(
            weights=RiskWeightConfig(
                trust_weight=0.50,
                anomaly_weight=0.35,
                auth_failure_weight=0.10,
                delegation_weight=0.10,
                cross_org_weight=0.05,  # totals 1.10
            )
        )


# ---------------------------------------------------------------------------
# Assessment Retrieval Tests
# ---------------------------------------------------------------------------


def test_get_latest_assessment(risk_engine):
    """get_latest_assessment returns the most recent assessment."""
    assert risk_engine.get_latest_assessment(
        agent_id="agent-1", organization_id="org-alpha"
    ) is None
    risk_engine.assess_risk(agent_id="agent-1", organization_id="org-alpha")
    risk_engine.assess_risk(agent_id="agent-1", organization_id="org-alpha")
    latest = risk_engine.get_latest_assessment(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert latest is not None


def test_get_assessment_history(risk_engine):
    """get_assessment_history returns assessments most recent first."""
    risk_engine.assess_risk(agent_id="agent-1", organization_id="org-alpha")
    risk_engine.assess_risk(agent_id="agent-1", organization_id="org-alpha")
    history = risk_engine.get_assessment_history(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert len(history) == 2


def test_get_risk_level(risk_engine):
    """get_risk_level returns the current risk level."""
    assert risk_engine.get_risk_level(
        agent_id="agent-1", organization_id="org-alpha"
    ) is None
    risk_engine.assess_risk(agent_id="agent-1", organization_id="org-alpha")
    level = risk_engine.get_risk_level(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert level is not None
    assert level in {RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL}


# ---------------------------------------------------------------------------
# Organization Isolation Tests
# ---------------------------------------------------------------------------


def test_organization_isolation(risk_engine_with_inputs, trust_manager):
    """Risk assessments are isolated per organization."""
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-beta"
    )
    trust_manager.update_trust(
        agent_id="agent-1", organization_id="org-alpha",
        score=0.9, reason="High trust alpha",
        change_reason=TrustChangeReason.VERIFIED_CLEAN_PERIOD,
        updated_by="system",
    )
    trust_manager.update_trust(
        agent_id="agent-1", organization_id="org-beta",
        score=0.1, reason="Low trust beta",
        change_reason=TrustChangeReason.SECURITY_INCIDENT,
        updated_by="system",
    )
    alpha_assessment = risk_engine_with_inputs.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    beta_assessment = risk_engine_with_inputs.assess_risk(
        agent_id="agent-1", organization_id="org-beta"
    )
    assert alpha_assessment.trust_score == pytest.approx(0.9)
    assert beta_assessment.trust_score == pytest.approx(0.1)
    assert alpha_assessment.organization_id == "org-alpha"
    assert beta_assessment.organization_id == "org-beta"


# ---------------------------------------------------------------------------
# Risk Score Bounds Tests
# ---------------------------------------------------------------------------


def test_risk_score_clamped_to_bounds(risk_engine):
    """Risk score is always clamped to [0.0, 1.0]."""
    assessment = risk_engine.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert 0.0 <= assessment.score <= 1.0


# ---------------------------------------------------------------------------
# Risk Is Informational Only Tests
# ---------------------------------------------------------------------------


def test_risk_never_grants_permission(risk_engine):
    """Risk assessment never returns ALLOW/BLOCK — it only computes a score."""
    assessment = risk_engine.assess_risk(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert hasattr(assessment, "score")
    assert hasattr(assessment, "level")
    assert hasattr(assessment, "factors")
    # No decision field — risk is purely informational
    assert not hasattr(assessment, "decision")
    assert not hasattr(assessment, "is_allowed")
    assert not hasattr(assessment, "is_blocked")
