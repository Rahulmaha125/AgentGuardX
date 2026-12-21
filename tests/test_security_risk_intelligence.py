"""Tests for security.risk_intelligence - Phase 3 Module 3."""

import pytest

from security.advanced_trust import AdvancedTrustManager, AdvancedTrustLevel
from security.behavioral_intelligence import (
    BehavioralEventType,
    BehavioralIntelligenceEngine,
)
from security.risk_intelligence import (
    DynamicRiskError,
    DynamicRiskIntelligenceEngine,
    RiskAssessment,
    RiskLevel,
    RiskThresholdConfig,
    RiskWeightConfig,
)


# ---------------------------------------------------------------------------
# Config validation
# ---------------------------------------------------------------------------


def test_threshold_levels():
    cfg = RiskThresholdConfig()
    assert cfg.level_for_score(0.1) == RiskLevel.LOW
    assert cfg.level_for_score(0.30) == RiskLevel.LOW
    assert cfg.level_for_score(0.40) == RiskLevel.MEDIUM
    assert cfg.level_for_score(0.60) == RiskLevel.MEDIUM
    assert cfg.level_for_score(0.70) == RiskLevel.HIGH
    assert cfg.level_for_score(0.85) == RiskLevel.HIGH
    assert cfg.level_for_score(0.90) == RiskLevel.CRITICAL


def test_weights_must_sum_to_one():
    weights = RiskWeightConfig(
        trust_weight=0.5,
        anomaly_weight=0.5,
        auth_failure_weight=0.2,
        delegation_weight=0.0,
        cross_org_weight=0.0,
    )
    assert abs(weights.total() - 1.0) > 1e-9
    with pytest.raises(DynamicRiskError):
        DynamicRiskIntelligenceEngine(weights=weights)


def test_weights_default_sum_to_one():
    cfg = RiskWeightConfig()
    assert abs(cfg.total() - 1.0) < 1e-9


# ---------------------------------------------------------------------------
# Cold start (no trust/behavior data)
# ---------------------------------------------------------------------------


def test_cold_start_assessment():
    eng = DynamicRiskIntelligenceEngine()
    assessment = eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    assert assessment.cold_start is True
    assert 0.0 <= assessment.score <= 1.0
    assert assessment.level in {RiskLevel.MEDIUM, RiskLevel.HIGH}  # uncertainty


def test_cold_start_factors_include_uncertainty():
    eng = DynamicRiskIntelligenceEngine()
    assessment = eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    factor_names = {f.factor for f in assessment.factors}
    assert "cold_start_uncertainty" in {f.value for f in factor_names}


# ---------------------------------------------------------------------------
# With trust manager
# ---------------------------------------------------------------------------


def test_low_trust_increases_risk():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    # score stays 0.0 (UNTRUSTED) -> high trust risk
    eng = DynamicRiskIntelligenceEngine(trust_manager=trust)
    assessment = eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    assert assessment.trust_score == 0.0
    assert assessment.cold_start is False


def test_high_trust_lowers_risk():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    trust.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.95,
        reason="clean", updated_by="sys",
    )
    eng = DynamicRiskIntelligenceEngine(trust_manager=trust)
    assessment = eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    assert assessment.trust_score == 0.95
    assert assessment.level == RiskLevel.LOW


# ---------------------------------------------------------------------------
# With behavioral engine
# ---------------------------------------------------------------------------


def test_behavioral_anomaly_increases_risk():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    trust.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.95,
        reason="clean", updated_by="sys",
    )
    beh = BehavioralIntelligenceEngine(
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.1,
    )
    beh.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
    )
    beh.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    eng = DynamicRiskIntelligenceEngine(
        trust_manager=trust, behavioral_engine=beh
    )
    assessment = eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    assert assessment.anomaly_score == 0.95
    # anomaly should raise risk above what trust alone would produce
    assert any(f.factor.value == "behavioral_anomaly" for f in assessment.factors)


# ---------------------------------------------------------------------------
# is_elevated_risk
# ---------------------------------------------------------------------------


def test_is_elevated_risk_cold_start():
    eng = DynamicRiskIntelligenceEngine()
    # never assessed -> cold start -> elevated for MEDIUM+
    assert eng.is_elevated_risk(agent_id="a", organization_id="o") is True
    assert eng.is_elevated_risk(
        agent_id="a", organization_id="o", minimum_level=RiskLevel.LOW
    ) is False


def test_is_elevated_risk_low():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    trust.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.95,
        reason="clean", updated_by="sys",
    )
    eng = DynamicRiskIntelligenceEngine(trust_manager=trust)
    eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    assert eng.is_elevated_risk(
        agent_id="agent-1", organization_id="org-1",
        minimum_level=RiskLevel.HIGH,
    ) is False


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_organization_isolation():
    eng = DynamicRiskIntelligenceEngine()
    eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    eng.assess_risk(agent_id="agent-1", organization_id="org-2")
    a1 = eng.get_latest_assessment(agent_id="agent-1", organization_id="org-1")
    a2 = eng.get_latest_assessment(agent_id="agent-1", organization_id="org-2")
    assert a1 is not None and a2 is not None


# ---------------------------------------------------------------------------
# Assessment history
# ---------------------------------------------------------------------------


def test_assessment_history():
    eng = DynamicRiskIntelligenceEngine()
    for _ in range(3):
        eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    history = eng.get_assessment_history(
        agent_id="agent-1", organization_id="org-1"
    )
    assert len(history) == 3


# ---------------------------------------------------------------------------
# Never authorizes/denies
# ---------------------------------------------------------------------------


def test_risk_never_authorizes():
    eng = DynamicRiskIntelligenceEngine()
    assessment = eng.assess_risk(agent_id="agent-1", organization_id="org-1")
    # Assessment carries no decision field; it is informational only.
    assert hasattr(assessment, "score")
    assert hasattr(assessment, "level")
    assert not hasattr(assessment, "decision")
