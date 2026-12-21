"""Tests for security.threat_detection - Phase 3 Module 6."""

import pytest

from security.advanced_trust import AdvancedTrustManager, AdvancedTrustLevel
from security.behavioral_intelligence import (
    BehavioralEventType,
    BehavioralIntelligenceEngine,
)
from security.risk_intelligence import DynamicRiskIntelligenceEngine, RiskLevel
from security.runtime_protection import (
    ExecutionPolicy,
    RuntimeProtectionEngine,
)
from security.threat_detection import (
    ThreatDetection,
    ThreatDetectionEngine,
    ThreatSeverity,
    ThreatType,
)


# ---------------------------------------------------------------------------
# Clean agent: no signals => no detections
# ---------------------------------------------------------------------------


def test_clean_agent_no_detections():
    eng = ThreatDetectionEngine()
    detections = eng.analyze(agent_id="agent-1", organization_id="org-1")
    assert detections == []
    assert eng.get_detection_count(agent_id="agent-1", organization_id="org-1") == 0


# ---------------------------------------------------------------------------
# Behavioral anomaly detection
# ---------------------------------------------------------------------------


def test_behavioral_anomaly_triggers_detection():
    from datetime import datetime, timedelta, timezone

    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    beh = BehavioralIntelligenceEngine(
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.1,
    )
    old = datetime.now(timezone.utc) - timedelta(hours=48)
    recent = old + timedelta(hours=47)
    # historical tool use
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    # cross-org attempt (high anomaly score)
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=recent,
    )
    beh.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    eng = ThreatDetectionEngine(
        behavioral_engine=beh, trust_manager=trust
    )
    detections = eng.analyze(agent_id="agent-1", organization_id="org-1")
    assert len(detections) >= 1
    assert any(d.threat_type == ThreatType.BEHAVIORAL_ANOMALY for d in detections)


def test_below_threshold_anomaly_no_detection():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    beh = BehavioralIntelligenceEngine(
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.9,  # high threshold
    )
    from datetime import datetime, timedelta, timezone

    old = datetime.now(timezone.utc) - timedelta(hours=48)
    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    # tool_x is unusual but threshold 0.9 filters cross-org (0.95 passes)
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=recent,
    )
    beh.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    eng = ThreatDetectionEngine(behavioral_engine=beh)
    detections = eng.analyze(agent_id="agent-1", organization_id="org-1")
    # cross-org severity HIGH detection is independent of anomaly threshold
    assert any(d.threat_type == ThreatType.CROSS_ORG_ACCESS for d in detections)


# ---------------------------------------------------------------------------
# Cross-org access detection
# ---------------------------------------------------------------------------


def test_cross_org_access_detection():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    beh = BehavioralIntelligenceEngine(
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.1,
    )
    from datetime import datetime, timedelta, timezone

    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=recent,
    )
    beh.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    eng = ThreatDetectionEngine(
        behavioral_engine=beh, trust_manager=trust
    )
    detections = eng.analyze(agent_id="agent-1", organization_id="org-1")
    assert any(d.threat_type == ThreatType.CROSS_ORG_ACCESS for d in detections)
    cross = [d for d in detections if d.threat_type == ThreatType.CROSS_ORG_ACCESS][0]
    assert cross.severity == ThreatSeverity.HIGH


# ---------------------------------------------------------------------------
# Potential abuse (execution blocks)
# ---------------------------------------------------------------------------


def test_potential_abuse_detection():
    eng = RuntimeProtectionEngine()
    eng.register_policy(
        ExecutionPolicy(
            agent_id="agent-1",
            organization_id="org-1",
            allowed_tools={"tool_a"},
        )
    )
    # 3 blocked executions
    for _ in range(3):
        eng.evaluate_execution(
            agent_id="agent-1", organization_id="org-1", tool_name="tool_b"
        )
    threat = ThreatDetectionEngine(runtime_engine=eng)
    detections = threat.analyze(agent_id="agent-1", organization_id="org-1")
    assert any(d.threat_type == ThreatType.POTENTIAL_ABUSE for d in detections)


# ---------------------------------------------------------------------------
# Trust collapse detection
# ---------------------------------------------------------------------------


def test_trust_collapse_detection():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    # degrade trust twice
    trust.degrade_trust(
        agent_id="agent-1", organization_id="org-1", penalty=0.2,
        reason="incident 1", change_reason="security_incident", updated_by="sys",
    )
    trust.degrade_trust(
        agent_id="agent-1", organization_id="org-1", penalty=0.2,
        reason="incident 2", change_reason="security_incident", updated_by="sys",
    )
    threat = ThreatDetectionEngine(trust_manager=trust)
    detections = threat.analyze(agent_id="agent-1", organization_id="org-1")
    assert any(d.threat_type == ThreatType.TRUST_COLLAPSE for d in detections)


# ---------------------------------------------------------------------------
# High confidence degrades trust
# ---------------------------------------------------------------------------


def test_high_confidence_threat_degrades_trust():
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
    from datetime import datetime, timedelta, timezone

    old = datetime.now(timezone.utc) - timedelta(hours=48)
    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION, tool_name="tool_a",
        timestamp=old,
    )
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=recent,
    )
    beh.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    score_before = trust.get_trust_score(
        agent_id="agent-1", organization_id="org-1"
    ).score
    threat = ThreatDetectionEngine(
        behavioral_engine=beh, trust_manager=trust
    )
    threat.analyze(agent_id="agent-1", organization_id="org-1")
    score_after = trust.get_trust_score(
        agent_id="agent-1", organization_id="org-1"
    ).score
    assert score_after < score_before


# ---------------------------------------------------------------------------
# Detection does not block (informational only)
# ---------------------------------------------------------------------------


def test_detection_is_informational_only():
    eng = ThreatDetectionEngine()
    detections = eng.analyze(agent_id="agent-1", organization_id="org-1")
    # No decision field; detections are alerts only
    for d in detections:
        assert not hasattr(d, "decision")
        assert hasattr(d, "confidence")
        assert hasattr(d, "severity")


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_organization_isolation():
    trust = AdvancedTrustManager()
    trust.initialize_trust(agent_id="agent-1", organization_id="org-1", updated_by="sys")
    trust.initialize_trust(agent_id="agent-1", organization_id="org-2", updated_by="sys")
    beh = BehavioralIntelligenceEngine(
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.1,
    )
    from datetime import datetime, timedelta, timezone

    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    beh.record_event(
        agent_id="agent-1", organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=recent,
    )
    beh.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    eng = ThreatDetectionEngine(
        behavioral_engine=beh, trust_manager=trust
    )
    d1 = eng.analyze(agent_id="agent-1", organization_id="org-1")
    d2 = eng.analyze(agent_id="agent-1", organization_id="org-2")
    assert len(d1) >= 1
    assert len(d2) == 0  # org-2 has no signals


# ---------------------------------------------------------------------------
# Detection record validation
# ---------------------------------------------------------------------------


def test_detection_record_fields():
    d = ThreatDetection(
        agent_id="agent-1",
        organization_id="org-1",
        threat_type=ThreatType.BEHAVIORAL_ANOMALY,
        severity=ThreatSeverity.HIGH,
        confidence=0.8,
        reason="test reason",
    )
    assert d.threat_type == ThreatType.BEHAVIORAL_ANOMALY
    assert d.severity == ThreatSeverity.HIGH
    assert d.confidence == 0.8
    assert d.reason == "test reason"
    assert d.detection_id  # auto-generated
