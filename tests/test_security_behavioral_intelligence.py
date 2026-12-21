"""Tests for security.behavioral_intelligence - Phase 3 Module 2."""

import pytest

from security.advanced_trust import AdvancedTrustManager, AdvancedTrustLevel
from security.behavioral_intelligence import (
    BehavioralAnomaly,
    BehavioralAnomalyType,
    BehavioralBaseline,
    BehavioralEvent,
    BehavioralEventType,
    BehavioralIntelligenceEngine,
    BehavioralIntelligenceError,
    DelegationBaseline,
    ToolBaseline,
)


# ---------------------------------------------------------------------------
# Engine configuration
# ---------------------------------------------------------------------------


def test_engine_defaults():
    eng = BehavioralIntelligenceEngine()
    assert eng.anomaly_score_threshold == 0.5


def test_engine_invalid_threshold():
    with pytest.raises(BehavioralIntelligenceError):
        BehavioralIntelligenceEngine(anomaly_score_threshold=1.5)
    with pytest.raises(BehavioralIntelligenceError):
        BehavioralIntelligenceEngine(anomaly_score_threshold=-0.1)


def test_engine_invalid_min_observations():
    with pytest.raises(BehavioralIntelligenceError):
        BehavioralIntelligenceEngine(min_observations_for_baseline=0)


# ---------------------------------------------------------------------------
# Event recording & baseline
# ---------------------------------------------------------------------------


def test_record_event_creates_baseline():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=1)
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="tool_a",
    )
    base = eng.get_baseline(agent_id="agent-1", organization_id="org-1")
    assert base is not None
    assert base.total_events == 1
    assert base.tool_count("tool_a") == 1
    assert "tool_a" in base.known_tools()


def test_record_event_updates_tool_count():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=1)
    for _ in range(3):
        eng.record_event(
            agent_id="agent-1",
            organization_id="org-1",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="tool_a",
        )
    base = eng.get_baseline(agent_id="agent-1", organization_id="org-1")
    assert base.tool_count("tool_a") == 3
    assert base.total_events == 3


def test_record_event_delegation_baseline():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=1)
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.DELEGATION,
        target_agent_id="agent-2",
    )
    base = eng.get_baseline(agent_id="agent-1", organization_id="org-1")
    assert base.delegation_count("agent-2") == 1
    assert "agent-2" in base.known_delegation_targets()


def test_has_baseline_false_for_unobserved():
    eng = BehavioralIntelligenceEngine()
    assert eng.has_baseline(agent_id="none", organization_id="org-1") is False


def test_organization_isolation():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=1)
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="tool_a",
    )
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-2",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="tool_b",
    )
    b1 = eng.get_baseline(agent_id="agent-1", organization_id="org-1")
    b2 = eng.get_baseline(agent_id="agent-1", organization_id="org-2")
    assert b1.tool_count("tool_a") == 1
    assert b2.tool_count("tool_b") == 1
    assert "tool_b" not in b1.known_tools()
    assert "tool_a" not in b2.known_tools()


# ---------------------------------------------------------------------------
# Anomaly detection
# ---------------------------------------------------------------------------


def test_no_anomalies_below_min_observations():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=5)
    for _ in range(4):
        eng.record_event(
            agent_id="agent-1",
            organization_id="org-1",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="tool_a",
        )
    assert eng.detect_anomalies(agent_id="agent-1", organization_id="org-1") == []


def test_unusual_tool_detected():
    from datetime import datetime, timedelta, timezone

    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=3)
    old = datetime.now(timezone.utc) - timedelta(hours=48)
    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    for _ in range(3):
        eng.record_event(
            agent_id="agent-1",
            organization_id="org-1",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="tool_a",
            timestamp=old,
        )
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="tool_x",
        timestamp=recent,
    )
    anomalies = eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    unusual = [a for a in anomalies if a.anomaly_type == BehavioralAnomalyType.UNUSUAL_TOOL]
    assert len(unusual) == 1
    assert unusual[0].score == 0.8
    assert unusual[0].observed_values["tool"] == "tool_x"


def test_tool_frequency_spike_detected():
    from datetime import datetime, timedelta, timezone

    eng = BehavioralIntelligenceEngine(
        min_observations_for_baseline=3,
        anomaly_score_threshold=0.1,
        tool_frequency_spike_multiplier=2.0,
    )
    old = datetime.now(timezone.utc) - timedelta(hours=48)
    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    # baseline: tool_a 3 times, 48h ago (historical)
    for _ in range(3):
        eng.record_event(
            agent_id="agent-1",
            organization_id="org-1",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="tool_a",
            timestamp=old,
        )
    # spike: tool_a 7 times within last 24h
    for _ in range(7):
        eng.record_event(
            agent_id="agent-1",
            organization_id="org-1",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="tool_a",
            timestamp=recent,
        )
    anomalies = eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    spikes = [
        a for a in anomalies
        if a.anomaly_type == BehavioralAnomalyType.TOOL_FREQUENCY_SPIKE
    ]
    assert len(spikes) >= 1
    assert spikes[0].observed_values["recent_count"] == 7
    assert spikes[0].baseline_values["baseline_count"] == 3


def test_unusual_delegation_target_detected():
    from datetime import datetime, timedelta, timezone

    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=3)
    old = datetime.now(timezone.utc) - timedelta(hours=48)
    recent = datetime.now(timezone.utc) - timedelta(hours=1)
    for _ in range(3):
        eng.record_event(
            agent_id="agent-1",
            organization_id="org-1",
            event_type=BehavioralEventType.DELEGATION,
            target_agent_id="agent-2",
            timestamp=old,
        )
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.DELEGATION,
        target_agent_id="agent-99",
        timestamp=recent,
    )
    anomalies = eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    unusual = [
        a for a in anomalies
        if a.anomaly_type == BehavioralAnomalyType.UNUSUAL_DELEGATION_TARGET
    ]
    assert len(unusual) == 1
    assert unusual[0].observed_values["target"] == "agent-99"


def test_cross_org_access_anomaly():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=1)
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
    )
    anomalies = eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    cross = [
        a for a in anomalies
        if a.anomaly_type == BehavioralAnomalyType.CROSS_ORG_ACCESS
    ]
    assert len(cross) == 1
    assert cross[0].score == 0.95


def test_anomaly_score_threshold_filters():
    eng = BehavioralIntelligenceEngine(
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.9,
    )
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
    )
    # cross-org score 0.95 >= 0.9 -> detected
    anomalies = eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    assert len(anomalies) == 1


def test_get_anomaly_score_none():
    eng = BehavioralIntelligenceEngine()
    assert eng.get_anomaly_score(agent_id="agent-1", organization_id="org-1") == 0.0


# ---------------------------------------------------------------------------
# Trust integration
# ---------------------------------------------------------------------------


def test_anomaly_degrades_trust():
    trust = AdvancedTrustManager()
    trust.initialize_trust(
        agent_id="agent-1", organization_id="org-1", updated_by="sys"
    )
    trust.recover_trust(
        agent_id="agent-1", organization_id="org-1", bonus=0.9, reason="x",
        updated_by="sys",
    )
    score_before = trust.get_trust_score(
        agent_id="agent-1", organization_id="org-1"
    ).score
    eng = BehavioralIntelligenceEngine(
        trust_manager=trust,
        min_observations_for_baseline=1,
        anomaly_score_threshold=0.1,
    )
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
    )
    eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")
    score_after = trust.get_trust_score(
        agent_id="agent-1", organization_id="org-1"
    ).score
    assert score_after < score_before  # trust degraded on anomaly


def test_anomaly_without_trust_manager_no_error():
    eng = BehavioralIntelligenceEngine(min_observations_for_baseline=1)
    eng.record_event(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
    )
    # should not raise even without trust manager
    eng.detect_anomalies(agent_id="agent-1", organization_id="org-1")


# ---------------------------------------------------------------------------
# Model validation
# ---------------------------------------------------------------------------


def test_behavioral_event_validates():
    e = BehavioralEvent(
        agent_id="agent-1",
        organization_id="org-1",
        event_type=BehavioralEventType.TOOL_INVOCATION,
    )
    assert e.event_type == BehavioralEventType.TOOL_INVOCATION


def test_tool_baseline_validation():
    with pytest.raises(ValueError):
        ToolBaseline(tool_name="x", invocation_count=-1)


def test_delegation_baseline_validation():
    with pytest.raises(ValueError):
        DelegationBaseline(target_agent_id="x", delegation_count=-1)


def test_baseline_known_tools_empty():
    b = BehavioralBaseline(agent_id="a", organization_id="o")
    assert b.known_tools() == set()
    assert b.known_delegation_targets() == set()
    assert b.tool_count("anything") == 0
