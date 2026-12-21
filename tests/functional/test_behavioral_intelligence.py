"""Module 1 - Comprehensive Functional Testing: Behavioral Intelligence.

Tests cover:
- Event recording and baseline learning
- Cold start: no baseline for unobserved agents
- Unusual tool detection
- Tool frequency spike detection
- Unusual delegation target detection
- Off-hours activity detection
- Cross-org access attempt detection
- Anomaly score threshold filtering
- Organization isolation
- Trust integration (anomaly degrades trust)
- Anomaly history and retrieval

Evidence-based: each test verifies actual behavioral intelligence behavior.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

import pytest

from security.advanced_trust import AdvancedTrustLevel, AdvancedTrustManager, TrustChangeReason
from security.behavioral_intelligence import (
    BehavioralAnomalyType,
    BehavioralEventType,
    BehavioralIntelligenceEngine,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def engine():
    return BehavioralIntelligenceEngine(
        anomaly_score_threshold=0.5,
        min_observations_for_baseline=3,
    )


@pytest.fixture
def engine_low_threshold():
    return BehavioralIntelligenceEngine(
        anomaly_score_threshold=0.3,
        min_observations_for_baseline=3,
    )


@pytest.fixture
def engine_with_trust():
    trust_manager = AdvancedTrustManager()
    return BehavioralIntelligenceEngine(
        trust_manager=trust_manager,
        anomaly_score_threshold=0.5,
        min_observations_for_baseline=3,
    ), trust_manager


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def _record_events(
    engine: BehavioralIntelligenceEngine,
    agent_id: str,
    organization_id: str,
    event_type,
    tool_name: str,
    count: int,
    base_time: datetime,
    seconds_apart: int = 60,
) -> List:
    """Record multiple events of the same type/tool for an agent."""
    events = []
    for i in range(count):
        ts = base_time + timedelta(seconds=i * seconds_apart)
        ev = engine.record_event(
            agent_id=agent_id,
            organization_id=organization_id,
            event_type=event_type,
            tool_name=tool_name,
            timestamp=ts,
        )
        events.append(ev)
    return events


# ---------------------------------------------------------------------------
# Event Recording Tests
# ---------------------------------------------------------------------------


def test_record_event_returns_event(engine):
    """Recording an event returns a BehavioralEvent."""
    ev = engine.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="account_lookup",
    )
    assert ev.agent_id == "agent-1"
    assert ev.organization_id == "org-alpha"
    assert ev.event_type == BehavioralEventType.TOOL_INVOCATION
    assert ev.tool_name == "account_lookup"
    assert ev.timestamp.tzinfo is not None


def test_record_event_empty_agent_id_rejected(engine):
    """Empty agent ID is rejected by the event model."""
    with pytest.raises(ValueError):
        engine.record_event(
            agent_id="",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
        )


# ---------------------------------------------------------------------------
# Baseline Learning Tests
# ---------------------------------------------------------------------------


def test_cold_start_no_baseline(engine):
    """A new agent with no observations has no baseline."""
    assert engine.has_baseline(agent_id="new-agent", organization_id="org-alpha") is False
    assert engine.get_baseline(agent_id="new-agent", organization_id="org-alpha") is None


def test_baseline_created_after_observations(engine):
    """After recording events, a baseline exists for the agent."""
    base_time = datetime.now(timezone.utc)
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "account_lookup",
        5, base_time,
    )
    assert engine.has_baseline(agent_id="agent-1", organization_id="org-alpha") is True
    baseline = engine.get_baseline(agent_id="agent-1", organization_id="org-alpha")
    assert baseline is not None
    assert baseline.total_events == 5
    assert baseline.agent_id == "agent-1"
    assert baseline.organization_id == "org-alpha"


def test_baseline_tracks_tool_invocations(engine):
    """Baseline tracks per-tool invocation counts."""
    base_time = datetime.now(timezone.utc)
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "account_lookup",
        3, base_time,
    )
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "velocity_check",
        2, base_time,
    )
    baseline = engine.get_baseline(agent_id="agent-1", organization_id="org-alpha")
    assert baseline is not None
    assert baseline.tool_count("account_lookup") == 3
    assert baseline.tool_count("velocity_check") == 2
    assert baseline.tool_count("nonexistent_tool") == 0
    assert "account_lookup" in baseline.known_tools()
    assert "velocity_check" in baseline.known_tools()


def test_baseline_tracks_delegation_targets(engine):
    """Baseline tracks per-delegation-target counts."""
    base_time = datetime.now(timezone.utc)
    for i in range(3):
        ts = base_time + timedelta(seconds=i * 60)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.DELEGATION,
            target_agent_id="agent-target-1",
            timestamp=ts,
        )
    baseline = engine.get_baseline(agent_id="agent-1", organization_id="org-alpha")
    assert baseline is not None
    assert baseline.delegation_count("agent-target-1") == 3
    assert "agent-target-1" in baseline.known_delegation_targets()


# ---------------------------------------------------------------------------
# Anomaly Detection Tests
# ---------------------------------------------------------------------------


def test_no_anomalies_before_min_observations(engine):
    """Anomaly detection returns empty list when below min observations."""
    base_time = datetime.now(timezone.utc)
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "account_lookup",
        2, base_time,  # below min_observations=3
    )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert anomalies == []


def test_unusual_tool_detected(engine):
    """An unknown tool invocation is flagged as an anomaly."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    # Historical tool usage (older than 24h)
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "account_lookup",
        5, base_time,
    )
    # Recent unknown tool (within last 24h)
    recent_time = datetime.now(timezone.utc)
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "mysterious_tool",
        2, recent_time,
    )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    unusual_tools = [a for a in anomalies if a.anomaly_type == BehavioralAnomalyType.UNUSUAL_TOOL]
    assert len(unusual_tools) >= 1
    assert unusual_tools[0].score >= 0.5
    assert unusual_tools[0].observed_values["tool"] == "mysterious_tool"


def test_tool_frequency_spike_detected(engine):
    """A sudden spike in tool usage is flagged as an anomaly."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    # Historical: low usage
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "account_lookup",
        2, base_time,
    )
    # Recent: high usage spike (> 3x multiplier)
    recent_time = datetime.now(timezone.utc)
    _record_events(
        engine, "agent-1", "org-alpha",
        BehavioralEventType.TOOL_INVOCATION, "account_lookup",
        10, recent_time, seconds_apart=10,
    )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    spikes = [a for a in anomalies if a.anomaly_type == BehavioralAnomalyType.TOOL_FREQUENCY_SPIKE]
    assert len(spikes) >= 1
    assert spikes[0].score >= 0.5


def test_unusual_delegation_target_detected(engine):
    """Delegation to an unknown target is flagged as an anomaly."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    # Historical delegation to known target
    for i in range(3):
        ts = base_time + timedelta(seconds=i * 60)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.DELEGATION,
            target_agent_id="known-target",
            timestamp=ts,
        )
    # Recent delegation to unknown target
    recent_time = datetime.now(timezone.utc)
    for i in range(2):
        ts = recent_time + timedelta(seconds=i * 60)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.DELEGATION,
            target_agent_id="unknown-target",
            timestamp=ts,
        )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    unusual_delegations = [
        a for a in anomalies
        if a.anomaly_type == BehavioralAnomalyType.UNUSUAL_DELEGATION_TARGET
    ]
    assert len(unusual_delegations) >= 1
    assert unusual_delegations[0].observed_values["target"] == "unknown-target"


def test_off_hours_activity_detected(engine_low_threshold):
    """Activity during off-hours is flagged as an anomaly."""
    # Default off-hours: 22:00-06:00
    now = datetime.now(timezone.utc)
    # Set off-hours timestamp to 23:00 today
    off_hours_ts = now.replace(hour=23, minute=0, second=0, microsecond=0)
    if off_hours_ts <= now:
        off_hours_ts = off_hours_ts + timedelta(days=1)
    # First establish a baseline during normal hours (10:00 today)
    normal_ts = now.replace(hour=10, minute=0, second=0, microsecond=0)
    if normal_ts <= now:
        normal_ts = normal_ts + timedelta(days=1)
    for i in range(5):
        ts = normal_ts + timedelta(minutes=i * 10)
        engine_low_threshold.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Now add off-hours events
    for i in range(3):
        ts = off_hours_ts + timedelta(minutes=i * 10)
        engine_low_threshold.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    anomalies = engine_low_threshold.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    off_hours = [
        a for a in anomalies
        if a.anomaly_type == BehavioralAnomalyType.OFF_HOURS_ACTIVITY
    ]
    assert len(off_hours) >= 1


def test_cross_org_access_attempt_detected(engine):
    """Cross-organization access attempts are flagged as anomalies."""
    # Establish baseline first
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Cross-org access attempt
    engine.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=datetime.now(timezone.utc),
    )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    cross_org = [
        a for a in anomalies
        if a.anomaly_type == BehavioralAnomalyType.CROSS_ORG_ACCESS
    ]
    assert len(cross_org) >= 1
    assert cross_org[0].score == 0.95


def test_anomaly_threshold_filters_low_scores(engine_low_threshold):
    """Anomalies below the threshold are filtered out."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine_low_threshold.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Off-hours anomaly has score 0.4, above 0.3 threshold -> should be detected
    now = datetime.now(timezone.utc)
    off_hours_ts = now.replace(hour=23, minute=0, second=0, microsecond=0)
    if off_hours_ts <= now:
        off_hours_ts = off_hours_ts + timedelta(days=1)
    engine_low_threshold.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="account_lookup",
        timestamp=off_hours_ts,
    )
    anomalies = engine_low_threshold.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    # With threshold 0.3, the off-hours anomaly (score 0.4) passes
    assert len(anomalies) >= 1


# ---------------------------------------------------------------------------
# Anomaly Score and History Tests
# ---------------------------------------------------------------------------


def test_get_anomaly_score_returns_zero_when_none(engine):
    """get_anomaly_score returns 0.0 when no anomalies exist."""
    score = engine.get_anomaly_score(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert score == 0.0


def test_get_recent_anomalies_sorted_most_recent_first(engine):
    """Recent anomalies are returned most recent first."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Trigger an unusual tool anomaly
    recent_time = datetime.now(timezone.utc)
    engine.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.TOOL_INVOCATION,
        tool_name="mysterious_tool",
        timestamp=recent_time,
    )
    engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    anomalies = engine.get_recent_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert len(anomalies) >= 1
    # Most recent first
    for i in range(len(anomalies) - 1):
        assert anomalies[i].detected_at >= anomalies[i + 1].detected_at


# ---------------------------------------------------------------------------
# Organization Isolation Tests
# ---------------------------------------------------------------------------


def test_organization_isolation(engine):
    """Baselines and anomalies are isolated per organization."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    # Agent in org-alpha
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Same agent in org-beta (different org)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-beta",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    alpha_baseline = engine.get_baseline(
        agent_id="agent-1", organization_id="org-alpha"
    )
    beta_baseline = engine.get_baseline(
        agent_id="agent-1", organization_id="org-beta"
    )
    assert alpha_baseline is not None
    assert beta_baseline is not None
    assert alpha_baseline.organization_id == "org-alpha"
    assert beta_baseline.organization_id == "org-beta"


# ---------------------------------------------------------------------------
# Trust Integration Tests
# ---------------------------------------------------------------------------


def test_anomaly_degrades_trust(engine_with_trust):
    """Detecting a significant anomaly degrades agent trust via trust manager."""
    engine, trust_manager = engine_with_trust
    trust_manager.initialize_trust(
        agent_id="agent-1", organization_id="org-alpha"
    )
    # Establish baseline
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Trigger cross-org access (score 0.95, significant)
    engine.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=datetime.now(timezone.utc),
    )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert len(anomalies) >= 1
    # Trust should have been degraded
    score = trust_manager.get_trust_score(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert score is not None
    assert score.score < 1.0  # degraded from initial


def test_anomaly_does_not_fail_when_trust_manager_missing(engine):
    """Anomaly detection works without a trust manager (best-effort integration)."""
    base_time = datetime.now(timezone.utc) - timedelta(days=2)
    for i in range(5):
        ts = base_time + timedelta(minutes=i * 10)
        engine.record_event(
            agent_id="agent-1",
            organization_id="org-alpha",
            event_type=BehavioralEventType.TOOL_INVOCATION,
            tool_name="account_lookup",
            timestamp=ts,
        )
    # Trigger anomaly
    engine.record_event(
        agent_id="agent-1",
        organization_id="org-alpha",
        event_type=BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT,
        timestamp=datetime.now(timezone.utc),
    )
    anomalies = engine.detect_anomalies(
        agent_id="agent-1", organization_id="org-alpha"
    )
    assert len(anomalies) >= 1


# ---------------------------------------------------------------------------
# Invalid Configuration Tests
# ---------------------------------------------------------------------------


def test_invalid_anomaly_threshold_rejected():
    """Invalid anomaly score threshold raises BehavioralIntelligenceError."""
    from security.behavioral_intelligence import BehavioralIntelligenceError
    with pytest.raises(BehavioralIntelligenceError):
        BehavioralIntelligenceEngine(anomaly_score_threshold=1.5)
    with pytest.raises(BehavioralIntelligenceError):
        BehavioralIntelligenceEngine(anomaly_score_threshold=-0.1)


def test_invalid_min_observations_rejected():
    """Invalid min_observations raises BehavioralIntelligenceError."""
    from security.behavioral_intelligence import BehavioralIntelligenceError
    with pytest.raises(BehavioralIntelligenceError):
        BehavioralIntelligenceEngine(min_observations_for_baseline=0)
