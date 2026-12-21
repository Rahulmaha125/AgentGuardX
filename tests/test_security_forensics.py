"""Tests for security.forensics - Phase 3 Module 7."""

import pytest
from datetime import datetime, timedelta, timezone

from database.audit_models import AuditEvent
from security.exceptions import SecurityError
from security.forensics import (
    AuditTrailIntegrity,
    ForensicEventType,
    ForensicQuery,
    SecurityEventTrace,
    SecurityForensicsEngine,
    SecuritySummary,
)


def _make_event(
    *,
    request_id="req-1",
    agent_id="agent-1",
    event_type="tool_execution",
    status="allowed",
    decision="ALLOW",
    org="org-1",
    timestamp=None,
):
    return AuditEvent(
        request_id=request_id,
        agent_id=agent_id,
        event_type=event_type,
        action="execute_tool",
        tool_name="tool_a",
        decision=decision,
        status=status,
        reason="test",
        metadata={"organization_id": org},
        timestamp=timestamp or datetime.now(timezone.utc),
    )


# ---------------------------------------------------------------------------
# Event recording & trace
# ---------------------------------------------------------------------------


def test_record_event_and_get_trace():
    eng = SecurityForensicsEngine()
    t1 = datetime.now(timezone.utc)
    e1 = _make_event(request_id="req-1", agent_id="agent-1", timestamp=t1)
    t2 = t1 + timedelta(seconds=5)
    e2 = _make_event(request_id="req-1", agent_id="agent-2", timestamp=t2)
    eng.record_event(e1)
    eng.record_event(e2)
    trace = eng.get_trace("req-1")
    assert trace is not None
    assert trace.request_id == "req-1"
    assert trace.event_count == 2
    assert set(trace.agents_involved) == {"agent-1", "agent-2"}
    assert "ALLOW" in trace.decisions


def test_get_trace_unknown_request():
    eng = SecurityForensicsEngine()
    assert eng.get_trace("nonexistent") is None


# ---------------------------------------------------------------------------
# Forensic querying
# ---------------------------------------------------------------------------


def test_query_by_agent():
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event(agent_id="agent-1", org="org-1"))
    eng.record_event(_make_event(agent_id="agent-2", org="org-1"))
    results = eng.query_events(ForensicQuery(agent_id="agent-1"))
    assert len(results) == 1
    assert results[0].agent_id == "agent-1"


def test_query_by_event_type():
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event(event_type="tool_execution"))
    eng.record_event(_make_event(event_type="delegation"))
    results = eng.query_events(
        ForensicQuery(event_type=ForensicEventType.DELEGATION)
    )
    assert len(results) == 1
    assert results[0].event_type == "delegation"


def test_query_by_decision():
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event(decision="ALLOW", status="allowed"))
    eng.record_event(_make_event(decision="BLOCK", status="blocked"))
    results = eng.query_events(ForensicQuery(decision="BLOCK"))
    assert len(results) == 1
    assert results[0].decision == "BLOCK"


def test_query_time_window():
    now = datetime.now(timezone.utc)
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event(timestamp=now - timedelta(hours=2)))
    eng.record_event(_make_event(timestamp=now - timedelta(hours=1)))
    results = eng.query_events(
        ForensicQuery(start_time=now - timedelta(hours=1, minutes=30))
    )
    assert len(results) == 1


def test_query_limit():
    eng = SecurityForensicsEngine()
    for i in range(5):
        eng.record_event(_make_event())
    results = eng.query_events(ForensicQuery(limit=2))
    assert len(results) == 2


# ---------------------------------------------------------------------------
# Organization isolation
# ---------------------------------------------------------------------------


def test_query_organization_isolation():
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event(org="org-1"))
    eng.record_event(_make_event(org="org-2"))
    results = eng.query_events(ForensicQuery(organization_id="org-1"))
    assert len(results) == 1
    assert results[0].metadata.get("organization_id") == "org-1"


# ---------------------------------------------------------------------------
# Audit trail integrity
# ---------------------------------------------------------------------------


def test_trail_integrity_intact():
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event())
    eng.record_event(_make_event())
    eng.record_event(_make_event())
    integrity = eng.verify_trail_integrity()
    assert isinstance(integrity, AuditTrailIntegrity)
    assert integrity.integrity_ok is True
    assert integrity.total_events == 3
    assert integrity.tampered_events == 0
    assert integrity.broken_links == 0


def test_trail_integrity_empty():
    eng = SecurityForensicsEngine()
    integrity = eng.verify_trail_integrity()
    assert integrity.integrity_ok is True
    assert integrity.total_events == 0


# ---------------------------------------------------------------------------
# Security summary
# ---------------------------------------------------------------------------


def test_security_summary():
    eng = SecurityForensicsEngine()
    eng.record_event(_make_event(decision="ALLOW", status="allowed"))
    eng.record_event(_make_event(decision="BLOCK", status="blocked"))
    eng.record_event(_make_event(decision="REQUIRE_APPROVAL", status="approval_required"))
    eng.record_event(
        _make_event(
            event_type=ForensicEventType.THREAT_DETECTION.value,
            decision="ALLOW",
        )
    )
    summary = eng.get_security_summary()
    assert isinstance(summary, SecuritySummary)
    assert summary.total_events == 4
    assert summary.blocked_count == 1
    assert summary.approval_required_count == 1
    assert summary.threat_detection_count == 1
    assert "tool_execution" in summary.events_by_type


# ---------------------------------------------------------------------------
# Read-only: no authorization
# ---------------------------------------------------------------------------


def test_forensics_read_only():
    eng = SecurityForensicsEngine()
    # Forensics has no enforce/authorize/allow method
    assert not hasattr(eng, "enforce")
    assert not hasattr(eng, "authorize")
    assert not hasattr(eng, "is_allowed")
