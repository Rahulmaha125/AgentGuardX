"""Repository unit tests for SQLiteAuditRepository and AuditEvent (Step 10)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from database.audit_models import AUDIT_SCHEMA_VERSION, AuditEvent, AuditStorageError
from database.audit_repository import SQLiteAuditRepository


def _make_event(
    *,
    event_id: str | None = None,
    request_id: str = "req-repo-001",
    agent_id: str = "transaction-agent",
    event_type: str = "tool_execution",
    action: str = "execute_tool",
    tool_name: str | None = "fetch_account_history",
    decision: str | None = "ALLOW",
    status: str = "allowed",
    reason: str | None = "Allowed by policy",
    timestamp: datetime | None = None,
    metadata: dict | None = None,
) -> AuditEvent:
    kwargs = {
        "request_id": request_id,
        "agent_id": agent_id,
        "event_type": event_type,
        "action": action,
        "tool_name": tool_name,
        "decision": decision,
        "status": status,
        "reason": reason,
        "metadata": metadata or {},
        "timestamp": timestamp or datetime.now(timezone.utc),
    }
    if event_id is not None:
        kwargs["event_id"] = event_id
    return AuditEvent(**kwargs)


def test_database_initialization_creates_schema_and_indexes(tmp_path):
    db_path = tmp_path / "nested" / "audit.sqlite3"
    repo = SQLiteAuditRepository(db_path)

    assert db_path.exists()
    with sqlite3.connect(db_path) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
        }
        indexes = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index';"
            ).fetchall()
        }

    assert "audit_events" in tables
    assert "idx_audit_events_request_id" in indexes
    assert "idx_audit_events_agent_id" in indexes
    assert "idx_audit_events_timestamp" in indexes


def test_record_and_retrieve_single_and_multiple_events(tmp_path):
    repo = SQLiteAuditRepository(tmp_path / "audit.sqlite3")
    ev1 = _make_event(event_id="ev-1", request_id="req-1", tool_name="fetch_account_history")
    ev2 = _make_event(event_id="ev-2", request_id="req-1", tool_name="check_velocity")

    stored1 = repo.record_event(ev1)
    assert stored1.schema_version == AUDIT_SCHEMA_VERSION
    assert stored1.event_id == "ev-1"

    fetched = repo.get_by_event_id("ev-1")
    assert fetched is not None
    assert fetched.event_id == "ev-1"
    assert fetched.tool_name == "fetch_account_history"

    repo.record_event(ev2)
    req_events = repo.get_by_request_id("req-1")
    assert [e.event_id for e in req_events] == ["ev-1", "ev-2"]
    assert repo.get_by_event_id("does-not-exist") is None


def test_filtering_by_request_id_agent_id_and_decision(tmp_path):
    repo = SQLiteAuditRepository(tmp_path / "audit.sqlite3")
    repo.record_events(
        [
            _make_event(event_id="e1", request_id="req-A", agent_id="transaction-agent", decision="ALLOW", status="allowed"),
            _make_event(event_id="e2", request_id="req-A", agent_id="risk-agent", decision="BLOCK", status="blocked"),
            _make_event(event_id="e3", request_id="req-B", agent_id="risk-agent", decision="REQUIRE_APPROVAL", status="approval_required"),
        ]
    )

    req_a = repo.get_by_request_id("req-A")
    req_b = repo.get_by_request_id("req-B")
    assert [e.event_id for e in req_a] == ["e1", "e2"]
    assert [e.event_id for e in req_b] == ["e3"]

    risk_events = repo.get_by_agent_id("risk-agent")
    assert [e.event_id for e in risk_events] == ["e2", "e3"]

    approvals = repo.list_events(decision="REQUIRE_APPROVAL")
    assert [e.event_id for e in approvals] == ["e3"]


def test_events_ordered_chronologically_by_timestamp_and_sequence(tmp_path):
    repo = SQLiteAuditRepository(tmp_path / "audit.sqlite3")
    base_ts = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)

    # Insert out-of-order timestamps plus identical-timestamp tie-breaking
    repo.record_event(_make_event(event_id="late", request_id="req-ord", timestamp=base_ts + timedelta(seconds=10)))
    repo.record_event(_make_event(event_id="early-1", request_id="req-ord", timestamp=base_ts))
    repo.record_event(_make_event(event_id="early-2", request_id="req-ord", timestamp=base_ts))
    repo.record_event(_make_event(event_id="mid", request_id="req-ord", timestamp=base_ts + timedelta(seconds=5)))

    ordered = repo.get_by_request_id("req-ord")
    assert [e.event_id for e in ordered] == ["early-1", "early-2", "mid", "late"]


def test_malformed_event_and_corrupted_row_handling(tmp_path):
    db_path = tmp_path / "audit.sqlite3"
    repo = SQLiteAuditRepository(db_path)

    # Empty required fields
    with pytest.raises(ValueError):
        AuditEvent(request_id="   ", agent_id="a1", event_type="tool_execution", status="blocked")

    # Invalid decision
    with pytest.raises(ValueError):
        AuditEvent(
            request_id="req-1",
            agent_id="a1",
            event_type="tool_execution",
            decision="PERMIT_ALL",
            status="allowed",
        )

    # Naive timestamp rejected
    with pytest.raises(ValueError):
        AuditEvent(
            request_id="req-1",
            agent_id="a1",
            event_type="tool_execution",
            status="blocked",
            timestamp=datetime(2026, 12, 4, 10, 0, 0),
        )

    # Non-JSON-serializable metadata rejected before DB write
    with pytest.raises(ValueError):
        repo.record_event(
            {
                "request_id": "req-1",
                "agent_id": "a1",
                "event_type": "tool_execution",
                "status": "blocked",
                "metadata": {"bad_obj": object()},
            }
        )

    # SQL injection string in filter does not break parameterized query or table
    assert repo.get_by_request_id("req-1' OR '1'='1") == []

    # Corrupted stored metadata_json fails cleanly with AuditStorageError
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_events (
                schema_version, event_id, request_id, agent_id, event_type,
                status, metadata_json, timestamp
            ) VALUES (1, 'bad-row', 'req-corrupt', 'a1', 'tool_execution', 'blocked', '{not-json', ?);
            """,
            (datetime.now(timezone.utc).isoformat(),),
        )
    with pytest.raises(AuditStorageError):
        repo.get_by_request_id("req-corrupt")


def test_sensitive_metadata_redacted_before_persistence(tmp_path):
    db_path = tmp_path / "audit.sqlite3"
    repo = SQLiteAuditRepository(db_path)

    ev = _make_event(
        event_id="ev-secret",
        request_id="req-sec",
        metadata={
            "api_key": "gsk_super_secret_123",
            "nested": {"password": "hunter2", "token": "tok-999", "amount": 500},
            "authorization": "Bearer xyz",
        },
    )
    repo.record_event(ev)

    raw_bytes = db_path.read_text(encoding="utf-8", errors="ignore")
    assert "gsk_super_secret_123" not in raw_bytes
    assert "hunter2" not in raw_bytes
    assert "tok-999" not in raw_bytes
    assert "Bearer xyz" not in raw_bytes

    stored = repo.get_by_event_id("ev-secret")
    assert stored is not None
    assert stored.metadata["api_key"] == "[REDACTED]"
    assert stored.metadata["nested"]["password"] == "[REDACTED]"
    assert stored.metadata["nested"]["token"] == "[REDACTED]"
    assert stored.metadata["authorization"] == "[REDACTED]"
    assert stored.metadata["nested"]["amount"] == 500


def test_resource_cleanup_and_closed_repository_behavior(tmp_path):
    # Context-managed ':memory:' repository closes cleanly and rejects post-close access
    with SQLiteAuditRepository(":memory:") as mem_repo:
        mem_repo.record_event(_make_event(event_id="mem-1", request_id="req-mem"))
        assert len(mem_repo.get_by_request_id("req-mem")) == 1

    with pytest.raises(AuditStorageError):
        mem_repo.get_by_request_id("req-mem")

    # File-backed repository leaves no open file handles after operations (Windows unlink check)
    db_path = tmp_path / "cleanup.sqlite3"
    file_repo = SQLiteAuditRepository(db_path)
    file_repo.record_event(_make_event(event_id="f-1", request_id="req-file"))
    assert len(file_repo.get_by_request_id("req-file")) == 1
    file_repo.close()
    db_path.unlink()
    assert not db_path.exists()
