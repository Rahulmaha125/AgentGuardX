"""SQLite persistent audit repository for AgentGuard security events."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Optional, Sequence, Union

from database.audit_models import AuditEvent, AuditStorageError
from database.phase3_tables import (
    AGENT_IDENTITIES_TABLE_SQL,
    PHASE3_SCHEMA_SQL,
)

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_version INTEGER NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    action TEXT,
    tool_name TEXT,
    decision TEXT,
    status TEXT NOT NULL,
    reason TEXT,
    policy_id TEXT,
    delegation_id TEXT,
    parent_agent_id TEXT,
    child_agent_id TEXT,
    error_message TEXT,
    metadata_json TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
"""

_CREATE_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_audit_events_request_id ON audit_events (request_id, timestamp, seq_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_events_agent_id ON audit_events (agent_id, timestamp, seq_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events (timestamp, seq_id);",
)

_INSERT_EVENT_SQL = """
INSERT INTO audit_events (
    schema_version,
    event_id,
    request_id,
    agent_id,
    event_type,
    action,
    tool_name,
    decision,
    status,
    reason,
    policy_id,
    delegation_id,
    parent_agent_id,
    child_agent_id,
    error_message,
    metadata_json,
    timestamp
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""


class SQLiteAuditRepository:
    """Thread-safe, parameterized SQLite repository for AuditEvent persistence."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        raw = str(db_path).strip()
        if not raw:
            raise ValueError("db_path must be a non-empty path or ':memory:'")
        self._is_memory = raw == ":memory:"
        self._db_path = raw if self._is_memory else str(Path(raw))
        self._lock = threading.RLock()
        self._memory_conn: Optional[sqlite3.Connection] = None
        self._closed = False
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        if self._closed:
            raise AuditStorageError("Audit repository is closed")
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._memory_conn.row_factory = sqlite3.Row
            return self._memory_conn

        parent_dir = Path(self._db_path).parent
        parent_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_path, timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _release_connection(self, conn: sqlite3.Connection) -> None:
        if not self._is_memory:
            conn.close()

    def initialize(self) -> None:
        """Create the SQLite audit_events table and indexes if they do not exist."""
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.execute(_CREATE_TABLE_SQL)
                        for idx_sql in _CREATE_INDEXES_SQL:
                            conn.execute(idx_sql)
                finally:
                    self._release_connection(conn)
            except AuditStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise AuditStorageError("Failed to initialize audit database") from exc

    def initialize_phase3_tables(self) -> None:
        """Create Phase 3 advanced security tables and agent_identities.

        Extends the database schema without modifying the Phase 1 audit_events
        table. Organization isolation is enforced by storing organization_id on
        every row.
        """
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.execute("PRAGMA foreign_keys = ON;")
                        for statement in PHASE3_SCHEMA_SQL.strip().split(";"):
                            statement = statement.strip()
                            if statement:
                                conn.execute(statement)
                finally:
                    self._release_connection(conn)
            except AuditStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise AuditStorageError(
                    "Failed to initialize Phase 3 security tables"
                ) from exc

    @staticmethod
    def _coerce_event(event: Any) -> AuditEvent:
        if isinstance(event, AuditEvent):
            return event
        if isinstance(event, dict):
            try:
                return AuditEvent.model_validate(event)
            except Exception as exc:
                raise ValueError(f"Invalid audit event payload: {exc}") from exc
        raise ValueError(f"Expected AuditEvent or dict, got {type(event).__name__}")

    @staticmethod
    def _to_row_tuple(event: AuditEvent) -> tuple:
        return (
            event.schema_version,
            event.event_id,
            event.request_id,
            event.agent_id,
            event.event_type,
            event.action,
            event.tool_name,
            event.decision,
            event.status,
            event.reason,
            event.policy_id,
            event.delegation_id,
            event.parent_agent_id,
            event.child_agent_id,
            event.error_message,
            json.dumps(event.metadata, sort_keys=True),
            event.timestamp.astimezone(timezone.utc).isoformat(),
        )

    @staticmethod
    def _from_row(row: sqlite3.Row) -> AuditEvent:
        try:
            metadata = json.loads(row["metadata_json"])
            ts = datetime.fromisoformat(row["timestamp"])
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return AuditEvent(
                schema_version=row["schema_version"],
                event_id=row["event_id"],
                request_id=row["request_id"],
                agent_id=row["agent_id"],
                event_type=row["event_type"],
                action=row["action"],
                tool_name=row["tool_name"],
                decision=row["decision"],
                status=row["status"],
                reason=row["reason"],
                policy_id=row["policy_id"],
                delegation_id=row["delegation_id"],
                parent_agent_id=row["parent_agent_id"],
                child_agent_id=row["child_agent_id"],
                error_message=row["error_message"],
                metadata=metadata,
                timestamp=ts,
            )
        except Exception as exc:
            raise AuditStorageError("Stored audit record is malformed") from exc

    def record_event(self, event: Union[AuditEvent, dict]) -> AuditEvent:
        """Persist a single validated AuditEvent into SQLite."""
        validated = self._coerce_event(event)
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.execute(_INSERT_EVENT_SQL, self._to_row_tuple(validated))
                finally:
                    self._release_connection(conn)
                return validated
            except AuditStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise AuditStorageError("Failed to persist security audit event") from exc

    def record_events(self, events: Sequence[Union[AuditEvent, dict]]) -> List[AuditEvent]:
        """Atomically persist a sequence of validated AuditEvent records."""
        validated = [self._coerce_event(ev) for ev in events]
        if not validated:
            return []
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.executemany(
                            _INSERT_EVENT_SQL,
                            [self._to_row_tuple(ev) for ev in validated],
                        )
                finally:
                    self._release_connection(conn)
                return validated
            except AuditStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise AuditStorageError("Failed to persist security audit batch") from exc

    def get_by_event_id(self, event_id: str) -> Optional[AuditEvent]:
        """Retrieve a single audit event by event_id, or None if not found."""
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("event_id must be a non-empty string")
        with self._lock:
            try:
                conn = self._connect()
                try:
                    cur = conn.execute(
                        "SELECT * FROM audit_events WHERE event_id = ? LIMIT 1;",
                        (event_id.strip(),),
                    )
                    row = cur.fetchone()
                finally:
                    self._release_connection(conn)
                return self._from_row(row) if row is not None else None
            except AuditStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise AuditStorageError("Failed to retrieve audit event") from exc

    def list_events(
        self,
        *,
        request_id: Optional[str] = None,
        agent_id: Optional[str] = None,
        decision: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
        descending: bool = False,
    ) -> List[AuditEvent]:
        """Retrieve persisted audit events ordered deterministically by timestamp."""
        if not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        if not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer")

        clauses: List[str] = []
        params: List[Any] = []

        if request_id is not None:
            if not isinstance(request_id, str) or not request_id.strip():
                raise ValueError("request_id filter must be a non-empty string")
            clauses.append("request_id = ?")
            params.append(request_id.strip())

        if agent_id is not None:
            if not isinstance(agent_id, str) or not agent_id.strip():
                raise ValueError("agent_id filter must be a non-empty string")
            clauses.append("agent_id = ?")
            params.append(agent_id.strip())

        if decision is not None:
            if not isinstance(decision, str) or not decision.strip():
                raise ValueError("decision filter must be a non-empty string")
            clauses.append("decision = ?")
            params.append(decision.strip().upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_dir = "DESC" if descending else "ASC"
        sql = (
            f"SELECT * FROM audit_events {where_sql} "
            f"ORDER BY timestamp {order_dir}, seq_id {order_dir} LIMIT ? OFFSET ?;"
        )
        params.extend([limit, offset])

        with self._lock:
            try:
                conn = self._connect()
                try:
                    cur = conn.execute(sql, tuple(params))
                    rows = cur.fetchall()
                finally:
                    self._release_connection(conn)
                return [self._from_row(row) for row in rows]
            except AuditStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise AuditStorageError("Failed to query audit events") from exc

    def get_by_request_id(self, request_id: str, limit: int = 500) -> List[AuditEvent]:
        """Retrieve all audit events for a specific request_id in chronological order."""
        if not isinstance(request_id, str) or not request_id.strip():
            raise ValueError("request_id must be a non-empty string")
        return self.list_events(request_id=request_id, limit=limit)

    def get_by_agent_id(self, agent_id: str, limit: int = 500) -> List[AuditEvent]:
        """Retrieve all audit events for a specific agent_id in chronological order."""
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        return self.list_events(agent_id=agent_id, limit=limit)

    def close(self) -> None:
        """Close any open persistent connection (required for ':memory:' mode)."""
        with self._lock:
            self._closed = True
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None

    def __enter__(self) -> "SQLiteAuditRepository":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
