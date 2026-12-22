"""PostgreSQL persistent repositories for AgentGuard (e.g. Neon Free Tier).

Implements the same contracts, validation rules, optimistic-concurrency checks,
and sanitized error handling as ``SQLiteAuditRepository`` and
``SQLiteExternalIdentityRepository``, allowing zero-change API/security layers
when ``DATABASE_URL`` is configured.

Security invariants:
- Parameterized SQL queries only (``%s`` placeholders).
- Never logs or includes DSNs, passwords, or raw driver errors in exceptions.
- Preserves UTC ISO-8601 timestamp sorting and ``seq_id`` tie-breaking.
- Supports safe reconnect once on stale/closed connections (serverless DB wake).
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import urlsplit

from pydantic import ValidationError

from database.audit_models import AuditEvent, AuditStorageError
from external_integration.models import ExternalAgentRecord, ExternalOrganization
from database.external_identity_repository import (
    ExternalIdentityConflictError,
    ExternalIdentityStorageError,
)
from security.policy import SecurityPolicy

_SCHEMA_VERSION = 1

_PG_CREATE_AUDIT_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq_id BIGSERIAL PRIMARY KEY,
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

_PG_CREATE_AUDIT_INDEXES_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_audit_events_request_id ON audit_events (request_id, timestamp, seq_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_events_agent_id ON audit_events (agent_id, timestamp, seq_id);",
    "CREATE INDEX IF NOT EXISTS idx_audit_events_timestamp ON audit_events (timestamp, seq_id);",
)

_PG_INSERT_EVENT_SQL = """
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
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
);
"""

_PG_INSERT_EVENT_IGNORE_SQL = """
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
) VALUES (
    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
) ON CONFLICT (event_id) DO NOTHING;
"""

_PG_PHASE3_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS agent_identities (
        agent_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'registered',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (agent_id, organization_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_agent_identities_org ON agent_identities (organization_id);",
    """
    CREATE TABLE IF NOT EXISTS trust_scores (
        agent_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        score DOUBLE PRECISION NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
        level TEXT NOT NULL,
        reason TEXT NOT NULL,
        change_reason TEXT NOT NULL,
        updated_by TEXT NOT NULL,
        previous_score DOUBLE PRECISION,
        previous_level TEXT,
        updated_at TEXT NOT NULL,
        CONSTRAINT fk_trust_agent_org FOREIGN KEY (agent_id, organization_id)
            REFERENCES agent_identities(agent_id, organization_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_trust_scores_agent_org ON trust_scores (agent_id, organization_id, updated_at);",
    """
    CREATE TABLE IF NOT EXISTS behavioral_baselines (
        id BIGSERIAL PRIMARY KEY,
        agent_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        invocation_count INTEGER NOT NULL DEFAULT 0 CHECK (invocation_count >= 0),
        first_seen TEXT,
        last_seen TEXT,
        updated_at TEXT NOT NULL,
        CONSTRAINT fk_behavior_agent_org FOREIGN KEY (agent_id, organization_id)
            REFERENCES agent_identities(agent_id, organization_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_behavioral_baselines_agent_org ON behavioral_baselines (agent_id, organization_id, tool_name);",
    """
    CREATE TABLE IF NOT EXISTS risk_assessments (
        id BIGSERIAL PRIMARY KEY,
        agent_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        score DOUBLE PRECISION NOT NULL CHECK (score >= 0.0 AND score <= 1.0),
        level TEXT NOT NULL,
        trust_score DOUBLE PRECISION,
        anomaly_score DOUBLE PRECISION,
        cold_start INTEGER NOT NULL DEFAULT 0 CHECK (cold_start IN (0, 1)),
        assessed_at TEXT NOT NULL,
        CONSTRAINT fk_risk_agent_org FOREIGN KEY (agent_id, organization_id)
            REFERENCES agent_identities(agent_id, organization_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_risk_assessments_agent_org ON risk_assessments (agent_id, organization_id, assessed_at);",
    """
    CREATE TABLE IF NOT EXISTS a2a_messages (
        id BIGSERIAL PRIMARY KEY,
        message_id TEXT NOT NULL UNIQUE,
        correlation_id TEXT,
        sender_agent_id TEXT NOT NULL,
        sender_organization_id TEXT NOT NULL,
        recipient_agent_id TEXT NOT NULL,
        recipient_organization_id TEXT NOT NULL,
        message_type TEXT NOT NULL,
        scope TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        nonce TEXT NOT NULL,
        key_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        CONSTRAINT fk_a2a_sender FOREIGN KEY (sender_agent_id, sender_organization_id)
            REFERENCES agent_identities(agent_id, organization_id),
        CONSTRAINT fk_a2a_recipient FOREIGN KEY (recipient_agent_id, recipient_organization_id)
            REFERENCES agent_identities(agent_id, organization_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_a2a_messages_recipient ON a2a_messages (recipient_agent_id, recipient_organization_id, created_at);",
    "CREATE INDEX IF NOT EXISTS idx_a2a_messages_correlation ON a2a_messages (correlation_id);",
    """
    CREATE TABLE IF NOT EXISTS threat_detections (
        id BIGSERIAL PRIMARY KEY,
        detection_id TEXT NOT NULL UNIQUE,
        agent_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        threat_type TEXT NOT NULL,
        severity TEXT NOT NULL,
        confidence DOUBLE PRECISION NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
        reason TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        CONSTRAINT fk_threat_agent_org FOREIGN KEY (agent_id, organization_id)
            REFERENCES agent_identities(agent_id, organization_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_threat_detections_agent_org ON threat_detections (agent_id, organization_id, detected_at);",
    """
    CREATE TABLE IF NOT EXISTS event_traces (
        id BIGSERIAL PRIMARY KEY,
        trace_id TEXT NOT NULL UNIQUE,
        request_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        agent_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        CONSTRAINT fk_trace_event FOREIGN KEY (event_id)
            REFERENCES audit_events(event_id)
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_event_traces_request_id ON event_traces (request_id);",
    "CREATE INDEX IF NOT EXISTS idx_event_traces_trace_id ON event_traces (trace_id);",
)

_PG_CREATE_EXT_SCHEMA_TABLE = """
CREATE TABLE IF NOT EXISTS external_identity_schema (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    schema_version INTEGER NOT NULL
);
"""
_PG_CREATE_EXT_ORGS_TABLE = """
CREATE TABLE IF NOT EXISTS external_organizations (
    organization_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL,
    policies_json TEXT NOT NULL
);
"""
_PG_CREATE_EXT_AGENTS_TABLE = """
CREATE TABLE IF NOT EXISTS external_agents (
    organization_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    PRIMARY KEY (organization_id, agent_id),
    FOREIGN KEY (organization_id)
        REFERENCES external_organizations (organization_id)
        ON UPDATE CASCADE ON DELETE RESTRICT
);
"""
_PG_CREATE_EXT_REPLAY_TABLE = """
CREATE TABLE IF NOT EXISTS external_replay_markers (
    organization_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    marker_type TEXT NOT NULL,
    marker_value TEXT NOT NULL,
    request_timestamp TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (organization_id, agent_id, marker_type, marker_value)
);
"""


def normalize_postgres_dsn(dsn: str) -> str:
    """Validate and normalize a PostgreSQL URL without exposing its value."""
    raw = str(dsn).strip()
    if not raw:
        raise ValueError("DATABASE_URL must be a non-empty PostgreSQL URL.")
    parsed = urlsplit(raw)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError("DATABASE_URL must be a valid postgres:// or postgresql:// URL.")
    if parsed.scheme == "postgres":
        return "postgresql://" + raw[len("postgres://"):]
    return raw


def _default_psycopg_connect(dsn: str) -> Any:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL support requires psycopg[binary] to be installed."
        ) from exc
    return psycopg.connect(
        dsn,
        connect_timeout=15,
        row_factory=dict_row,
        autocommit=False,
    )


def _is_integrity_error(exc: BaseException) -> bool:
    name = type(exc).__name__
    if name in {"IntegrityError", "UniqueViolation", "ForeignKeyViolation"}:
        return True
    try:
        import psycopg
        return isinstance(exc, psycopg.IntegrityError)
    except ImportError:
        return False


def _is_transient_conn_error(exc: BaseException) -> bool:
    name = type(exc).__name__
    if name in {"OperationalError", "InterfaceError"}:
        return True
    try:
        import psycopg
        return isinstance(exc, (psycopg.OperationalError, psycopg.InterfaceError))
    except ImportError:
        return False


class _ManagedPostgresConnection:
    """Thread-safe lazy connection wrapper with single reconnect on stale DB."""

    def __init__(
        self,
        dsn: str,
        *,
        connect_fn: Optional[Callable[[str], Any]] = None,
        closed_error_cls: type[Exception],
    ) -> None:
        self._dsn = normalize_postgres_dsn(dsn)
        self._connect_fn = connect_fn or _default_psycopg_connect
        self._closed_error_cls = closed_error_cls
        self._lock = threading.RLock()
        self._conn: Optional[Any] = None
        self._closed = False

    def _drop_conn(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    def _ensure_conn(self) -> Any:
        if self._closed:
            raise self._closed_error_cls("Database repository is closed")
        conn = self._conn
        if conn is not None and (getattr(conn, "closed", False) or getattr(conn, "broken", False)):
            self._drop_conn()
            conn = None
        if conn is None:
            conn = self._connect_fn(self._dsn)
            self._conn = conn
        return conn

    def run_in_tx(self, fn: Callable[[Any], Any]) -> Any:
        with self._lock:
            for attempt in range(2):
                reused = self._conn is not None
                conn = self._ensure_conn()
                try:
                    with conn.transaction():
                        return fn(conn)
                except Exception as exc:
                    if reused and attempt == 0 and _is_transient_conn_error(exc):
                        self._drop_conn()
                        continue
                    raise

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._drop_conn()


class PostgresAuditRepository:
    """Thread-safe, parameterized PostgreSQL repository for AuditEvent persistence."""

    def __init__(
        self,
        dsn: str,
        *,
        connect_fn: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self._db = _ManagedPostgresConnection(
            dsn,
            connect_fn=connect_fn,
            closed_error_cls=AuditStorageError,
        )
        self.initialize()

    def initialize(self) -> None:
        """Create PostgreSQL audit_events table and indexes if they do not exist."""
        def _init(conn: Any) -> None:
            conn.execute(_PG_CREATE_AUDIT_TABLE_SQL)
            for idx_sql in _PG_CREATE_AUDIT_INDEXES_SQL:
                conn.execute(idx_sql)

        try:
            self._db.run_in_tx(_init)
        except AuditStorageError:
            raise
        except Exception as exc:
            raise AuditStorageError("Failed to initialize audit database") from exc

    def initialize_phase3_tables(self) -> None:
        """Create Phase 3 security tables and agent_identities if missing."""
        def _init_phase3(conn: Any) -> None:
            for statement in _PG_PHASE3_STATEMENTS:
                conn.execute(statement)

        try:
            self._db.run_in_tx(_init_phase3)
        except AuditStorageError:
            raise
        except Exception as exc:
            raise AuditStorageError("Failed to initialize Phase 3 security tables") from exc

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
    def _from_row(row: Mapping[str, Any]) -> AuditEvent:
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
        """Persist a single validated AuditEvent into PostgreSQL."""
        validated = self._coerce_event(event)
        values = self._to_row_tuple(validated)

        def _insert(conn: Any) -> None:
            conn.execute(_PG_INSERT_EVENT_SQL, values)

        try:
            self._db.run_in_tx(_insert)
            return validated
        except AuditStorageError:
            raise
        except Exception as exc:
            raise AuditStorageError("Failed to persist security audit event") from exc

    def record_events(self, events: Sequence[Union[AuditEvent, dict]]) -> List[AuditEvent]:
        """Atomically persist a sequence of validated AuditEvent records."""
        validated = [self._coerce_event(ev) for ev in events]
        if not validated:
            return []
        rows = [self._to_row_tuple(ev) for ev in validated]

        def _insert_many(conn: Any) -> None:
            with conn.cursor() as cur:
                cur.executemany(_PG_INSERT_EVENT_SQL, rows)

        try:
            self._db.run_in_tx(_insert_many)
            return validated
        except AuditStorageError:
            raise
        except Exception as exc:
            raise AuditStorageError("Failed to persist security audit batch") from exc

    def record_events_ignore_duplicates(
        self,
        events: Sequence[Union[AuditEvent, dict]],
    ) -> Tuple[int, int]:
        """Idempotently insert events using ON CONFLICT (event_id) DO NOTHING.

        Returns ``(inserted_count, skipped_count)`` without overwriting rows.
        """
        validated = [self._coerce_event(ev) for ev in events]
        if not validated:
            return 0, 0
        rows = [self._to_row_tuple(ev) for ev in validated]

        def _upsert(conn: Any) -> Tuple[int, int]:
            inserted = 0
            skipped = 0
            with conn.cursor() as cur:
                for row in rows:
                    cur.execute(_PG_INSERT_EVENT_IGNORE_SQL, row)
                    if cur.rowcount == 1:
                        inserted += 1
                    else:
                        skipped += 1
            return inserted, skipped

        try:
            return self._db.run_in_tx(_upsert)
        except AuditStorageError:
            raise
        except Exception as exc:
            raise AuditStorageError("Failed to import security audit batch") from exc

    def get_by_event_id(self, event_id: str) -> Optional[AuditEvent]:
        """Retrieve a single audit event by event_id, or None if not found."""
        if not isinstance(event_id, str) or not event_id.strip():
            raise ValueError("event_id must be a non-empty string")
        clean_id = event_id.strip()

        def _select(conn: Any) -> Optional[Mapping[str, Any]]:
            return conn.execute(
                "SELECT * FROM audit_events WHERE event_id = %s LIMIT 1;",
                (clean_id,),
            ).fetchone()

        try:
            row = self._db.run_in_tx(_select)
            return self._from_row(row) if row is not None else None
        except AuditStorageError:
            raise
        except Exception as exc:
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
            clauses.append("request_id = %s")
            params.append(request_id.strip())

        if agent_id is not None:
            if not isinstance(agent_id, str) or not agent_id.strip():
                raise ValueError("agent_id filter must be a non-empty string")
            clauses.append("agent_id = %s")
            params.append(agent_id.strip())

        if decision is not None:
            if not isinstance(decision, str) or not decision.strip():
                raise ValueError("decision filter must be a non-empty string")
            clauses.append("decision = %s")
            params.append(decision.strip().upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order_dir = "DESC" if descending else "ASC"
        sql = (
            f"SELECT * FROM audit_events {where_sql} "
            f"ORDER BY timestamp {order_dir}, seq_id {order_dir} LIMIT %s OFFSET %s;"
        )
        params.extend([limit, offset])

        def _query(conn: Any) -> List[Mapping[str, Any]]:
            return conn.execute(sql, tuple(params)).fetchall()

        try:
            rows = self._db.run_in_tx(_query)
            return [self._from_row(row) for row in rows]
        except AuditStorageError:
            raise
        except Exception as exc:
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
        self._db.close()

    def __enter__(self) -> "PostgresAuditRepository":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class PostgresExternalIdentityRepository:
    """Thread-safe PostgreSQL store for external organizations and agent identities."""

    def __init__(
        self,
        dsn: str,
        *,
        connect_fn: Optional[Callable[[str], Any]] = None,
    ) -> None:
        self._db = _ManagedPostgresConnection(
            dsn,
            connect_fn=connect_fn,
            closed_error_cls=ExternalIdentityStorageError,
        )
        self.initialize()

    @staticmethod
    def _organization_values(
        organization: ExternalOrganization,
        policies: List[SecurityPolicy],
    ) -> Tuple[str, str, int, str, str]:
        policies_json = json.dumps(
            [policy.model_dump(mode="json") for policy in policies],
            sort_keys=True,
            separators=(",", ":"),
        )
        return (
            organization.organization_id,
            organization.name,
            int(organization.active),
            organization.created_at.isoformat(),
            policies_json,
        )

    @staticmethod
    def _agent_json(record: ExternalAgentRecord) -> str:
        return json.dumps(
            record.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        )

    def initialize(self) -> None:
        """Create versioned identity tables without altering existing audit tables."""
        def _init(conn: Any) -> None:
            conn.execute(_PG_CREATE_EXT_SCHEMA_TABLE)
            conn.execute(
                "INSERT INTO external_identity_schema (singleton_id, schema_version) "
                "VALUES (1, %s) ON CONFLICT (singleton_id) DO NOTHING;",
                (_SCHEMA_VERSION,),
            )
            row = conn.execute(
                "SELECT schema_version FROM external_identity_schema WHERE singleton_id = 1;"
            ).fetchone()
            if row is None or row["schema_version"] != _SCHEMA_VERSION:
                raise ExternalIdentityStorageError(
                    "Unsupported external identity database schema"
                )
            conn.execute(_PG_CREATE_EXT_ORGS_TABLE)
            conn.execute(_PG_CREATE_EXT_AGENTS_TABLE)
            conn.execute(_PG_CREATE_EXT_REPLAY_TABLE)
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_external_agents_org "
                "ON external_agents (organization_id);"
            )

        try:
            self._db.run_in_tx(_init)
        except ExternalIdentityStorageError:
            raise
        except Exception as exc:
            raise ExternalIdentityStorageError(
                "Failed to initialize external identity storage"
            ) from exc

    def load_all(
        self,
    ) -> Tuple[
        List[ExternalOrganization],
        List[ExternalAgentRecord],
        Dict[str, List[SecurityPolicy]],
    ]:
        """Load validated organization and agent records; never return raw SQL rows."""
        def _load(conn: Any) -> Tuple[List[Mapping[str, Any]], List[Mapping[str, Any]]]:
            org_rows = conn.execute(
                "SELECT organization_id, name, active, created_at, policies_json "
                "FROM external_organizations ORDER BY organization_id;"
            ).fetchall()
            agent_rows = conn.execute(
                "SELECT record_json FROM external_agents "
                "ORDER BY organization_id, agent_id;"
            ).fetchall()
            return org_rows, agent_rows

        try:
            org_rows, agent_rows = self._db.run_in_tx(_load)
            organizations: List[ExternalOrganization] = []
            organization_policies: Dict[str, List[SecurityPolicy]] = {}
            for row in org_rows:
                organization = ExternalOrganization(
                    organization_id=row["organization_id"],
                    name=row["name"],
                    active=bool(row["active"]),
                    created_at=row["created_at"],
                )
                policy_data = json.loads(row["policies_json"])
                if not isinstance(policy_data, list):
                    raise ValueError("organization policies must be a list")
                organizations.append(organization)
                organization_policies[organization.organization_id] = [
                    SecurityPolicy.model_validate(policy) for policy in policy_data
                ]

            agents = [
                ExternalAgentRecord.model_validate_json(row["record_json"])
                for row in agent_rows
            ]
            return organizations, agents, organization_policies
        except ExternalIdentityStorageError:
            raise
        except (ValueError, TypeError, ValidationError) as exc:
            raise ExternalIdentityStorageError(
                "Failed to load external identity records"
            ) from exc
        except Exception as exc:
            raise ExternalIdentityStorageError(
                "Failed to load external identity records"
            ) from exc

    def insert_organization(
        self,
        organization: ExternalOrganization,
        policies: List[SecurityPolicy],
    ) -> None:
        values = self._organization_values(organization, policies)

        def _insert(conn: Any) -> None:
            conn.execute(
                "INSERT INTO external_organizations "
                "(organization_id, name, active, created_at, policies_json) "
                "VALUES (%s, %s, %s, %s, %s);",
                values,
            )

        try:
            self._db.run_in_tx(_insert)
        except ExternalIdentityStorageError:
            raise
        except Exception as exc:
            if _is_integrity_error(exc):
                raise ExternalIdentityConflictError(
                    "External organization already exists"
                ) from exc
            raise ExternalIdentityStorageError(
                "Failed to save external organization"
            ) from exc

    def update_organization(
        self,
        organization: ExternalOrganization,
        policies: List[SecurityPolicy],
        *,
        expected_organization: ExternalOrganization,
        expected_policies: List[SecurityPolicy],
    ) -> None:
        params = (
            organization.name,
            int(organization.active),
            organization.created_at.isoformat(),
            self._organization_values(organization, policies)[4],
            expected_organization.organization_id,
            expected_organization.name,
            int(expected_organization.active),
            expected_organization.created_at.isoformat(),
            self._organization_values(expected_organization, expected_policies)[4],
        )

        def _update(conn: Any) -> None:
            result = conn.execute(
                "UPDATE external_organizations "
                "SET name = %s, active = %s, created_at = %s, policies_json = %s "
                "WHERE organization_id = %s AND name = %s AND active = %s "
                "AND created_at = %s AND policies_json = %s;",
                params,
            )
            if result.rowcount != 1:
                raise ExternalIdentityConflictError(
                    "External organization changed concurrently"
                )

        try:
            self._db.run_in_tx(_update)
        except (ExternalIdentityConflictError, ExternalIdentityStorageError):
            raise
        except Exception as exc:
            raise ExternalIdentityStorageError(
                "Failed to update external organization"
            ) from exc

    def insert_agent(self, record: ExternalAgentRecord) -> None:
        params = (record.organization_id, record.agent_id, self._agent_json(record))

        def _insert(conn: Any) -> None:
            conn.execute(
                "INSERT INTO external_agents "
                "(organization_id, agent_id, record_json) VALUES (%s, %s, %s);",
                params,
            )

        try:
            self._db.run_in_tx(_insert)
        except ExternalIdentityStorageError:
            raise
        except Exception as exc:
            if _is_integrity_error(exc):
                raise ExternalIdentityConflictError(
                    "External agent already exists or organization is unavailable"
                ) from exc
            raise ExternalIdentityStorageError("Failed to save external agent") from exc

    def update_agent(
        self,
        record: ExternalAgentRecord,
        *,
        expected_record: ExternalAgentRecord,
    ) -> None:
        params = (
            self._agent_json(record),
            expected_record.organization_id,
            expected_record.agent_id,
            self._agent_json(expected_record),
        )

        def _update(conn: Any) -> None:
            result = conn.execute(
                "UPDATE external_agents SET record_json = %s "
                "WHERE organization_id = %s AND agent_id = %s AND record_json = %s;",
                params,
            )
            if result.rowcount != 1:
                raise ExternalIdentityConflictError("External agent changed concurrently")

        try:
            self._db.run_in_tx(_update)
        except (ExternalIdentityConflictError, ExternalIdentityStorageError):
            raise
        except Exception as exc:
            raise ExternalIdentityStorageError("Failed to update external agent") from exc

    def consume_replay_marker(
        self,
        *,
        organization_id: str,
        agent_id: str,
        marker_type: str,
        marker_value: str,
        request_timestamp: datetime,
    ) -> bool:
        """Atomically record and return whether a replay marker is new."""
        params = (
            organization_id,
            agent_id,
            marker_type,
            marker_value,
            request_timestamp.astimezone(timezone.utc).isoformat(),
            datetime.now(timezone.utc).isoformat(),
        )

        def _insert(conn: Any) -> bool:
            result = conn.execute(
                "INSERT INTO external_replay_markers "
                "(organization_id, agent_id, marker_type, marker_value, "
                "request_timestamp, recorded_at) VALUES (%s, %s, %s, %s, %s, %s) "
                "ON CONFLICT (organization_id, agent_id, marker_type, marker_value) "
                "DO NOTHING;",
                params,
            )
            return result.rowcount == 1

        try:
            return self._db.run_in_tx(_insert)
        except ExternalIdentityStorageError:
            raise
        except Exception as exc:
            raise ExternalIdentityStorageError(
                "Failed to record external replay protection marker"
            ) from exc

    def close(self) -> None:
        self._db.close()
