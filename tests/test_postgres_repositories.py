"""Offline unit tests for PostgreSQL repositories, config validation, and migration."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, List, Mapping, Optional, Sequence, Tuple

import pytest

from core.config import (
    AgentGuardConfigurationError,
    get_database_url,
    validate_server_configuration,
)
from database.audit_models import AuditEvent, AuditStorageError
from external_integration.models import ExternalAgentRecord, ExternalOrganization
from database.external_identity_repository import (
    ExternalIdentityConflictError,
    ExternalIdentityStorageError,
)
from database.postgres_repositories import (
    PostgresAuditRepository,
    PostgresExternalIdentityRepository,
    normalize_postgres_dsn,
)
from scripts.migrate_sqlite_to_postgres import load_internal_events_readonly
from security.enums import PolicyDecision
from security.policy import SecurityPolicy


class _FakeResult:
    def __init__(self, rows: Optional[List[Mapping[str, Any]]] = None, rowcount: int = 0) -> None:
        self._rows = list(rows or [])
        self.rowcount = rowcount

    def fetchone(self) -> Optional[Mapping[str, Any]]:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> List[Mapping[str, Any]]:
        return list(self._rows)


class _FakeTx:
    def __init__(self, conn: "_FakePgConn") -> None:
        self._conn = conn

    def __enter__(self) -> "_FakeTx":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class _FakeCursor:
    def __init__(self, conn: "_FakePgConn") -> None:
        self._conn = conn
        self.rowcount = 0

    def __enter__(self) -> "_FakeCursor":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> _FakeResult:
        res = self._conn.execute(sql, params)
        self.rowcount = res.rowcount
        return res

    def executemany(self, sql: str, seq: Sequence[Tuple[Any, ...]]) -> None:
        for params in seq:
            self._conn.execute(sql, params)


class _FakePgConn:
    """Minimal in-memory fake mimicking psycopg v3 connection semantics."""

    def __init__(self) -> None:
        self.closed = False
        self.broken = False
        self.queries: List[Tuple[str, Tuple[Any, ...]]] = []
        self.audit_rows: List[dict[str, Any]] = []
        self.schema_version: Optional[int] = None
        self.orgs: dict[str, dict[str, Any]] = {}
        self.agents: dict[Tuple[str, str], str] = {}
        self.replay: set[Tuple[str, str, str, str]] = set()
        self.fail_next_execute: Optional[Exception] = None

    def transaction(self) -> _FakeTx:
        return _FakeTx(self)

    def cursor(self) -> _FakeCursor:
        return _FakeCursor(self)

    def close(self) -> None:
        self.closed = True

    def execute(self, sql: str, params: Tuple[Any, ...] = ()) -> _FakeResult:
        if self.fail_next_execute is not None:
            exc = self.fail_next_execute
            self.fail_next_execute = None
            raise exc
        norm = " ".join(sql.split())
        self.queries.append((norm, params))

        if norm.startswith("CREATE TABLE") or norm.startswith("CREATE INDEX"):
            return _FakeResult()

        if "INSERT INTO external_identity_schema" in norm:
            if self.schema_version is None:
                self.schema_version = params[0]
                return _FakeResult(rowcount=1)
            return _FakeResult(rowcount=0)

        if "SELECT schema_version FROM external_identity_schema" in norm:
            if self.schema_version is None:
                return _FakeResult([])
            return _FakeResult([{"schema_version": self.schema_version}])

        if "INSERT INTO audit_events" in norm:
            ignore_dup = "ON CONFLICT (event_id) DO NOTHING" in norm
            event_id = params[1]
            if any(r["event_id"] == event_id for r in self.audit_rows):
                if ignore_dup:
                    return _FakeResult(rowcount=0)
                raise Exception("duplicate key")
            self.audit_rows.append(
                {
                    "seq_id": len(self.audit_rows) + 1,
                    "schema_version": params[0],
                    "event_id": params[1],
                    "request_id": params[2],
                    "agent_id": params[3],
                    "event_type": params[4],
                    "action": params[5],
                    "tool_name": params[6],
                    "decision": params[7],
                    "status": params[8],
                    "reason": params[9],
                    "policy_id": params[10],
                    "delegation_id": params[11],
                    "parent_agent_id": params[12],
                    "child_agent_id": params[13],
                    "error_message": params[14],
                    "metadata_json": params[15],
                    "timestamp": params[16],
                }
            )
            return _FakeResult(rowcount=1)

        if "SELECT * FROM audit_events WHERE event_id = %s" in norm:
            matches = [r for r in self.audit_rows if r["event_id"] == params[0]]
            return _FakeResult(matches[:1])

        if norm.startswith("SELECT * FROM audit_events"):
            limit, offset = params[-2], params[-1]
            desc = "DESC" in norm
            rows = sorted(
                self.audit_rows,
                key=lambda r: (r["timestamp"], r["seq_id"]),
                reverse=desc,
            )
            return _FakeResult(rows[offset : offset + limit])

        if "INSERT INTO external_organizations" in norm:
            org_id = params[0]
            if org_id in self.orgs:
                err = type("UniqueViolation", (Exception,), {})("dup")
                raise err
            self.orgs[org_id] = {
                "organization_id": params[0],
                "name": params[1],
                "active": params[2],
                "created_at": params[3],
                "policies_json": params[4],
            }
            return _FakeResult(rowcount=1)

        if "SELECT organization_id, name, active, created_at, policies_json FROM external_organizations" in norm:
            return _FakeResult(sorted(self.orgs.values(), key=lambda r: r["organization_id"]))

        if "UPDATE external_organizations" in norm:
            org_id = params[4]
            existing = self.orgs.get(org_id)
            if (
                existing
                and existing["name"] == params[5]
                and existing["active"] == params[6]
                and existing["created_at"] == params[7]
                and existing["policies_json"] == params[8]
            ):
                existing.update(
                    {
                        "name": params[0],
                        "active": params[1],
                        "created_at": params[2],
                        "policies_json": params[3],
                    }
                )
                return _FakeResult(rowcount=1)
            return _FakeResult(rowcount=0)

        if "INSERT INTO external_agents" in norm:
            key = (params[0], params[1])
            if key in self.agents:
                err = type("IntegrityError", (Exception,), {})("dup")
                raise err
            self.agents[key] = params[2]
            return _FakeResult(rowcount=1)

        if "SELECT record_json FROM external_agents" in norm:
            rows = [{"record_json": v} for _, v in sorted(self.agents.items())]
            return _FakeResult(rows)

        if "UPDATE external_agents" in norm:
            key = (params[1], params[2])
            if self.agents.get(key) == params[3]:
                self.agents[key] = params[0]
                return _FakeResult(rowcount=1)
            return _FakeResult(rowcount=0)

        if "INSERT INTO external_replay_markers" in norm:
            marker = (params[0], params[1], params[2], params[3])
            if marker in self.replay:
                return _FakeResult(rowcount=0)
            self.replay.add(marker)
            return _FakeResult(rowcount=1)

        raise AssertionError(f"Unexpected SQL: {norm}")


def _sample_event(event_id: str, *, ecosystem: str = "internal") -> AuditEvent:
    return AuditEvent(
        event_id=event_id,
        request_id="req-pg-1",
        agent_id="coordinator-agent",
        event_type="tool_execution",
        action="fetch_account_history",
        tool_name="fetch_account_history",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        metadata={"ecosystem": ecosystem, "synthetic_demo": True},
        timestamp=datetime(2026, 12, 18, 7, 15, 0, tzinfo=timezone.utc),
    )


def test_normalize_and_config_database_url(monkeypatch):
    assert (
        normalize_postgres_dsn("postgres://user:pass@ep-example.neon.tech/neondb?sslmode=require")
        == "postgresql://user:pass@ep-example.neon.tech/neondb?sslmode=require"
    )
    with pytest.raises(ValueError, match="DATABASE_URL"):
        normalize_postgres_dsn("mysql://user:pass@host/db")

    monkeypatch.setenv("DATABASE_URL", "postgres://u:secret-pw@ep.neon.tech/db?sslmode=require")
    assert get_database_url() == "postgresql://u:secret-pw@ep.neon.tech/db?sslmode=require"

    # Production accepts DATABASE_URL without requiring AGENTGUARD_AUDIT_DB_PATH.
    monkeypatch.setenv("AGENTGUARD_ENVIRONMENT", "production")
    monkeypatch.setenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", "a" * 40)
    monkeypatch.setenv("AGENTGUARD_INTEGRATION_SECRET", "b" * 40)
    monkeypatch.setenv("AGENTGUARD_DEMO_EXECUTION_KEY", "c" * 40)
    monkeypatch.delenv("AGENTGUARD_AUDIT_DB_PATH", raising=False)
    validate_server_configuration()

    # Invalid DATABASE_URL fails without leaking secret password.
    monkeypatch.setenv("DATABASE_URL", "http://u:super-secret-pw@bad-host/db")
    with pytest.raises(AgentGuardConfigurationError) as exc_info:
        validate_server_configuration()
    assert "super-secret-pw" not in str(exc_info.value)


def test_postgres_audit_repository_roundtrip_idempotency_and_reconnect():
    conns: List[_FakePgConn] = []

    def _connect(_dsn: str) -> _FakePgConn:
        c = _FakePgConn()
        if conns:
            c.audit_rows = conns[-1].audit_rows
        conns.append(c)
        return c

    with PostgresAuditRepository(
        "postgresql://u:super-secret@ep.neon.tech/db?sslmode=require",
        connect_fn=_connect,
    ) as repo:
        repo.initialize_phase3_tables()
        ev1 = _sample_event("ev-1")
        ev2 = _sample_event("ev-2")
        repo.record_event(ev1)
        assert repo.get_by_event_id("ev-1") == ev1

        inserted, skipped = repo.record_events_ignore_duplicates([ev1, ev2])
        assert (inserted, skipped) == (1, 1)

        # Simulate Neon idle disconnect on reused connection -> reconnects once cleanly.
        conns[-1].fail_next_execute = type("OperationalError", (Exception,), {})("conn lost")
        rows = repo.list_events(limit=10, descending=True)
        assert [r.event_id for r in rows] == ["ev-2", "ev-1"]
        assert len(conns) == 2

        # Non-transient error raises sanitized AuditStorageError without DSN leakage.
        conns[-1].fail_next_execute = RuntimeError("postgresql://u:super-secret@host")
        with pytest.raises(AuditStorageError) as exc_info:
            repo.get_by_event_id("ev-1")
        assert "super-secret" not in str(exc_info.value)


def test_postgres_external_identity_repository_optimistic_and_replay():
    conn = _FakePgConn()
    repo = PostgresExternalIdentityRepository(
        "postgresql://u:pw@ep.neon.tech/db?sslmode=require",
        connect_fn=lambda _dsn: conn,
    )
    org = ExternalOrganization(
        organization_id="org-1",
        name="Example Corp",
        active=True,
        created_at=datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc),
    )
    repo.insert_organization(org, [])
    with pytest.raises(ExternalIdentityConflictError):
        repo.insert_organization(org, [])

    updated_org = org.model_copy(update={"name": "Example Corp v2"})
    repo.update_organization(
        updated_org,
        [],
        expected_organization=org,
        expected_policies=[],
    )
    with pytest.raises(ExternalIdentityConflictError):
        repo.update_organization(
            updated_org,
            [],
            expected_organization=org,
            expected_policies=[],
        )

    now = datetime(2026, 12, 20, 1, 0, tzinfo=timezone.utc)
    assert repo.consume_replay_marker(
        organization_id="org-1",
        agent_id="ext-1",
        marker_type="nonce",
        marker_value="n-1",
        request_timestamp=now,
    ) is True
    assert repo.consume_replay_marker(
        organization_id="org-1",
        agent_id="ext-1",
        marker_type="nonce",
        marker_value="n-1",
        request_timestamp=now,
    ) is False

    orgs, agents, policies = repo.load_all()
    assert len(orgs) == 1 and orgs[0].name == "Example Corp v2"
    assert agents == []
    assert policies == {"org-1": []}

    repo.close()
    with pytest.raises(ExternalIdentityStorageError):
        repo.load_all()


def test_load_internal_events_readonly_isolates_internal_only(tmp_path: Path):
    db_file = tmp_path / "test_audit.sqlite3"
    conn = sqlite3.connect(db_file)
    conn.execute(
        """
        CREATE TABLE audit_events (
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
    )
    rows = [
        (1, "ev-int", "r1", "coordinator-agent", "tool_execution", "a", "t", "ALLOW", "allowed", None, None, None, None, None, None, '{"ecosystem":"internal"}', "2026-12-18T07:15:00+00:00"),
        (2, "ev-ext", "r2", "ext-1", "tool_execution", "a", "t", "ALLOW", "allowed", None, None, None, None, None, None, '{"ecosystem":"external"}', "2026-12-18T07:16:00+00:00"),
        (3, "ev-sys", "r3", "system", "admin_auth", "a", None, "BLOCK", "blocked", None, None, None, None, None, None, '{"ecosystem":"system"}', "2026-12-18T07:17:00+00:00"),
    ]
    conn.executemany(
        "INSERT INTO audit_events (schema_version, event_id, request_id, agent_id, event_type, action, tool_name, decision, status, reason, policy_id, delegation_id, parent_agent_id, child_agent_id, error_message, metadata_json, timestamp) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    conn.commit()
    conn.close()

    internal_only = load_internal_events_readonly(db_file)
    assert [ev.event_id for ev in internal_only] == ["ev-int"]
