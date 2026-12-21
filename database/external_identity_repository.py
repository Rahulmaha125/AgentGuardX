"""SQLite persistence for external organizations and agent identities."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

from pydantic import ValidationError

from external_integration.models import ExternalAgentRecord, ExternalOrganization
from security.policy import SecurityPolicy


_SCHEMA_VERSION = 1
_CREATE_SCHEMA_TABLE = """
CREATE TABLE IF NOT EXISTS external_identity_schema (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    schema_version INTEGER NOT NULL
);
"""
_CREATE_ORGANIZATIONS_TABLE = """
CREATE TABLE IF NOT EXISTS external_organizations (
    organization_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    created_at TEXT NOT NULL,
    policies_json TEXT NOT NULL
);
"""
_CREATE_AGENTS_TABLE = """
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
_CREATE_REPLAY_TABLE = """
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


class ExternalIdentityStorageError(RuntimeError):
    """Safe error raised when external identity storage cannot be used."""


class ExternalIdentityConflictError(RuntimeError):
    """Raised when a concurrent update would overwrite newer identity state."""


class SQLiteExternalIdentityRepository:
    """Thread-safe SQLite store sharing the configured AgentGuard database."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        raw_path = str(db_path).strip()
        if not raw_path:
            raise ValueError("db_path must be a non-empty path or ':memory:'")
        self._is_memory = raw_path == ":memory:"
        self._db_path = raw_path if self._is_memory else str(Path(raw_path))
        self._lock = threading.RLock()
        self._memory_conn: Optional[sqlite3.Connection] = None
        self._closed = False
        self.initialize()

    def _connect(self) -> sqlite3.Connection:
        if self._closed:
            raise ExternalIdentityStorageError("External identity storage is closed")
        if self._is_memory:
            if self._memory_conn is None:
                self._memory_conn = sqlite3.connect(":memory:", check_same_thread=False)
                self._memory_conn.row_factory = sqlite3.Row
            conn = self._memory_conn
        else:
            parent_dir = Path(self._db_path).parent
            parent_dir.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self._db_path, timeout=10.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _release_connection(self, conn: sqlite3.Connection) -> None:
        if not self._is_memory:
            conn.close()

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
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.execute(_CREATE_SCHEMA_TABLE)
                        conn.execute(
                            "INSERT OR IGNORE INTO external_identity_schema "
                            "(singleton_id, schema_version) VALUES (1, ?);",
                            (_SCHEMA_VERSION,),
                        )
                        row = conn.execute(
                            "SELECT schema_version FROM external_identity_schema "
                            "WHERE singleton_id = 1;"
                        ).fetchone()
                        if row is None or row["schema_version"] != _SCHEMA_VERSION:
                            raise ExternalIdentityStorageError(
                                "Unsupported external identity database schema"
                            )
                        conn.execute(_CREATE_ORGANIZATIONS_TABLE)
                        conn.execute(_CREATE_AGENTS_TABLE)
                        conn.execute(_CREATE_REPLAY_TABLE)
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS idx_external_agents_org "
                            "ON external_agents (organization_id);"
                        )
                finally:
                    self._release_connection(conn)
            except ExternalIdentityStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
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
        with self._lock:
            try:
                conn = self._connect()
                try:
                    org_rows = conn.execute(
                        "SELECT organization_id, name, active, created_at, policies_json "
                        "FROM external_organizations ORDER BY organization_id;"
                    ).fetchall()
                    agent_rows = conn.execute(
                        "SELECT record_json FROM external_agents "
                        "ORDER BY organization_id, agent_id;"
                    ).fetchall()
                finally:
                    self._release_connection(conn)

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
            except (sqlite3.Error, OSError, ValueError, TypeError, ValidationError) as exc:
                raise ExternalIdentityStorageError(
                    "Failed to load external identity records"
                ) from exc

    def insert_organization(
        self,
        organization: ExternalOrganization,
        policies: List[SecurityPolicy],
    ) -> None:
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.execute(
                            "INSERT INTO external_organizations "
                            "(organization_id, name, active, created_at, policies_json) "
                            "VALUES (?, ?, ?, ?, ?);",
                            self._organization_values(organization, policies),
                        )
                finally:
                    self._release_connection(conn)
            except sqlite3.IntegrityError as exc:
                raise ExternalIdentityConflictError(
                    "External organization already exists"
                ) from exc
            except ExternalIdentityStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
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
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        result = conn.execute(
                            "UPDATE external_organizations "
                            "SET name = ?, active = ?, created_at = ?, policies_json = ? "
                            "WHERE organization_id = ? AND name = ? AND active = ? "
                            "AND created_at = ? AND policies_json = ?;",
                            (
                                organization.name,
                                int(organization.active),
                                organization.created_at.isoformat(),
                                self._organization_values(organization, policies)[4],
                                expected_organization.organization_id,
                                expected_organization.name,
                                int(expected_organization.active),
                                expected_organization.created_at.isoformat(),
                                self._organization_values(
                                    expected_organization, expected_policies
                                )[4],
                            ),
                        )
                        if result.rowcount != 1:
                            raise ExternalIdentityConflictError(
                                "External organization changed concurrently"
                            )
                finally:
                    self._release_connection(conn)
            except ExternalIdentityConflictError:
                raise
            except ExternalIdentityStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise ExternalIdentityStorageError(
                    "Failed to update external organization"
                ) from exc

    def insert_agent(self, record: ExternalAgentRecord) -> None:
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        conn.execute(
                            "INSERT INTO external_agents "
                            "(organization_id, agent_id, record_json) VALUES (?, ?, ?);",
                            (record.organization_id, record.agent_id, self._agent_json(record)),
                        )
                finally:
                    self._release_connection(conn)
            except sqlite3.IntegrityError as exc:
                raise ExternalIdentityConflictError(
                    "External agent already exists or organization is unavailable"
                ) from exc
            except ExternalIdentityStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise ExternalIdentityStorageError(
                    "Failed to save external agent"
                ) from exc

    def update_agent(
        self,
        record: ExternalAgentRecord,
        *,
        expected_record: ExternalAgentRecord,
    ) -> None:
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        result = conn.execute(
                            "UPDATE external_agents SET record_json = ? "
                            "WHERE organization_id = ? AND agent_id = ? AND record_json = ?;",
                            (
                                self._agent_json(record),
                                expected_record.organization_id,
                                expected_record.agent_id,
                                self._agent_json(expected_record),
                            ),
                        )
                        if result.rowcount != 1:
                            raise ExternalIdentityConflictError(
                                "External agent changed concurrently"
                            )
                finally:
                    self._release_connection(conn)
            except ExternalIdentityConflictError:
                raise
            except ExternalIdentityStorageError:
                raise
            except (sqlite3.Error, OSError) as exc:
                raise ExternalIdentityStorageError(
                    "Failed to update external agent"
                ) from exc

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
        with self._lock:
            try:
                conn = self._connect()
                try:
                    with conn:
                        result = conn.execute(
                            "INSERT OR IGNORE INTO external_replay_markers "
                            "(organization_id, agent_id, marker_type, marker_value, "
                            "request_timestamp, recorded_at) VALUES (?, ?, ?, ?, ?, ?);",
                            (
                                organization_id,
                                agent_id,
                                marker_type,
                                marker_value,
                                request_timestamp.astimezone(timezone.utc).isoformat(),
                                datetime.now(timezone.utc).isoformat(),
                            ),
                        )
                        return result.rowcount == 1
                finally:
                    self._release_connection(conn)
            except (sqlite3.Error, OSError) as exc:
                raise ExternalIdentityStorageError(
                    "Failed to record external replay protection marker"
                ) from exc

    def close(self) -> None:
        """Close the retained connection when using the in-memory SQLite mode."""
        with self._lock:
            self._closed = True
            if self._memory_conn is not None:
                self._memory_conn.close()
                self._memory_conn = None
