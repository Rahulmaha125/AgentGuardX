"""Safe, read-only-source, idempotent SQLite -> PostgreSQL internal audit migration.

Usage:
  1. Dry-run (inspect counts only; does not connect to PostgreSQL):
     python scripts/migrate_sqlite_to_postgres.py --dry-run

  2. Migrate internal audit events into PostgreSQL (reads DATABASE_URL from env):
     $env:DATABASE_URL="postgresql://..."   # never commit or paste into chat
     python scripts/migrate_sqlite_to_postgres.py

Guarantees:
- Opens local SQLite strictly in read-only mode (``?mode=ro``).
- Exports ONLY ``ecosystem == 'internal'`` audit events by default (excludes
  ``external`` and ``system`` records to preserve ecosystem isolation).
- Validates every event against ``AuditEvent`` before insertion.
- Uses ``INSERT ... ON CONFLICT (event_id) DO NOTHING`` so re-running is safe
  and creates zero duplicates without overwriting existing records.
- Never prints ``DATABASE_URL``, credentials, or event payload contents.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import quote

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from database.audit_models import AuditEvent
from database.postgres_repositories import PostgresAuditRepository


def load_internal_events_readonly(
    sqlite_path: Path,
    *,
    include_external: bool = False,
) -> List[AuditEvent]:
    """Read and validate scoped audit events from SQLite in strict read-only mode."""
    resolved = sqlite_path.resolve()
    if not resolved.is_file():
        raise FileNotFoundError(f"SQLite database not found: {resolved}")

    uri_path = quote(resolved.as_posix(), safe="/:")
    uri = f"file:{uri_path}?mode=ro"
    allowed_ecosystems: Tuple[str, ...] = (
        ("internal", "external") if include_external else ("internal",)
    )
    placeholders = ", ".join("?" for _ in allowed_ecosystems)
    sql = (
        "SELECT schema_version, event_id, request_id, agent_id, event_type, action, "
        "tool_name, decision, status, reason, policy_id, delegation_id, "
        "parent_agent_id, child_agent_id, error_message, metadata_json, timestamp "
        "FROM audit_events "
        f"WHERE json_extract(metadata_json, '$.ecosystem') IN ({placeholders}) "
        "ORDER BY timestamp ASC, seq_id ASC;"
    )

    conn = sqlite3.connect(uri, uri=True)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(sql, allowed_ecosystems).fetchall()
    finally:
        conn.close()

    events: List[AuditEvent] = []
    for row in rows:
        metadata = json.loads(row["metadata_json"])
        ts = datetime.fromisoformat(row["timestamp"])
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        events.append(
            AuditEvent(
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
        )
    return events


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently migrate local SQLite internal audit events to PostgreSQL."
    )
    parser.add_argument(
        "--sqlite-path",
        type=Path,
        default=PROJECT_ROOT / "agentguard_audit.sqlite3",
        help="Path to the local SQLite database (opened read-only).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and print counts without connecting to PostgreSQL.",
    )
    parser.add_argument(
        "--include-external",
        action="store_true",
        help="Also include ecosystem='external' events (OFF by default).",
    )
    args = parser.parse_args(argv)

    events = load_internal_events_readonly(
        args.sqlite_path,
        include_external=args.include_external,
    )
    internal_count = sum(1 for ev in events if ev.metadata.get("ecosystem") == "internal")
    external_count = sum(1 for ev in events if ev.metadata.get("ecosystem") == "external")
    unique_requests = len({ev.request_id for ev in events})
    delegation_count = sum(1 for ev in events if ev.event_type == "delegation")
    tool_count = sum(1 for ev in events if ev.event_type == "tool_execution")

    print(
        f"Source (read-only): {len(events)} validated events "
        f"(internal={internal_count}, external={external_count}, "
        f"requests={unique_requests}, delegation={delegation_count}, tool_execution={tool_count})"
    )

    if args.dry_run:
        print("Dry-run complete. No target database connection was opened.")
        return 0

    database_url = os.getenv("DATABASE_URL", "").strip()
    if not database_url:
        print("ERROR: DATABASE_URL environment variable is not set.", file=sys.stderr)
        return 2

    with PostgresAuditRepository(database_url) as repo:
        inserted, skipped = repo.record_events_ignore_duplicates(events)
        # Count internal events present after migration without exposing payloads.
        target_rows = repo.list_events(limit=10_000, descending=False)
        target_internal = sum(
            1 for ev in target_rows if ev.metadata.get("ecosystem") == "internal"
        )

    print(
        f"Migration complete: inserted={inserted}, skipped_existing={skipped}, "
        f"target_internal_total={target_internal}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
