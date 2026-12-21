"""Security Intelligence & Forensics for AgentGuard Phase 3.

Provides security event tracing, forensic querying, audit-trail integrity
verification, and security intelligence summaries built on the Phase 1
audit event model (AuditEvent / SQLiteAuditRepository).

Design rules (mandatory):
  * Every security event is traceable via request_id / correlation_id across
    modules (trust, behavior, risk, communication, runtime, threat).
  * Audit trail integrity is verified via a hash chain; tampering is
    detectable.
  * Forensic queries are deterministic and organization-isolated.
  * Forensics NEVER independently authorizes or blocks — it is a
    read-only investigative layer.
  * No plaintext secrets or credentials are stored in traces or summaries.
  * Thread-safe.

Integrates with SQLiteAuditRepository when available; falls back to an
in-memory event store otherwise.
"""

from __future__ import annotations

import hashlib
import threading
import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pydantic import BaseModel, Field, field_validator

from database.audit_models import AuditEvent
from security.exceptions import SecurityError


class ForensicEventType(str, Enum):
    """Categories of forensic/security events."""

    TOOL_EXECUTION = "tool_execution"
    DELEGATION = "delegation"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    TRUST_CHANGE = "trust_change"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    RISK_ASSESSMENT = "risk_assessment"
    RUNTIME_BLOCK = "runtime_block"
    COMMUNICATION_VIOLATION = "communication_violation"
    THREAT_DETECTION = "threat_detection"
    POLICY_CHANGE = "policy_change"


class ForensicQuery(BaseModel):
    """Criteria for forensic querying of security events."""

    model_config = {"frozen": True}

    agent_id: Optional[str] = None
    organization_id: Optional[str] = None
    event_type: Optional[ForensicEventType] = None
    request_id: Optional[str] = None
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    decision: Optional[str] = None
    limit: int = Field(default=100, ge=1, le=10000)

    @field_validator("agent_id", "organization_id", "request_id", "decision")
    @classmethod
    def _strip_optional_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None

    @field_validator("start_time", "end_time")
    @classmethod
    def _ensure_utc_or_none(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class SecurityEventTrace(BaseModel):
    """A trace of related security events linked by request_id."""

    model_config = {"frozen": True}

    request_id: str
    events: List[AuditEvent] = Field(default_factory=list)
    event_count: int = Field(default=0, ge=0)
    first_event_time: Optional[datetime] = None
    last_event_time: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    organizations_involved: List[str] = Field(default_factory=list)
    agents_involved: List[str] = Field(default_factory=list)
    decisions: List[str] = Field(default_factory=list)

    @field_validator("request_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("first_event_time", "last_event_time")
    @classmethod
    def _ensure_utc_or_none(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class SecuritySummary(BaseModel):
    """Aggregated security intelligence summary for an agent or organization."""

    model_config = {"frozen": True}

    agent_id: Optional[str] = None
    organization_id: Optional[str] = None
    time_window_start: Optional[datetime] = None
    time_window_end: Optional[datetime] = None
    total_events: int = Field(default=0, ge=0)
    events_by_type: Dict[str, int] = Field(default_factory=dict)
    events_by_decision: Dict[str, int] = Field(default_factory=dict)
    events_by_agent: Dict[str, int] = Field(default_factory=dict)
    unique_agents: int = Field(default=0, ge=0)
    unique_requests: int = Field(default=0, ge=0)
    blocked_count: int = Field(default=0, ge=0)
    approval_required_count: int = Field(default=0, ge=0)
    threat_detection_count: int = Field(default=0, ge=0)

    @field_validator("time_window_start", "time_window_end")
    @classmethod
    def _ensure_utc_or_none(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class AuditTrailIntegrity(BaseModel):
    """Result of verifying the audit trail hash chain."""

    model_config = {"frozen": True}

    total_events: int = Field(default=0, ge=0)
    verified_events: int = Field(default=0, ge=0)
    tampered_events: int = Field(default=0, ge=0)
    broken_links: int = Field(default=0, ge=0)
    integrity_ok: bool = False
    first_broken_at: Optional[datetime] = None


class SecurityForensicsError(SecurityError):
    """Raised when forensics operations fail."""


# ---------------------------------------------------------------------------
# Security Forensics Engine
# ---------------------------------------------------------------------------


class SecurityForensicsEngine:
    """Thread-safe security intelligence and forensics service.

    Records security events, supports forensic querying and trace
    reconstruction, verifies audit-trail integrity, and produces security
    intelligence summaries. Read-only: never authorizes or blocks.
    """

    def __init__(
        self,
        *,
        audit_repository: Optional[Any] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._audit_repository = audit_repository
        # In-memory fallback store: event_id -> AuditEvent
        self._events: Dict[str, AuditEvent] = {}
        # request_id -> list of event_ids (ordered)
        self._traces: Dict[str, List[str]] = {}
        # Hash chain: event_id -> (previous_hash, current_hash)
        self._hash_chain: Dict[str, Tuple[str, str]] = {}
        self._chain_head: Optional[str] = None

    # ------------------------------------------------------------------
    # Event recording
    # ------------------------------------------------------------------

    def record_event(self, event: AuditEvent) -> str:
        """Record a security audit event and extend the hash chain.

        Returns the event_id. Never stores plaintext secrets.
        """
        event_id = event.event_id.strip()
        with self._lock:
            # Persist to SQLite repository if available
            if self._audit_repository is not None:
                try:
                    self._audit_repository.insert_event(event)
                except Exception:
                    # Repository write failure is non-fatal; in-memory copy
                    # is retained for forensics.
                    pass

            # Extend hash chain
            previous_hash = self._chain_head or "0" * 64
            current_hash = self._compute_chain_hash(previous_hash, event)
            self._hash_chain[event_id] = (previous_hash, current_hash)
            self._chain_head = event_id

            # Store in memory
            self._events[event_id] = event
            if event.request_id not in self._traces:
                self._traces[event.request_id] = []
            self._traces[event.request_id].append(event_id)

        return event_id

    # ------------------------------------------------------------------
    # Forensic querying
    # ------------------------------------------------------------------

    def query_events(self, query: ForensicQuery) -> List[AuditEvent]:
        """Query security events matching the given criteria.

        Results are returned newest first, limited by query.limit.
        Organization isolation is enforced when organization_id is set.
        """
        with self._lock:
            events = list(self._events.values())

        results = []
        for event in events:
            if query.agent_id is not None and event.agent_id != query.agent_id:
                continue
            if query.organization_id is not None:
                # AuditEvent has no organization_id field directly; check metadata
                org = event.metadata.get("organization_id")
                if org != query.organization_id:
                    continue
            if query.event_type is not None and event.event_type != query.event_type.value:
                continue
            if query.request_id is not None and event.request_id != query.request_id:
                continue
            if query.decision is not None and event.decision != query.decision:
                continue
            if query.start_time is not None and event.timestamp < query.start_time:
                continue
            if query.end_time is not None and event.timestamp > query.end_time:
                continue
            results.append(event)

        results.sort(key=lambda e: e.timestamp, reverse=True)
        return results[: query.limit]

    # ------------------------------------------------------------------
    # Trace reconstruction
    # ------------------------------------------------------------------

    def get_trace(self, request_id: str) -> Optional[SecurityEventTrace]:
        """Reconstruct the security trace for a request (newest first)."""
        clean_request_id = request_id.strip()
        if not clean_request_id:
            return None
        with self._lock:
            event_ids = list(self._traces.get(clean_request_id, []))
        events = [self._events[eid] for eid in event_ids if eid in self._events]
        if not events:
            return None
        events.sort(key=lambda e: e.timestamp)
        orgs = sorted({e.metadata.get("organization_id", "") for e in events if e.metadata.get("organization_id")})
        agents = sorted({e.agent_id for e in events})
        decisions = sorted({e.decision for e in events if e.decision})
        first = events[0].timestamp
        last = events[-1].timestamp
        duration = None
        if first and last:
            duration = (last - first).total_seconds()
        return SecurityEventTrace(
            request_id=clean_request_id,
            events=events,
            event_count=len(events),
            first_event_time=first,
            last_event_time=last,
            duration_seconds=duration,
            organizations_involved=[o for o in orgs if o],
            agents_involved=agents,
            decisions=decisions,
        )

    # ------------------------------------------------------------------
    # Audit trail integrity
    # ------------------------------------------------------------------

    def verify_trail_integrity(self) -> AuditTrailIntegrity:
        """Verify the hash-chain integrity of the audit trail.

        Detects tampering: any event whose content changed or whose chain
        link is broken.
        """
        with self._lock:
            chain = dict(self._hash_chain)
            head = self._chain_head
            events = dict(self._events)

        total = len(events)
        verified = 0
        tampered = 0
        broken = 0
        first_broken = None

        # Walk the chain from head
        current = head
        visited = set()
        while current is not None and current not in visited:
            visited.add(current)
            if current not in events or current not in chain:
                broken += 1
                if first_broken is None:
                    first_broken = datetime.now(timezone.utc)
                break
            previous_hash, current_hash = chain[current]
            event = events[current]
            expected_hash = self._compute_chain_hash(previous_hash, event)
            if expected_hash != current_hash:
                tampered += 1
                if first_broken is None:
                    first_broken = event.timestamp
            else:
                verified += 1
            current = previous_hash if previous_hash != "0" * 64 else None

        integrity_ok = tampered == 0 and broken == 0
        return AuditTrailIntegrity(
            total_events=total,
            verified_events=verified,
            tampered_events=tampered,
            broken_links=broken,
            integrity_ok=integrity_ok,
            first_broken_at=first_broken,
        )

    # ------------------------------------------------------------------
    # Security intelligence summary
    # ------------------------------------------------------------------

    def get_security_summary(
        self,
        *,
        agent_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
    ) -> SecuritySummary:
        """Return an aggregated security intelligence summary."""
        query = ForensicQuery(
            agent_id=agent_id,
            organization_id=organization_id,
            start_time=start_time,
            end_time=end_time,
            limit=10000,
        )
        events = self.query_events(query)

        events_by_type: Dict[str, int] = {}
        events_by_decision: Dict[str, int] = {}
        events_by_agent: Dict[str, int] = {}
        blocked = 0
        approval_required = 0
        threat_count = 0
        unique_requests = set()

        for event in events:
            events_by_type[event.event_type] = events_by_type.get(event.event_type, 0) + 1
            if event.decision:
                events_by_decision[event.decision] = events_by_decision.get(event.decision, 0) + 1
            events_by_agent[event.agent_id] = events_by_agent.get(event.agent_id, 0) + 1
            unique_requests.add(event.request_id)
            if event.decision == "BLOCK":
                blocked += 1
            elif event.decision == "REQUIRE_APPROVAL":
                approval_required += 1
            if event.event_type == ForensicEventType.THREAT_DETECTION.value:
                threat_count += 1

        return SecuritySummary(
            agent_id=agent_id,
            organization_id=organization_id,
            time_window_start=start_time,
            time_window_end=end_time,
            total_events=len(events),
            events_by_type=events_by_type,
            events_by_decision=events_by_decision,
            events_by_agent=events_by_agent,
            unique_agents=len(events_by_agent),
            unique_requests=len(unique_requests),
            blocked_count=blocked,
            approval_required_count=approval_required,
            threat_detection_count=threat_count,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _compute_chain_hash(previous_hash: str, event: AuditEvent) -> str:
        """Compute a deterministic hash chain link for an event."""
        payload = (
            f"{previous_hash}|{event.event_id}|{event.request_id}|"
            f"{event.agent_id}|{event.event_type}|{event.status}|"
            f"{event.decision or ''}|{event.timestamp.isoformat()}|"
            f"{event.reason or ''}"
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()


__all__ = [
    "ForensicEventType",
    "ForensicQuery",
    "SecurityEventTrace",
    "SecuritySummary",
    "AuditTrailIntegrity",
    "SecurityForensicsError",
    "SecurityForensicsEngine",
]
