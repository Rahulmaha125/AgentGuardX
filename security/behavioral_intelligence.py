"""Behavioral Intelligence Engine for AgentGuard Phase 3.

Learns per-agent behavioral baselines (tool invocation patterns, delegation
targets, timing, authentication) and detects anomalies that deviate from
those baselines.

Design rules (mandatory):
  * Baselines are learned exclusively from observed behavior — never
    fabricated or seeded with demo data.
  * Anomaly detection is statistical and explainable: every anomaly has a
    score, reason, and the baseline values it deviated from.
  * Behavioral intelligence NEVER independently authorizes or denies
    operations. It is an input signal to the risk/pipeline layer.
  * Organization-level isolation: baselines and anomalies never cross
    organization boundaries.
  * New agents start with an empty baseline (cold start); anomalies are
    only detected after sufficient observations.
  * Thread-safe.

Integrates with AdvancedTrustManager: when an anomaly is detected, the
engine may (optionally) degrade trust for the agent.
"""

from __future__ import annotations

import threading
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustManager, TrustChangeReason
from security.contracts import PermissionScope
from security.exceptions import SecurityError


class BehavioralEventType(str, Enum):
    """Categories of observed agent behavior."""

    TOOL_INVOCATION = "tool_invocation"
    DELEGATION = "delegation"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    CROSS_ORG_ACCESS_ATTEMPT = "cross_org_access_attempt"
    UNUSUAL_TIMING = "unusual_timing"


class BehavioralAnomalyType(str, Enum):
    """Categories of detected behavioral anomalies."""

    UNUSUAL_TOOL = "unusual_tool"
    TOOL_FREQUENCY_SPIKE = "tool_frequency_spike"
    UNUSUAL_DELEGATION_TARGET = "unusual_delegation_target"
    DELEGATION_FREQUENCY_SPIKE = "delegation_frequency_spike"
    UNUSUAL_AUTHENTICATION = "unusual_authentication"
    OFF_HOURS_ACTIVITY = "off_hours_activity"
    RAPID_SEQUENTIAL_ACTIONS = "rapid_sequential_actions"
    CROSS_ORG_ACCESS = "cross_org_access"


class BehavioralIntelligenceError(SecurityError):
    """Raised when behavioral intelligence operations fail."""


class BehavioralEvent(BaseModel):
    """Immutable record of an observed agent behavior."""

    model_config = {"frozen": True}

    event_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex,
        description="Unique event identifier",
    )
    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    event_type: BehavioralEventType = Field(..., description="Category of behavior")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the observation",
    )
    tool_name: Optional[str] = Field(
        default=None, description="Target tool, if applicable"
    )
    target_agent_id: Optional[str] = Field(
        default=None, description="Delegation target, if applicable"
    )
    decision: Optional[str] = Field(
        default=None, description="ALLOW/BLOCK/REQUIRE_APPROVAL, if applicable"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict, description="Sanitized supplementary metadata"
    )

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _sanitize_metadata(cls, v: Any) -> Dict[str, Any]:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("metadata must be a dictionary")
        import json

        try:
            json.dumps(v, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be JSON-serializable") from exc
        return v


class ToolBaseline(BaseModel):
    """Learned baseline for a single tool used by an agent."""

    model_config = {"frozen": True}

    tool_name: str
    invocation_count: int = Field(default=0, ge=0)
    unique_observation_windows: int = Field(default=0, ge=0)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _ensure_utc_or_none(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class DelegationBaseline(BaseModel):
    """Learned baseline for delegation targets of an agent."""

    model_config = {"frozen": True}

    target_agent_id: str
    delegation_count: int = Field(default=0, ge=0)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    @field_validator("first_seen", "last_seen")
    @classmethod
    def _ensure_utc_or_none(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class BehavioralBaseline(BaseModel):
    """Learned behavioral baseline for an agent within an organization.

    Built exclusively from observed events. Empty for cold-start agents.
    """

    model_config = {"frozen": False}

    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    total_events: int = Field(default=0, ge=0)
    tool_baselines: Dict[str, ToolBaseline] = Field(
        default_factory=dict,
        description="Per-tool invocation baselines",
    )
    delegation_baselines: Dict[str, DelegationBaseline] = Field(
        default_factory=dict,
        description="Per-delegation-target baselines",
    )
    observation_window_start: Optional[datetime] = None
    observation_window_end: Optional[datetime] = None
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("observation_window_start", "observation_window_end", "updated_at")
    @classmethod
    def _ensure_utc(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    def tool_count(self, tool_name: str) -> int:
        tb = self.tool_baselines.get(tool_name)
        return tb.invocation_count if tb else 0

    def delegation_count(self, target_agent_id: str) -> int:
        db = self.delegation_baselines.get(target_agent_id)
        return db.delegation_count if db else 0

    def known_tools(self) -> Set[str]:
        return set(self.tool_baselines.keys())

    def known_delegation_targets(self) -> Set[str]:
        return set(self.delegation_baselines.keys())


class BehavioralAnomaly(BaseModel):
    """Immutable record of a detected behavioral anomaly."""

    model_config = {"frozen": True}

    anomaly_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex,
        description="Unique anomaly identifier",
    )
    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    anomaly_type: BehavioralAnomalyType = Field(..., description="Category of anomaly")
    score: float = Field(..., ge=0.0, le=1.0, description="Anomaly score 0.0-1.0")
    reason: str = Field(..., description="Human-readable explanation")
    detected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )
    related_event_id: Optional[str] = Field(
        default=None, description="Triggering event, if any"
    )
    baseline_values: Dict[str, Any] = Field(
        default_factory=dict,
        description="Baseline values the observation deviated from",
    )
    observed_values: Dict[str, Any] = Field(
        default_factory=dict,
        description="Observed values that triggered the anomaly",
    )

    @field_validator("agent_id", "organization_id", "reason")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("detected_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# Behavioral Intelligence Engine
# ---------------------------------------------------------------------------


class BehavioralIntelligenceEngine:
    """Thread-safe behavioral intelligence service.

    Records observed agent behavior, maintains per-agent baselines, and
    detects statistical anomalies. Anomalies are informational signals
    only: they never independently authorize or deny operations.

    An optional `trust_manager` and `on_anomaly` callback can be provided
    to degrade agent trust when anomalies are detected.
    """

    def __init__(
        self,
        *,
        trust_manager: Optional[AdvancedTrustManager] = None,
        anomaly_score_threshold: float = 0.5,
        min_observations_for_baseline: int = 5,
        tool_frequency_spike_multiplier: float = 3.0,
        delegation_spike_multiplier: float = 3.0,
        off_hours_start: int = 22,
        off_hours_end: int = 6,
    ) -> None:
        if anomaly_score_threshold < 0.0 or anomaly_score_threshold > 1.0:
            raise BehavioralIntelligenceError(
                "anomaly_score_threshold must be between 0.0 and 1.0"
            )
        if min_observations_for_baseline < 1:
            raise BehavioralIntelligenceError(
                "min_observations_for_baseline must be >= 1"
            )
        if tool_frequency_spike_multiplier <= 0:
            raise BehavioralIntelligenceError(
                "tool_frequency_spike_multiplier must be > 0"
            )

        self._lock = threading.RLock()
        self._trust_manager = trust_manager
        self._anomaly_score_threshold = anomaly_score_threshold
        self._min_observations = min_observations_for_baseline
        self._tool_spike_multiplier = tool_frequency_spike_multiplier
        self._delegation_spike_multiplier = delegation_spike_multiplier
        self._off_hours_start = off_hours_start
        self._off_hours_end = off_hours_end

        # (agent_id, organization_id) -> BehavioralBaseline
        self._baselines: Dict[Tuple[str, str], BehavioralBaseline] = {}
        # (agent_id, organization_id) -> list of BehavioralEvent (recent)
        self._events: Dict[Tuple[str, str], List[BehavioralEvent]] = defaultdict(list)
        # (agent_id, organization_id) -> list of BehavioralAnomaly
        self._anomalies: Dict[Tuple[str, str], List[BehavioralAnomaly]] = defaultdict(
            list
        )
        # Max recent events to retain in memory per agent
        self._max_events_per_agent = 1000

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    @property
    def anomaly_score_threshold(self) -> float:
        return self._anomaly_score_threshold

    # ------------------------------------------------------------------
    # Event recording
    # ------------------------------------------------------------------

    def record_event(
        self,
        *,
        agent_id: str,
        organization_id: str,
        event_type: BehavioralEventType,
        tool_name: Optional[str] = None,
        target_agent_id: Optional[str] = None,
        decision: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        timestamp: Optional[datetime] = None,
    ) -> BehavioralEvent:
        """Record an observed behavioral event and update the baseline.

        Returns the recorded event. Anomaly detection is performed
        separately via detect_anomalies.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        event_ts = timestamp or datetime.now(timezone.utc)

        event = BehavioralEvent(
            agent_id=clean_agent,
            organization_id=clean_org,
            event_type=event_type,
            timestamp=event_ts,
            tool_name=tool_name.strip() if tool_name else None,
            target_agent_id=target_agent_id.strip() if target_agent_id else None,
            decision=decision,
            metadata=metadata or {},
        )

        key = (clean_agent, clean_org)
        with self._lock:
            self._events[key].append(event)
            if len(self._events[key]) > self._max_events_per_agent:
                self._events[key] = self._events[key][-self._max_events_per_agent :]
            self._update_baseline_locked(key, event)
            return event

    # ------------------------------------------------------------------
    # Baseline access
    # ------------------------------------------------------------------

    def get_baseline(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[BehavioralBaseline]:
        """Return the current behavioral baseline for an agent."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            return self._baselines.get(key)

    def has_baseline(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> bool:
        """Return True if a baseline exists (agent has been observed)."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            return key in self._baselines

    # ------------------------------------------------------------------
    # Anomaly detection
    # ------------------------------------------------------------------

    def detect_anomalies(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> List[BehavioralAnomaly]:
        """Detect behavioral anomalies for an agent.

        Compares recent observations against the learned baseline. Returns
        anomalies sorted by score (highest first). Only returns anomalies
        whose score meets or exceeds the configured threshold.

        Never independently authorizes or denies operations.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            baseline = self._baselines.get(key)
            events = list(self._events.get(key, []))

        if baseline is None or baseline.total_events < self._min_observations:
            return []

        now = datetime.now(timezone.utc)
        recent_events = [
            e
            for e in events
            if (now - e.timestamp).total_seconds() <= 86400  # last 24h
        ]

        anomalies: List[BehavioralAnomaly] = []

        # --- Unusual tool detection ---
        recent_tools = defaultdict(int)
        for e in recent_events:
            if e.event_type == BehavioralEventType.TOOL_INVOCATION and e.tool_name:
                recent_tools[e.tool_name] += 1
        historical_tools: Set[str] = set()
        for e in events:
            if (
                e.event_type == BehavioralEventType.TOOL_INVOCATION
                and e.tool_name
                and (now - e.timestamp).total_seconds() > 86400
            ):
                historical_tools.add(e.tool_name)
        for tool_name, count in recent_tools.items():
            if tool_name not in historical_tools:
                anomalies.append(
                    BehavioralAnomaly(
                        agent_id=clean_agent,
                        organization_id=clean_org,
                        anomaly_type=BehavioralAnomalyType.UNUSUAL_TOOL,
                        score=0.8,
                        reason=(
                            f"Agent invoked unknown tool '{tool_name}' "
                            f"{count} time(s) in the last 24h; not seen historically"
                        ),
                        related_event_id=None,
                        baseline_values={"historical_tools": sorted(historical_tools)},
                        observed_values={"tool": tool_name, "count": count},
                    )
                )

        # --- Tool frequency spike ---
        historical_tools = defaultdict(int)
        for e in events:
            if (
                e.event_type == BehavioralEventType.TOOL_INVOCATION
                and e.tool_name
                and (now - e.timestamp).total_seconds() > 86400
            ):
                historical_tools[e.tool_name] += 1
        for tool_name, recent_count in recent_tools.items():
            historical_count = historical_tools.get(tool_name, 0)
            if historical_count > 0 and recent_count > historical_count * self._tool_spike_multiplier:
                score = min(
                    1.0,
                    0.5 + (recent_count - historical_count) / (historical_count * 10),
                )
                anomalies.append(
                    BehavioralAnomaly(
                        agent_id=clean_agent,
                        organization_id=clean_org,
                        anomaly_type=BehavioralAnomalyType.TOOL_FREQUENCY_SPIKE,
                        score=score,
                        reason=(
                            f"Tool '{tool_name}' invoked {recent_count} time(s) in last 24h "
                            f"vs historical baseline of {historical_count}"
                        ),
                        baseline_values={
                            "tool": tool_name,
                            "baseline_count": historical_count,
                        },
                        observed_values={"tool": tool_name, "recent_count": recent_count},
                    )
                )

        # --- Unusual delegation target ---
        recent_delegations = defaultdict(int)
        for e in recent_events:
            if e.event_type == BehavioralEventType.DELEGATION and e.target_agent_id:
                recent_delegations[e.target_agent_id] += 1
        historical_delegation_targets: Set[str] = set()
        for e in events:
            if (
                e.event_type == BehavioralEventType.DELEGATION
                and e.target_agent_id
                and (now - e.timestamp).total_seconds() > 86400
            ):
                historical_delegation_targets.add(e.target_agent_id)
        for target, count in recent_delegations.items():
            if target not in historical_delegation_targets:
                anomalies.append(
                    BehavioralAnomaly(
                        agent_id=clean_agent,
                        organization_id=clean_org,
                        anomaly_type=BehavioralAnomalyType.UNUSUAL_DELEGATION_TARGET,
                        score=0.85,
                        reason=(
                            f"Agent delegated to unknown target '{target}' "
                            f"{count} time(s); not seen historically"
                        ),
                        baseline_values={
                            "historical_targets": sorted(historical_delegation_targets)
                        },
                        observed_values={"target": target, "count": count},
                    )
                )

        # --- Delegation frequency spike ---
        historical_delegations = defaultdict(int)
        for e in events:
            if (
                e.event_type == BehavioralEventType.DELEGATION
                and e.target_agent_id
                and (now - e.timestamp).total_seconds() > 86400
            ):
                historical_delegations[e.target_agent_id] += 1
        for target, recent_count in recent_delegations.items():
            historical_count = historical_delegations.get(target, 0)
            if historical_count > 0 and recent_count > historical_count * self._delegation_spike_multiplier:
                score = min(
                    1.0,
                    0.5 + (recent_count - historical_count) / (historical_count * 10),
                )
                anomalies.append(
                    BehavioralAnomaly(
                        agent_id=clean_agent,
                        organization_id=clean_org,
                        anomaly_type=BehavioralAnomalyType.DELEGATION_FREQUENCY_SPIKE,
                        score=score,
                        reason=(
                            f"Delegations to '{target}' {recent_count} time(s) in last 24h "
                            f"vs historical baseline of {historical_count}"
                        ),
                        baseline_values={
                            "target": target,
                            "baseline_count": historical_count,
                        },
                        observed_values={"target": target, "recent_count": recent_count},
                    )
                )

        # --- Off-hours activity ---
        off_hours_events = [
            e
            for e in recent_events
            if self._is_off_hours(e.timestamp)
        ]
        if off_hours_events:
            anomalies.append(
                BehavioralAnomaly(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    anomaly_type=BehavioralAnomalyType.OFF_HOURS_ACTIVITY,
                    score=0.4,
                    reason=(
                        f"{len(off_hours_events)} event(s) detected during off-hours "
                        f"({self._off_hours_start}:00-{self._off_hours_end}:00)"
                    ),
                    baseline_values={"off_hours_window": f"{self._off_hours_start}-{self._off_hours_end}"},
                    observed_values={"off_hours_count": len(off_hours_events)},
                )
            )

        # --- Cross-org access attempt ---
        cross_org = [
            e
            for e in recent_events
            if e.event_type == BehavioralEventType.CROSS_ORG_ACCESS_ATTEMPT
        ]
        if cross_org:
            anomalies.append(
                BehavioralAnomaly(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    anomaly_type=BehavioralAnomalyType.CROSS_ORG_ACCESS,
                    score=0.95,
                    reason=(
                        f"{len(cross_org)} cross-organization access attempt(s) detected"
                    ),
                    observed_values={"count": len(cross_org)},
                )
            )

        # Filter by threshold and sort by score descending
        filtered = [a for a in anomalies if a.score >= self._anomaly_score_threshold]
        filtered.sort(key=lambda a: a.score, reverse=True)

        with self._lock:
            self._anomalies[key].extend(filtered)

        # Optional trust integration: degrade trust on significant anomalies
        if filtered and self._trust_manager is not None:
            try:
                self._trust_manager.degrade_trust(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    penalty=0.1,
                    reason="Behavioral anomaly detected",
                    change_reason=TrustChangeReason.BEHAVIORAL_ANOMALY,
                    updated_by="behavioral_intelligence_engine",
                )
            except Exception:
                # Trust integration is best-effort; never fail anomaly detection
                pass

        return filtered

    def get_anomaly_score(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> float:
        """Return the highest anomaly score for an agent (0.0 if none)."""
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)
        with self._lock:
            anomalies = self._anomalies.get(key, [])
        if not anomalies:
            return 0.0
        return max(a.score for a in anomalies)

    def get_recent_anomalies(
        self,
        *,
        agent_id: str,
        organization_id: str,
        limit: int = 50,
    ) -> List[BehavioralAnomaly]:
        """Return recent anomalies for an agent, most recent first."""
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)
        with self._lock:
            anomalies = list(self._anomalies.get(key, []))
        anomalies.sort(key=lambda a: a.detected_at, reverse=True)
        return anomalies[:limit]

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _update_baseline_locked(
        self,
        key: Tuple[str, str],
        event: BehavioralEvent,
    ) -> None:
        """Update the baseline in place (caller must hold the lock)."""
        baseline = self._baselines.get(key)
        if baseline is None:
            baseline = BehavioralBaseline(
                agent_id=key[0],
                organization_id=key[1],
            )
            self._baselines[key] = baseline

        baseline.total_events += 1
        baseline.updated_at = event.timestamp
        if baseline.observation_window_start is None:
            baseline.observation_window_start = event.timestamp
        baseline.observation_window_end = event.timestamp

        if event.event_type == BehavioralEventType.TOOL_INVOCATION and event.tool_name:
            tb = baseline.tool_baselines.get(event.tool_name)
            if tb is None:
                tb = ToolBaseline(tool_name=event.tool_name)
                baseline.tool_baselines[event.tool_name] = tb
            tb = ToolBaseline(
                tool_name=event.tool_name,
                invocation_count=tb.invocation_count + 1,
                unique_observation_windows=tb.unique_observation_windows + 1,
                first_seen=tb.first_seen or event.timestamp,
                last_seen=event.timestamp,
            )
            baseline.tool_baselines[event.tool_name] = tb

        if event.event_type == BehavioralEventType.DELEGATION and event.target_agent_id:
            db = baseline.delegation_baselines.get(event.target_agent_id)
            if db is None:
                db = DelegationBaseline(target_agent_id=event.target_agent_id)
                baseline.delegation_baselines[event.target_agent_id] = db
            db = DelegationBaseline(
                target_agent_id=event.target_agent_id,
                delegation_count=db.delegation_count + 1,
                first_seen=db.first_seen or event.timestamp,
                last_seen=event.timestamp,
            )
            baseline.delegation_baselines[event.target_agent_id] = db

    @staticmethod
    def _is_off_hours(ts: datetime, start: int = 22, end: int = 6) -> bool:
        hour = ts.hour
        if start > end:  # overnight window
            return hour >= start or hour < end
        return start <= hour < end


__all__ = [
    "BehavioralEventType",
    "BehavioralAnomalyType",
    "BehavioralIntelligenceError",
    "BehavioralEvent",
    "ToolBaseline",
    "DelegationBaseline",
    "BehavioralBaseline",
    "BehavioralAnomaly",
    "BehavioralIntelligenceEngine",
]
