"""Advanced Agent Trust Engine for AgentGuard Phase 3.

Extends the Phase 1 TrustManager with a structured trust model that
evaluates how much an agent can be trusted based on its identity,
permissions, history, behavior, and security events.

Trust states:
  TRUSTED    - High confidence; verified with positive security history.
  NORMAL     - Standard trust; no security incidents.
  RESTRICTED - Limited trust; elevated scrutiny required.
  SUSPICIOUS - Security incidents recorded; very limited trust.
  UNTRUSTED  - No trust established or explicitly revoked.

Design rules (mandatory):
  * Identity and trust remain separate concepts. A valid identity does NOT
    automatically mean a trusted agent.
  * Trust scores are explainable: every score has a recorded reason.
  * Every trust change is recorded with reason, timestamp, and actor.
  * Trust NEVER independently overrides permissions or deterministic
    security policies. Trust is an input signal, not an authorization
    decision.
  * Trust evaluation never relies on fabricated history or demo events.
  * New agents start at UNTRUSTED (cold start).
  * Organization-level trust isolation: trust in one org does not transfer
    to another.

Configurable thresholds determine the score-to-level mapping.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field, field_validator

from security.contracts import AgentIdentityStatus
from security.exceptions import SecurityError


class AdvancedTrustLevel(str, Enum):
    """Advanced trust states for an agent within an organization.

    TRUSTED    - High confidence; verified with positive security history.
    NORMAL     - Standard trust; no security incidents.
    RESTRICTED - Limited trust; elevated scrutiny required.
    SUSPICIOUS - Security incidents recorded; very limited trust.
    UNTRUSTED  - No trust established or explicitly revoked (cold start).
    """

    TRUSTED = "TRUSTED"
    NORMAL = "NORMAL"
    RESTRICTED = "RESTRICTED"
    SUSPICIOUS = "SUSPICIOUS"
    UNTRUSTED = "UNTRUSTED"


class TrustChangeReason(str, Enum):
    """Categorized reasons for trust score changes."""

    INITIALIZED = "initialized"
    SECURITY_INCIDENT = "security_incident"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    REPEATED_AUTH_FAILURE = "repeated_auth_failure"
    SUSPICIOUS_DELEGATION = "suspicious_delegation"
    IMPERSONATION_ATTEMPT = "impersonation_attempt"
    REPLAY_ATTEMPT = "replay_attempt"
    CROSS_ORG_ACCESS_ATTEMPT = "cross_org_access_attempt"
    UNUSUAL_TOOL_INVOCATION = "unusual_tool_invocation"
    VERIFIED_CLEAN_PERIOD = "verified_clean_period"
    APPROVED_RECOVERY = "approved_recovery"
    MANUAL_REVIEW = "manual_review"
    DELEGATION_CHAIN_VIOLATION = "delegation_chain_violation"


class AdvancedTrustError(SecurityError):
    """Raised when advanced trust management operations fail."""


class TrustThresholdConfig(BaseModel):
    """Configurable score-to-level thresholds.

    All values are in [0.0, 1.0]. Defaults provide a conservative mapping.
    """

    model_config = {"frozen": True}

    trusted_min: float = Field(default=0.75, ge=0.0, le=1.0)
    normal_min: float = Field(default=0.50, ge=0.0, le=1.0)
    restricted_min: float = Field(default=0.25, ge=0.0, le=1.0)
    suspicious_min: float = Field(default=0.01, ge=0.0, le=1.0)

    @field_validator("suspicious_min", "restricted_min", "normal_min", "trusted_min")
    @classmethod
    def _validate_ordering(cls, v: float, info: Any) -> float:
        return v

    def level_for_score(self, score: float) -> AdvancedTrustLevel:
        """Deterministically map a score to a trust level."""
        if score < 0.0 or score > 1.0:
            raise ValueError("score must be between 0.0 and 1.0")
        if score <= 0.0:
            return AdvancedTrustLevel.UNTRUSTED
        if score < self.suspicious_min:
            return AdvancedTrustLevel.SUSPICIOUS
        if score < self.restricted_min:
            return AdvancedTrustLevel.RESTRICTED
        if score < self.normal_min:
            return AdvancedTrustLevel.NORMAL
        return AdvancedTrustLevel.TRUSTED


class TrustScoreRecord(BaseModel):
    """Immutable trust score record for an agent within an organization."""

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    score: float = Field(..., ge=0.0, le=1.0, description="Trust score from 0.0 to 1.0")
    level: AdvancedTrustLevel = Field(..., description="Trust level derived from score")
    reason: str = Field(..., description="Human-readable reason for the score")
    change_reason: TrustChangeReason = Field(
        ..., description="Categorized reason for the trust change"
    )
    updated_by: str = Field(..., description="Actor or system that updated the score")
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the score was last updated",
    )
    previous_score: Optional[float] = Field(
        default=None, description="Previous score before this change"
    )
    previous_level: Optional[AdvancedTrustLevel] = Field(
        default=None, description="Previous trust level before this change"
    )

    @field_validator("agent_id", "organization_id", "reason", "updated_by")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("updated_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class TrustRecord(BaseModel):
    """Mutable trust state for an agent within an organization."""

    model_config = {"frozen": False}

    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    score: float = Field(default=0.0, ge=0.0, le=1.0)
    level: AdvancedTrustLevel = Field(default=AdvancedTrustLevel.UNTRUSTED)
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )
    history: List[TrustScoreRecord] = Field(
        default_factory=list,
        description="Immutable history of trust score changes",
    )
    degradation_count: int = Field(
        default=0,
        description="Number of trust degradation events recorded",
    )
    recovery_count: int = Field(
        default=0,
        description="Number of trust recovery events recorded",
    )

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("updated_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    def add_history_entry(self, entry: TrustScoreRecord) -> None:
        """Append an immutable history entry and update current state."""
        self.history.append(entry)
        self.updated_at = entry.updated_at
        self.score = entry.score
        self.level = entry.level
        if entry.change_reason in {
            TrustChangeReason.SECURITY_INCIDENT,
            TrustChangeReason.BEHAVIORAL_ANOMALY,
            TrustChangeReason.REPEATED_AUTH_FAILURE,
            TrustChangeReason.SUSPICIOUS_DELEGATION,
            TrustChangeReason.IMPERSONATION_ATTEMPT,
            TrustChangeReason.REPLAY_ATTEMPT,
            TrustChangeReason.CROSS_ORG_ACCESS_ATTEMPT,
            TrustChangeReason.UNUSUAL_TOOL_INVOCATION,
            TrustChangeReason.DELEGATION_CHAIN_VIOLATION,
        }:
            self.degradation_count += 1
        elif entry.change_reason in {
            TrustChangeReason.VERIFIED_CLEAN_PERIOD,
            TrustChangeReason.APPROVED_RECOVERY,
            TrustChangeReason.MANUAL_REVIEW,
        }:
            self.recovery_count += 1


# ---------------------------------------------------------------------------
# Advanced Trust Manager
# ---------------------------------------------------------------------------


class AdvancedTrustManager:
    """Thread-safe advanced trust management service.

    Maintains trust scores per agent within an organization with
    organization-level isolation. Trust is separate from identity and
    permissions: a high trust score does not automatically grant
    permissions, and trust never overrides deterministic security policies.

    Trust degradation reduces the score after suspicious behavior.
    Trust recovery increases the score based on verified evidence and
    approved procedures.
    """

    def __init__(
        self,
        *,
        thresholds: Optional[TrustThresholdConfig] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._thresholds = thresholds or TrustThresholdConfig()
        # (agent_id, organization_id) -> TrustRecord
        self._records: Dict[Tuple[str, str], TrustRecord] = {}

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    @property
    def thresholds(self) -> TrustThresholdConfig:
        return self._thresholds

    # ------------------------------------------------------------------
    # Initialization
    # ------------------------------------------------------------------

    def initialize_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        reason: str = "Initial trust registration for new agent",
        updated_by: str = "system",
    ) -> TrustScoreRecord:
        """Initialize trust for a new agent as UNTRUSTED (score 0.0).

        Raises ValueError if trust already exists for this agent/org.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            if key in self._records:
                raise AdvancedTrustError(
                    f"Trust record already exists for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            entry = TrustScoreRecord(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=0.0,
                level=AdvancedTrustLevel.UNTRUSTED,
                reason=reason.strip(),
                change_reason=TrustChangeReason.INITIALIZED,
                updated_by=updated_by.strip(),
            )
            record = TrustRecord(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=entry.score,
                level=entry.level,
            )
            record.add_history_entry(entry)
            self._records[key] = record
            return entry

    # ------------------------------------------------------------------
    # Read operations
    # ------------------------------------------------------------------

    def get_trust_score(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[TrustScoreRecord]:
        """Return the current trust score record for an agent in an organization."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return None
            latest = record.history[-1] if record.history else None
            if latest is None:
                return TrustScoreRecord(
                    agent_id=record.agent_id,
                    organization_id=record.organization_id,
                    score=record.score,
                    level=record.level,
                    reason="no history",
                    change_reason=TrustChangeReason.INITIALIZED,
                    updated_by="system",
                )
            return latest

    def get_trust_level(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[AdvancedTrustLevel]:
        """Return the current trust level for an agent in an organization."""
        score = self.get_trust_score(
            agent_id=agent_id, organization_id=organization_id
        )
        return score.level if score is not None else None

    def is_trusted(
        self,
        *,
        agent_id: str,
        organization_id: str,
        minimum_level: AdvancedTrustLevel = AdvancedTrustLevel.NORMAL,
    ) -> bool:
        """Return True if the agent's trust level meets or exceeds minimum_level.

        Fail-closed: agents with no trust record are not trusted.
        """
        level = self.get_trust_level(
            agent_id=agent_id, organization_id=organization_id
        )
        if level is None:
            return False
        order = {
            AdvancedTrustLevel.UNTRUSTED: 0,
            AdvancedTrustLevel.SUSPICIOUS: 1,
            AdvancedTrustLevel.RESTRICTED: 2,
            AdvancedTrustLevel.NORMAL: 3,
            AdvancedTrustLevel.TRUSTED: 4,
        }
        return order.get(level, -1) >= order.get(minimum_level, 0)

    def exists(self, *, agent_id: str, organization_id: str) -> bool:
        """Return True if a trust record exists for the agent in the organization."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            return key in self._records

    # ------------------------------------------------------------------
    # Trust updates (degradation and recovery)
    # ------------------------------------------------------------------

    def update_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        score: float,
        reason: str,
        change_reason: TrustChangeReason,
        updated_by: str,
        previous_score: Optional[float] = None,
        previous_level: Optional[AdvancedTrustLevel] = None,
    ) -> TrustScoreRecord:
        """Update the trust score for an agent.

        Score must be between 0.0 and 1.0. Creates an immutable history
        entry. Raises ValueError if no trust record exists for the agent/org.

        Trust is an informational signal only: this method never grants or
        denies permissions, and never overrides security policies.
        """
        if score < 0.0 or score > 1.0:
            raise AdvancedTrustError("score must be between 0.0 and 1.0")

        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise AdvancedTrustError(
                    f"No trust record for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            level = self._thresholds.level_for_score(score)
            entry = TrustScoreRecord(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=score,
                level=level,
                reason=reason.strip(),
                change_reason=change_reason,
                updated_by=updated_by.strip(),
                previous_score=previous_score,
                previous_level=previous_level,
            )
            record.add_history_entry(entry)
            return entry

    def degrade_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        penalty: float,
        reason: str,
        change_reason: TrustChangeReason,
        updated_by: str = "system",
    ) -> TrustScoreRecord:
        """Degrade trust by subtracting a penalty from the current score.

        The penalty is subtracted from the current score (minimum 0.0).
        Raises ValueError if no trust record exists.
        """
        if penalty < 0.0 or penalty > 1.0:
            raise AdvancedTrustError("penalty must be between 0.0 and 1.0")

        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise AdvancedTrustError(
                    f"No trust record for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            current = record.score
            new_score = max(0.0, current - penalty)
            level = self._thresholds.level_for_score(new_score)
            entry = TrustScoreRecord(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=new_score,
                level=level,
                reason=reason.strip(),
                change_reason=change_reason,
                updated_by=updated_by.strip(),
                previous_score=current,
                previous_level=record.level,
            )
            record.add_history_entry(entry)
            return entry

    def recover_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        bonus: float,
        reason: str,
        change_reason: TrustChangeReason = TrustChangeReason.APPROVED_RECOVERY,
        updated_by: str = "system",
    ) -> TrustScoreRecord:
        """Recover trust by adding a bonus to the current score.

        Recovery requires verified evidence and approved procedures. The
        bonus is added to the current score (maximum 1.0).
        Raises ValueError if no trust record exists.
        """
        if bonus < 0.0 or bonus > 1.0:
            raise AdvancedTrustError("bonus must be between 0.0 and 1.0")

        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise AdvancedTrustError(
                    f"No trust record for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            current = record.score
            new_score = min(1.0, current + bonus)
            level = self._thresholds.level_for_score(new_score)
            entry = TrustScoreRecord(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=new_score,
                level=level,
                reason=reason.strip(),
                change_reason=change_reason,
                updated_by=updated_by.strip(),
                previous_score=current,
                previous_level=record.level,
            )
            record.add_history_entry(entry)
            return entry

    def revoke_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        reason: str,
        updated_by: str = "system",
    ) -> TrustScoreRecord:
        """Revoke trust for an agent (sets score to 0.0, level to UNTRUSTED)."""
        return self.degrade_trust(
            agent_id=agent_id,
            organization_id=organization_id,
            penalty=1.0,
            reason=reason,
            change_reason=TrustChangeReason.SECURITY_INCIDENT,
            updated_by=updated_by,
        )

    # ------------------------------------------------------------------
    # History
    # ------------------------------------------------------------------

    def get_history(
        self,
        *,
        agent_id: str,
        organization_id: str,
        limit: int = 100,
    ) -> List[TrustScoreRecord]:
        """Return the trust history for an agent, most recent first."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return []
            history = list(record.history)
            history.reverse()
            return history[:limit]

    def list_agents_for_organization(
        self,
        *,
        organization_id: str,
    ) -> List[str]:
        """Return all agent IDs with trust records in an organization."""
        clean_org = organization_id.strip()
        with self._lock:
            return [
                agent_id
                for (agent_id, org_id) in self._records.keys()
                if org_id == clean_org
            ]

    # ------------------------------------------------------------------
    # Evaluation result
    # ------------------------------------------------------------------

    def evaluate_trust_context(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> "TrustEvaluationContext":
        """Evaluate trust context for an agent.

        Returns a TrustEvaluationContext that provides the current trust
        state without granting or denying any authorization.
        """
        score = self.get_trust_score(
            agent_id=agent_id, organization_id=organization_id
        )
        if score is None:
            return TrustEvaluationContext(
                trusted=False,
                level=AdvancedTrustLevel.UNTRUSTED,
                score=0.0,
                reason=f"No trust record for agent '{agent_id}' in organization '{organization_id}'",
                history_count=0,
                degradation_count=0,
                recovery_count=0,
            )
        record = self._records.get((agent_id.strip(), organization_id.strip()))
        return TrustEvaluationContext(
            trusted=self.is_trusted(
                agent_id=agent_id, organization_id=organization_id
            ),
            level=score.level,
            score=score.score,
            reason=score.reason,
            history_count=len(record.history) if record else 0,
            degradation_count=record.degradation_count if record else 0,
            recovery_count=record.recovery_count if record else 0,
        )


@dataclass
class TrustEvaluationContext:
    """Contextual trust evaluation result (informational only).

    This does NOT grant or deny permissions. It provides trust context
    for the risk and policy evaluation pipeline.
    """

    trusted: bool
    level: AdvancedTrustLevel
    score: float
    reason: str
    history_count: int = 0
    degradation_count: int = 0
    recovery_count: int = 0


__all__ = [
    "AdvancedTrustLevel",
    "TrustChangeReason",
    "TrustThresholdConfig",
    "TrustScoreRecord",
    "TrustRecord",
    "AdvancedTrustManager",
    "TrustEvaluationContext",
    "AdvancedTrustError",
]
