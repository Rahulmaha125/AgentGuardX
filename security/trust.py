"""Trust Management Foundation for AgentGuard Phase 1.

Establishes the trust data model, service interface, and deterministic
trust evaluation foundation.

Phase 1 scope:

* Trust scores per agent and per organization (0.0 to 1.0).
* Trust status: UNTRUSTED, VERIFIED, TRUSTED, SUSPICIOUS, REVOKED.
* Trust updates are audited and organization-scoped.
* Trust is SEPARATE from identity and permissions.
* Trust does NOT automatically grant permissions.
* An unverified identity never becomes trusted by default.

Deferred to later phases:

* Behavioral reputation scoring.
* Trust decay over time.
* Trust-based delegation gating.
* Cross-agent trust correlation.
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


# ---------------------------------------------------------------------------
# Trust Models
# ---------------------------------------------------------------------------


class TrustLevel(str, Enum):
    """Trust level for an agent within an organization.

    UNTRUSTED   - No trust established (default for new agents).
    VERIFIED    - Identity verified, no security incidents.
    TRUSTED     - Verified with positive security history.
    SUSPICIOUS  - Security incidents recorded; elevated scrutiny.
    REVOKED     - Trust explicitly revoked; treated as untrusted.
    """

    UNTRUSTED = "untrusted"
    VERIFIED = "verified"
    TRUSTED = "trusted"
    SUSPICIOUS = "suspicious"
    REVOKED = "revoked"


class TrustEventType(str, Enum):
    """Types of trust-related events."""

    TRUST_SCORE_UPDATED = "trust_score_updated"
    TRUST_LEVEL_CHANGED = "trust_level_changed"
    TRUST_REVOKED = "trust_revoked"
    SECURITY_INCIDENT_RECORDED = "security_incident_recorded"


class TrustError(SecurityError):
    """Raised when trust management operations fail."""


class TrustScore(BaseModel):
    """Immutable trust score record for an agent within an organization."""

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    score: float = Field(..., ge=0.0, le=1.0, description="Trust score from 0.0 to 1.0")
    level: TrustLevel = Field(..., description="Trust level derived from score")
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the score was last updated",
    )
    reason: str = Field(..., description="Human-readable reason for the score")
    updated_by: str = Field(..., description="Actor or system that updated the score")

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
    level: TrustLevel = Field(default=TrustLevel.UNTRUSTED)
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )
    history: List[TrustScore] = Field(
        default_factory=list,
        description="Immutable history of trust score changes",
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

    def add_history_entry(self, entry: TrustScore) -> None:
        """Append an immutable history entry."""
        self.history.append(entry)
        self.updated_at = entry.updated_at
        self.score = entry.score
        self.level = entry.level


# ---------------------------------------------------------------------------
# Trust Score Computation
# ---------------------------------------------------------------------------


def compute_trust_level(score: float) -> TrustLevel:
    """Deterministically compute trust level from a score.

    0.0: REVOKED (explicitly revoked)
    0.01 - 0.24: UNTRUSTED
    0.25 - 0.49: VERIFIED
    0.50 - 0.74: TRUSTED
    0.75 - 1.00: TRUSTED (high confidence)
    """
    if score < 0.0 or score > 1.0:
        raise ValueError("score must be between 0.0 and 1.0")
    if score == 0.0:
        return TrustLevel.REVOKED
    if score < 0.25:
        return TrustLevel.UNTRUSTED
    if score < 0.50:
        return TrustLevel.VERIFIED
    if score < 0.90:
        return TrustLevel.TRUSTED
    return TrustLevel.TRUSTED


def default_trust_score(
    *,
    agent_id: str,
    organization_id: str,
    reason: str = "Initial trust score for new agent",
    updated_by: str = "system",
) -> TrustScore:
    """Create a default UNTRUSTED trust score for a new agent."""
    return TrustScore(
        agent_id=agent_id,
        organization_id=organization_id,
        score=0.0,
        level=TrustLevel.UNTRUSTED,
        reason=reason,
        updated_by=updated_by,
    )


# ---------------------------------------------------------------------------
# Trust Manager
# ---------------------------------------------------------------------------


class TrustManager:
    """Thread-safe trust management service.

    Maintains trust scores per agent within an organization. Trust is
    organization-scoped: an agent's trust in one organization does not
    transfer to another.

    Trust is separate from identity and permissions. A high trust score
    does not automatically grant permissions. Permissions are evaluated
    independently by the permission engine.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        # (agent_id, organization_id) -> TrustRecord
        self._records: Dict[Tuple[str, str], TrustRecord] = {}

    def initialize_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        reason: str = "Initial trust registration",
        updated_by: str = "system",
    ) -> TrustScore:
        """Initialize trust for a new agent as UNTRUSTED (score 0.0).

        Raises ValueError if trust already exists for this agent/org.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            if key in self._records:
                raise ValueError(
                    f"Trust record already exists for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            entry = default_trust_score(
                agent_id=clean_agent,
                organization_id=clean_org,
                reason=reason,
                updated_by=updated_by,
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

    def get_trust_score(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[TrustScore]:
        """Return the current trust score for an agent in an organization."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            record = self._records.get(key)
            if record is None:
                return None
            return TrustScore(
                agent_id=record.agent_id,
                organization_id=record.organization_id,
                score=record.score,
                level=record.level,
                updated_at=record.updated_at,
                reason=record.history[-1].reason if record.history else "unknown",
                updated_by=record.history[-1].updated_by if record.history else "unknown",
            )

    def get_trust_level(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[TrustLevel]:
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
        minimum_level: TrustLevel = TrustLevel.VERIFIED,
    ) -> bool:
        """Return True if the agent's trust level meets or exceeds minimum_level."""
        level = self.get_trust_level(
            agent_id=agent_id, organization_id=organization_id
        )
        if level is None:
            return False
        order = {
            TrustLevel.UNTRUSTED: 0,
            TrustLevel.VERIFIED: 1,
            TrustLevel.TRUSTED: 2,
            TrustLevel.SUSPICIOUS: 1,
            TrustLevel.REVOKED: -1,
        }
        return order.get(level, -1) >= order.get(minimum_level, 0)

    def update_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        score: float,
        reason: str,
        updated_by: str,
    ) -> TrustScore:
        """Update the trust score for an agent.

        Score must be between 0.0 and 1.0. Creates an immutable history entry.
        Raises ValueError if no trust record exists for the agent/org.
        """
        if score < 0.0 or score > 1.0:
            raise ValueError("score must be between 0.0 and 1.0")

        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise ValueError(
                    f"No trust record for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            level = compute_trust_level(score)
            entry = TrustScore(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=score,
                level=level,
                reason=reason.strip(),
                updated_by=updated_by.strip(),
            )
            record.add_history_entry(entry)
            return entry

    def revoke_trust(
        self,
        *,
        agent_id: str,
        organization_id: str,
        reason: str,
        updated_by: str,
    ) -> TrustScore:
        """Revoke trust for an agent (sets score to 0.0, level to REVOKED)."""
        return self.update_trust(
            agent_id=agent_id,
            organization_id=organization_id,
            score=0.0,
            reason=reason,
            updated_by=updated_by,
        )

    def get_history(
        self,
        *,
        agent_id: str,
        organization_id: str,
        limit: int = 100,
    ) -> List[TrustScore]:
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

    def record_security_incident(
        self,
        *,
        agent_id: str,
        organization_id: str,
        reason: str,
        updated_by: str = "system",
        penalty: float = 0.2,
    ) -> TrustScore:
        """Record a security incident and reduce the trust score.

        The penalty is subtracted from the current score (minimum 0.0).
        Raises ValueError if no trust record exists.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            record = self._records.get(key)
            if record is None:
                raise ValueError(
                    f"No trust record for agent '{clean_agent}' "
                    f"in organization '{clean_org}'"
                )
            new_score = max(0.0, record.score - penalty)
            entry = TrustScore(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=new_score,
                level=compute_trust_level(new_score),
                reason=reason.strip(),
                updated_by=updated_by.strip(),
            )
            record.add_history_entry(entry)
            return entry


# ---------------------------------------------------------------------------
# Trust-Aware Authorization Helper
# ---------------------------------------------------------------------------


@dataclass
class TrustEvaluationResult:
    """Result of a trust-aware authorization check."""

    trusted: bool
    level: TrustLevel
    score: float
    reason: str


def evaluate_trust_for_authorization(
    *,
    trust_manager: TrustManager,
    agent_id: str,
    organization_id: str,
    minimum_level: TrustLevel = TrustLevel.VERIFIED,
) -> TrustEvaluationResult:
    """Evaluate whether an agent meets the minimum trust level for authorization.

    Returns a TrustEvaluationResult. This function does NOT grant or deny
    permissions by itself; it provides trust context for the authorization
    service.
    """
    level = trust_manager.get_trust_level(
        agent_id=agent_id, organization_id=organization_id
    )
    if level is None:
        return TrustEvaluationResult(
            trusted=False,
            level=TrustLevel.UNTRUSTED,
            score=0.0,
            reason=f"No trust record for agent '{agent_id}' in organization '{organization_id}'",
        )
    score = trust_manager.get_trust_score(
        agent_id=agent_id, organization_id=organization_id
    )
    score_val = score.score if score is not None else 0.0
    order = {
        TrustLevel.UNTRUSTED: 0,
        TrustLevel.VERIFIED: 1,
        TrustLevel.TRUSTED: 2,
        TrustLevel.SUSPICIOUS: 1,
        TrustLevel.REVOKED: -1,
    }
    trusted = order.get(level, -1) >= order.get(minimum_level, 0)
    return TrustEvaluationResult(
        trusted=trusted,
        level=level,
        score=score_val,
        reason=(
            f"Trust level {level.value} (score {score_val:.2f}) "
            f"{'meets' if trusted else 'does not meet'} "
            f"minimum {minimum_level.value}"
        ),
    )
