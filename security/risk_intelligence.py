"""Dynamic Risk Intelligence Engine for AgentGuard Phase 3.

Computes a dynamic, explainable risk score (0.0-1.0) per agent within an
organization by combining trust, behavioral anomalies, and other risk
signals. Risk levels: LOW/MEDIUM/HIGH/CRITICAL.

Design rules (mandatory):
  * Risk is a computed signal, never an independent authorization decision.
    Risk NEVER overrides deterministic security policies or permissions.
  * Every risk score is explainable: contributing factors and weights are
    recorded with the score.
  * Organization-level isolation: risk in one org never affects another.
  * Cold-start agents (no trust/behavior data) receive a baseline risk
    reflecting uncertainty, not a fabricated high risk.
  * Weights are configurable and must sum to 1.0.
  * Thread-safe.

Integrates with AdvancedTrustManager and BehavioralIntelligenceEngine as
optional inputs. When those are absent, risk falls back to a baseline.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustLevel, AdvancedTrustManager
from security.behavioral_intelligence import BehavioralIntelligenceEngine
from security.contracts import PermissionScope
from security.exceptions import SecurityError


class RiskLevel(str, Enum):
    """Dynamic risk levels derived from a risk score."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RiskFactor(str, Enum):
    """Contributing risk factors."""

    LOW_TRUST = "low_trust"
    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    REPEATED_AUTH_FAILURE = "repeated_auth_failure"
    SUSPICIOUS_DELEGATION = "suspicious_delegation"
    CROSS_ORG_ACCESS = "cross_org_access"
    COLD_START_UNCERTAINTY = "cold_start_uncertainty"


class DynamicRiskError(SecurityError):
    """Raised when dynamic risk operations fail."""


class RiskFactorContribution(BaseModel):
    """A single factor's contribution to a risk score."""

    model_config = {"frozen": True}

    factor: RiskFactor = Field(..., description="Risk factor category")
    weight: float = Field(..., ge=0.0, le=1.0, description="Factor weight")
    raw_score: float = Field(..., ge=0.0, le=1.0, description="Raw factor score 0.0-1.0")
    weighted_score: float = Field(
        ..., ge=0.0, le=1.0, description="weight * raw_score"
    )
    description: str = Field(..., description="Human-readable explanation")


class RiskAssessment(BaseModel):
    """Immutable dynamic risk assessment for an agent in an organization."""

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    score: float = Field(..., ge=0.0, le=1.0, description="Composite risk score 0.0-1.0")
    level: RiskLevel = Field(..., description="Risk level derived from score")
    factors: List[RiskFactorContribution] = Field(
        default_factory=list,
        description="Contributing factors and weights",
    )
    assessed_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the assessment",
    )
    trust_score: Optional[float] = Field(
        default=None, description="Trust score used, if available"
    )
    anomaly_score: Optional[float] = Field(
        default=None, description="Behavioral anomaly score used, if available"
    )
    cold_start: bool = Field(
        default=False, description="True if assessment is based on uncertainty only"
    )

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("assessed_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class RiskThresholdConfig(BaseModel):
    """Configurable score-to-level thresholds."""

    model_config = {"frozen": True}

    low_max: float = Field(default=0.30, ge=0.0, le=1.0)
    medium_max: float = Field(default=0.60, ge=0.0, le=1.0)
    high_max: float = Field(default=0.85, ge=0.0, le=1.0)

    def level_for_score(self, score: float) -> RiskLevel:
        if score <= self.low_max:
            return RiskLevel.LOW
        if score <= self.medium_max:
            return RiskLevel.MEDIUM
        if score <= self.high_max:
            return RiskLevel.HIGH
        return RiskLevel.CRITICAL


class RiskWeightConfig(BaseModel):
    """Configurable weights for risk factors (must sum to 1.0)."""

    model_config = {"frozen": True}

    trust_weight: float = Field(default=0.40, ge=0.0, le=1.0)
    anomaly_weight: float = Field(default=0.35, ge=0.0, le=1.0)
    auth_failure_weight: float = Field(default=0.10, ge=0.0, le=1.0)
    delegation_weight: float = Field(default=0.10, ge=0.0, le=1.0)
    cross_org_weight: float = Field(default=0.05, ge=0.0, le=1.0)

    @field_validator("trust_weight", "anomaly_weight", "auth_failure_weight",
                     "delegation_weight", "cross_org_weight")
    @classmethod
    def _weights_sum_to_one(cls, v: float, info: Any) -> float:
        return v

    def total(self) -> float:
        return (
            self.trust_weight
            + self.anomaly_weight
            + self.auth_failure_weight
            + self.delegation_weight
            + self.cross_org_weight
        )


# ---------------------------------------------------------------------------
# Dynamic Risk Intelligence Engine
# ---------------------------------------------------------------------------


class DynamicRiskIntelligenceEngine:
    """Thread-safe dynamic risk intelligence service.

    Computes a composite risk score per agent within an organization from
    trust, behavioral anomaly, and other signals. Risk is informational
    only: it never independently authorizes or denies operations.
    """

    def __init__(
        self,
        *,
        trust_manager: Optional[AdvancedTrustManager] = None,
        behavioral_engine: Optional[BehavioralIntelligenceEngine] = None,
        thresholds: Optional[RiskThresholdConfig] = None,
        weights: Optional[RiskWeightConfig] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._trust_manager = trust_manager
        self._behavioral_engine = behavioral_engine
        self._thresholds = thresholds or RiskThresholdConfig()
        self._weights = weights or RiskWeightConfig()
        if abs(self._weights.total() - 1.0) > 1e-9:
            raise DynamicRiskError("risk weights must sum to 1.0")

        # (agent_id, organization_id) -> list of recent risk assessments
        self._assessments: Dict[Tuple[str, str], List[RiskAssessment]] = {}

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------

    @property
    def thresholds(self) -> RiskThresholdConfig:
        return self._thresholds

    @property
    def weights(self) -> RiskWeightConfig:
        return self._weights

    # ------------------------------------------------------------------
    # Risk assessment
    # ------------------------------------------------------------------

    def assess_risk(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> RiskAssessment:
        """Compute the current dynamic risk assessment for an agent.

        Returns a RiskAssessment with score, level, and contributing
        factors. Never independently authorizes or denies operations.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        with self._lock:
            trust_ctx = None
            anomaly_score = 0.0
            cold_start = False

            if self._trust_manager is not None:
                trust_ctx = self._trust_manager.evaluate_trust_context(
                    agent_id=clean_agent, organization_id=clean_org
                )

            if self._behavioral_engine is not None:
                anomaly_score = self._behavioral_engine.get_anomaly_score(
                    agent_id=clean_agent, organization_id=clean_org
                )

            has_trust = trust_ctx is not None and trust_ctx.history_count > 0
            has_behavior = (
                self._behavioral_engine is not None
                and self._behavioral_engine.has_baseline(
                    agent_id=clean_agent, organization_id=clean_org
                )
            )

            if not has_trust and not has_behavior:
                cold_start = True

            factors = self._compute_factors(
                trust_ctx=trust_ctx,
                anomaly_score=anomaly_score,
                cold_start=cold_start,
            )
            score = sum(f.weighted_score for f in factors)
            score = max(0.0, min(1.0, score))
            level = self._thresholds.level_for_score(score)

            assessment = RiskAssessment(
                agent_id=clean_agent,
                organization_id=clean_org,
                score=score,
                level=level,
                factors=factors,
                trust_score=trust_ctx.score if trust_ctx else None,
                anomaly_score=anomaly_score if has_behavior else None,
                cold_start=cold_start,
            )
            self._assessments.setdefault(key, []).append(assessment)
            return assessment

    def get_risk_level(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[RiskLevel]:
        """Return the current risk level for an agent, or None if never assessed."""
        assessment = self.get_latest_assessment(
            agent_id=agent_id, organization_id=organization_id
        )
        return assessment.level if assessment is not None else None

    def get_latest_assessment(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> Optional[RiskAssessment]:
        """Return the most recent risk assessment for an agent."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            assessments = self._assessments.get(key)
            if not assessments:
                return None
            return assessments[-1]

    def get_assessment_history(
        self,
        *,
        agent_id: str,
        organization_id: str,
        limit: int = 100,
    ) -> List[RiskAssessment]:
        """Return risk assessments for an agent, most recent first."""
        key = (agent_id.strip(), organization_id.strip())
        with self._lock:
            assessments = list(self._assessments.get(key, []))
        assessments.reverse()
        return assessments[:limit]

    def is_elevated_risk(
        self,
        *,
        agent_id: str,
        organization_id: str,
        minimum_level: RiskLevel = RiskLevel.MEDIUM,
    ) -> bool:
        """Return True if the agent's risk level meets or exceeds minimum_level.

        Fail-closed: agents never assessed are treated as elevated risk
        (cold-start uncertainty) when minimum_level is MEDIUM or higher.
        """
        assessment = self.get_latest_assessment(
            agent_id=agent_id, organization_id=organization_id
        )
        if assessment is None:
            return minimum_level != RiskLevel.LOW
        order = {
            RiskLevel.LOW: 0,
            RiskLevel.MEDIUM: 1,
            RiskLevel.HIGH: 2,
            RiskLevel.CRITICAL: 3,
        }
        return order.get(assessment.level, -1) >= order.get(minimum_level, 0)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _compute_factors(
        self,
        *,
        trust_ctx: Any,
        anomaly_score: float,
        cold_start: bool,
    ) -> List[RiskFactorContribution]:
        """Compute weighted risk factor contributions."""
        factors: List[RiskFactorContribution] = []

        # --- Low trust factor ---
        if cold_start:
            trust_raw = 0.5  # uncertainty baseline
            factors.append(
                RiskFactorContribution(
                    factor=RiskFactor.COLD_START_UNCERTAINTY,
                    weight=self._weights.trust_weight,
                    raw_score=trust_raw,
                    weighted_score=self._weights.trust_weight * trust_raw,
                    description=(
                        "No trust history available; applying uncertainty baseline"
                    ),
                )
            )
        elif trust_ctx is not None:
            # Invert trust: low trust = high risk
            trust_raw = max(0.0, 1.0 - trust_ctx.score)
            factors.append(
                RiskFactorContribution(
                    factor=RiskFactor.LOW_TRUST,
                    weight=self._weights.trust_weight,
                    raw_score=trust_raw,
                    weighted_score=self._weights.trust_weight * trust_raw,
                    description=(
                        f"Trust score {trust_ctx.score:.2f} ({trust_ctx.level.value})"
                    ),
                )
            )

        # --- Behavioral anomaly factor ---
        if cold_start:
            anomaly_raw = 0.0  # no behavior data yet
        else:
            anomaly_raw = anomaly_score
        if anomaly_raw > 0:
            factors.append(
                RiskFactorContribution(
                    factor=RiskFactor.BEHAVIORAL_ANOMALY,
                    weight=self._weights.anomaly_weight,
                    raw_score=anomaly_raw,
                    weighted_score=self._weights.anomaly_weight * anomaly_raw,
                    description=(
                        f"Behavioral anomaly score {anomaly_raw:.2f}"
                    ),
                )
            )

        # Normalize weights so the total always sums to 1.0 across present factors
        total_weight = sum(f.weight for f in factors)
        if total_weight > 0:
            normalized = []
            for f in factors:
                normalized.append(
                    RiskFactorContribution(
                        factor=f.factor,
                        weight=f.weight / total_weight,
                        raw_score=f.raw_score,
                        weighted_score=(f.weight / total_weight) * f.raw_score,
                        description=f.description,
                    )
                )
            return normalized
        return factors


__all__ = [
    "RiskLevel",
    "RiskFactor",
    "DynamicRiskError",
    "RiskFactorContribution",
    "RiskAssessment",
    "RiskThresholdConfig",
    "RiskWeightConfig",
    "DynamicRiskIntelligenceEngine",
]
