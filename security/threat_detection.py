"""Advanced Threat Detection for AgentGuard Phase 3.

Aggregates signals from behavioral intelligence, trust, risk, runtime
protection, and communication security to produce actionable threat
detections per agent within an organization.

Design rules (mandatory):
  * Threat detection is an alerting/signal layer only — it NEVER
    independently blocks or authorizes operations.
  * Every detection is explainable: contributing signals, confidence, and
    evidence are recorded.
  * Confidence is deterministic (signal-weighted), not LLM-based.
  * Organization-level isolation: detections never cross org boundaries.
  * New agents with no signal history produce no detections (no
    fabricated threats).
  * High-confidence detections may (optionally) degrade agent trust via
    the integrated AdvancedTrustManager.
  * Thread-safe.

Integrates with AdvancedTrustManager, BehavioralIntelligenceEngine,
DynamicRiskIntelligenceEngine, and RuntimeProtectionEngine as optional
inputs.
"""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustManager, TrustChangeReason
from security.behavioral_intelligence import (
    BehavioralAnomalyType,
    BehavioralIntelligenceEngine,
)
from security.exceptions import SecurityError
from security.risk_intelligence import (
    DynamicRiskIntelligenceEngine,
    RiskLevel,
)
from security.runtime_protection import RuntimeProtectionEngine


class ThreatType(str, Enum):
    """Categories of detected threats."""

    BEHAVIORAL_ANOMALY = "behavioral_anomaly"
    REPLAY_ATTACK = "replay_attack"
    IMPERSONATION_ATTEMPT = "impersonation_attempt"
    CROSS_ORG_ACCESS = "cross_org_access"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    RAPID_SEQUENTIAL_ACTIONS = "rapid_sequential_actions"
    SUSPICIOUS_DELEGATION = "suspicious_delegation"
    POTENTIAL_ABUSE = "potential_abuse"
    TRUST_COLLAPSE = "trust_collapse"


class ThreatSeverity(str, Enum):
    """Threat severity levels."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatSignal(BaseModel):
    """A raw signal fed into threat detection."""

    model_config = {"frozen": True}

    source: str = Field(..., description="Signal source module")
    signal_type: str = Field(..., description="Type of signal")
    score: float = Field(..., ge=0.0, le=1.0, description="Signal score 0.0-1.0")
    description: str = Field(..., description="Human-readable description")
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("source", "signal_type", "description")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()


class ThreatDetection(BaseModel):
    """Immutable record of a detected threat."""

    model_config = {"frozen": True}

    detection_id: str = Field(
        default_factory=lambda: uuid.uuid4().hex,
        description="Unique detection identifier",
    )
    agent_id: str = Field(..., description="Agent identifier")
    organization_id: str = Field(..., description="Organization identifier")
    threat_type: ThreatType = Field(..., description="Category of threat")
    severity: ThreatSeverity = Field(..., description="Threat severity")
    confidence: float = Field(
        ..., ge=0.0, le=1.0, description="Detection confidence 0.0-1.0"
    )
    reason: str = Field(..., description="Human-readable rationale")
    signals: List[ThreatSignal] = Field(
        default_factory=list, description="Contributing signals"
    )
    evidence: Dict[str, Any] = Field(
        default_factory=dict, description="Sanitized supporting evidence"
    )
    detected_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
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


class ThreatDetectionError(SecurityError):
    """Raised when threat detection operations fail."""


# ---------------------------------------------------------------------------
# Threat Detection Engine
# ---------------------------------------------------------------------------


class ThreatDetectionEngine:
    """Thread-safe threat detection service.

    Aggregates security signals into threat detections. Detections are
    informational alerts only: they never independently block or
    authorize operations.

    An optional `trust_manager` degrades agent trust on confirmed
    high-confidence threats.
    """

    # Confidence thresholds for reporting a detection
    REPORT_CONFIDENCE_THRESHOLD = 0.4
    # Confidence at which trust is degraded
    TRUST_DEGRADATION_CONFIDENCE = 0.7

    def __init__(
        self,
        *,
        trust_manager: Optional[AdvancedTrustManager] = None,
        behavioral_engine: Optional[BehavioralIntelligenceEngine] = None,
        risk_engine: Optional[DynamicRiskIntelligenceEngine] = None,
        runtime_engine: Optional[RuntimeProtectionEngine] = None,
    ) -> None:
        self._lock = threading.RLock()
        self._trust_manager = trust_manager
        self._behavioral_engine = behavioral_engine
        self._risk_engine = risk_engine
        self._runtime_engine = runtime_engine
        # (agent_id, organization_id) -> list of ThreatDetection (recent)
        self._detections: Dict[Tuple[str, str], List[ThreatDetection]] = {}

    # ------------------------------------------------------------------
    # Analysis
    # ------------------------------------------------------------------

    def analyze(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> List[ThreatDetection]:
        """Run threat detection for an agent.

        Returns detections sorted by confidence (highest first), filtered
        to the report threshold. Never independently blocks or authorizes.
        """
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)

        signals: List[ThreatSignal] = []

        # --- Behavioral anomaly signals ---
        anomaly_score = 0.0
        anomaly_count = 0
        recent_anomalies: List[Any] = []
        if self._behavioral_engine is not None:
            anomaly_score = self._behavioral_engine.get_anomaly_score(
                agent_id=clean_agent, organization_id=clean_org
            )
            recent_anomalies = self._behavioral_engine.get_recent_anomalies(
                agent_id=clean_agent, organization_id=clean_org, limit=10
            )
            anomaly_count = len(recent_anomalies)
            if anomaly_score > 0:
                signals.append(
                    ThreatSignal(
                        source="behavioral_intelligence",
                        signal_type="behavioral_anomaly",
                        score=anomaly_score,
                        description=(
                            f"{anomaly_count} behavioral anomaly(ies) detected; "
                            f"score {anomaly_score:.2f}"
                        ),
                        metadata={"anomaly_count": anomaly_count},
                    )
                )

        # --- Risk signals ---
        risk_level = None
        risk_score = 0.0
        cold_start = False
        if self._risk_engine is not None:
            assessment = self._risk_engine.assess_risk(
                agent_id=clean_agent, organization_id=clean_org
            )
            risk_level = assessment.level
            risk_score = assessment.score
            cold_start = assessment.cold_start
            if risk_level in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
                signals.append(
                    ThreatSignal(
                        source="risk_intelligence",
                        signal_type="high_risk",
                        score=risk_score,
                        description=f"Agent risk level is {risk_level.value}",
                        metadata={"risk_level": risk_level.value},
                    )
                )

        # --- Runtime protection signals (blocks indicate abuse) ---
        blocked_count = 0
        if self._runtime_engine is not None:
            blocked_count = self._runtime_engine.get_blocked_count(
                agent_id=clean_agent, organization_id=clean_org
            )
            if blocked_count > 0:
                signals.append(
                    ThreatSignal(
                        source="runtime_protection",
                        signal_type="execution_blocks",
                        score=min(1.0, blocked_count / 10.0),
                        description=(
                            f"{blocked_count} execution(s) blocked for this agent"
                        ),
                        metadata={"blocked_count": blocked_count},
                    )
                )

        # --- Trust collapse signal ---
        trust_level = None
        trust_score = None
        degradation_count = 0
        if self._trust_manager is not None:
            ctx = self._trust_manager.evaluate_trust_context(
                agent_id=clean_agent, organization_id=clean_org
            )
            trust_level = ctx.level
            trust_score = ctx.score
            degradation_count = ctx.degradation_count
            if degradation_count > 0:
                signals.append(
                    ThreatSignal(
                        source="trust_engine",
                        signal_type="trust_degradation",
                        score=min(1.0, degradation_count / 5.0),
                        description=(
                            f"Trust degraded {degradation_count} time(s); "
                            f"current score {trust_score:.2f}"
                        ),
                        metadata={
                            "degradation_count": degradation_count,
                            "trust_score": trust_score,
                        },
                    )
                )

        # --- Build detections from signal combinations ---
        detections: List[ThreatDetection] = []

        # Behavioral anomaly detection
        behavioral_signal = next(
            (s for s in signals if s.source == "behavioral_intelligence"), None
        )
        if behavioral_signal is not None and anomaly_score >= 0.5:
            confidence = min(1.0, 0.5 + anomaly_score * 0.4)
            detections.append(
                ThreatDetection(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    threat_type=ThreatType.BEHAVIORAL_ANOMALY,
                    severity=self._severity_for_confidence(confidence),
                    confidence=confidence,
                    reason=behavioral_signal.description,
                    signals=[behavioral_signal],
                    evidence={
                        "anomaly_score": anomaly_score,
                        "risk_level": risk_level.value if risk_level else None,
                    },
                )
            )

        # Cross-org access detection (from behavioral anomaly types)
        cross_org_anomalies = [
            a
            for a in recent_anomalies
            if a.anomaly_type == BehavioralAnomalyType.CROSS_ORG_ACCESS
        ]
        if cross_org_anomalies:
            detections.append(
                ThreatDetection(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    threat_type=ThreatType.CROSS_ORG_ACCESS,
                    severity=ThreatSeverity.HIGH,
                    confidence=0.9,
                    reason=(
                        f"{len(cross_org_anomalies)} cross-organization "
                        f"access attempt(s) detected"
                    ),
                    signals=[
                        ThreatSignal(
                            source="behavioral_intelligence",
                            signal_type="cross_org_access",
                            score=0.9,
                            description=(
                                f"{len(cross_org_anomalies)} cross-organization "
                                f"access attempt(s) detected"
                            ),
                        )
                    ],
                    evidence={"cross_org_count": len(cross_org_anomalies)},
                )
            )

        # Potential abuse (many execution blocks)
        runtime_signal = next(
            (s for s in signals if s.source == "runtime_protection"), None
        )
        if runtime_signal is not None and blocked_count >= 3:
            confidence = min(1.0, 0.4 + blocked_count / 20.0)
            detections.append(
                ThreatDetection(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    threat_type=ThreatType.POTENTIAL_ABUSE,
                    severity=self._severity_for_confidence(confidence),
                    confidence=confidence,
                    reason=runtime_signal.description,
                    signals=[runtime_signal],
                    evidence={"blocked_count": blocked_count},
                )
            )

        # Trust collapse (sharp degradation)
        trust_signal = next(
            (s for s in signals if s.source == "trust_engine"), None
        )
        if trust_signal is not None and degradation_count >= 2:
            confidence = min(1.0, 0.5 + degradation_count / 10.0)
            detections.append(
                ThreatDetection(
                    agent_id=clean_agent,
                    organization_id=clean_org,
                    threat_type=ThreatType.TRUST_COLLAPSE,
                    severity=self._severity_for_confidence(confidence),
                    confidence=confidence,
                    reason=trust_signal.description,
                    signals=[trust_signal],
                    evidence={
                        "degradation_count": degradation_count,
                        "trust_score": trust_score,
                    },
                )
            )

        # Filter by confidence threshold and sort
        filtered = [
            d for d in detections if d.confidence >= self.REPORT_CONFIDENCE_THRESHOLD
        ]
        filtered.sort(key=lambda d: d.confidence, reverse=True)

        # Store detections
        with self._lock:
            self._detections.setdefault(key, []).extend(filtered)

        # Optional trust degradation on high-confidence threats
        if filtered and self._trust_manager is not None:
            try:
                for detection in filtered:
                    if detection.confidence >= self.TRUST_DEGRADATION_CONFIDENCE:
                        self._trust_manager.degrade_trust(
                            agent_id=clean_agent,
                            organization_id=clean_org,
                            penalty=0.1,
                            reason=f"Confirmed threat: {detection.threat_type.value}",
                            change_reason=TrustChangeReason.SECURITY_INCIDENT,
                            updated_by="threat_detection_engine",
                        )
            except Exception:
                # Trust integration is best-effort
                pass

        return filtered

    def get_recent_detections(
        self,
        *,
        agent_id: str,
        organization_id: str,
        limit: int = 50,
    ) -> List[ThreatDetection]:
        """Return recent threat detections for an agent, most recent first."""
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)
        with self._lock:
            detections = list(self._detections.get(key, []))
        detections.sort(key=lambda d: d.detected_at, reverse=True)
        return detections[:limit]

    def get_detection_count(
        self,
        *,
        agent_id: str,
        organization_id: str,
    ) -> int:
        """Return the total number of detections for an agent."""
        clean_agent = agent_id.strip()
        clean_org = organization_id.strip()
        key = (clean_agent, clean_org)
        with self._lock:
            return len(self._detections.get(key, []))

    @staticmethod
    def _severity_for_confidence(confidence: float) -> ThreatSeverity:
        if confidence >= 0.8:
            return ThreatSeverity.CRITICAL
        if confidence >= 0.6:
            return ThreatSeverity.HIGH
        if confidence >= 0.4:
            return ThreatSeverity.MEDIUM
        return ThreatSeverity.LOW


__all__ = [
    "ThreatType",
    "ThreatSeverity",
    "ThreatSignal",
    "ThreatDetection",
    "ThreatDetectionError",
    "ThreatDetectionEngine",
]
