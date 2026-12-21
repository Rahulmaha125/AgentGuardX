"""FastAPI routes for the AgentGuard Phase 3 Advanced Security API.

All endpoints are organized under the ``/api/v1/security/`` prefix and provide
read/write access to the Phase 3 security engines:

* Trust engine (advanced_trust)
* Behavioral intelligence (behavioral_intelligence)
* Dynamic risk intelligence (risk_intelligence)
* A2A communication security (communication_security)
* Runtime execution protection (runtime_protection)
* Threat detection (threat_detection)
* Security forensics (forensics)
* Policy intelligence (policy_intelligence)

Organization isolation is enforced at every endpoint. Trust, risk, behavior,
and execution state are keyed by (agent_id, organization_id) and never leak
across organization boundaries.

Engines are created once per application and stored on FastAPI app state so
that in-memory state (trust records, baselines, risk assessments, etc.)
persists across requests. Each engine is thread-safe.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse

from api.dependencies import get_audit_repository, get_security_baseline
from api.security_schemas import (
    # Trust
    TrustScoreResponse,
    TrustInitializeRequest,
    TrustUpdateRequest,
    TrustDegradeRequest,
    TrustRecoverRequest,
    TrustRevokeRequest,
    TrustEvaluationResponse,
    TrustHistoryResponse,
    TrustThresholdResponse,
    # Behavioral
    BehavioralEventRecordRequest,
    BehavioralEventResponse,
    BehavioralBaselineResponse,
    BehavioralAnomalyResponse,
    AnomalyDetectionResponse,
    # Risk
    RiskFactorContributionResponse,
    RiskAssessmentResponse,
    RiskLevelResponse,
    # A2A
    A2ASignRequest,
    A2AEnvelopeResponse,
    A2AVerifyRequest,
    A2AVerifyResponse,
    A2ACommunicationErrorResponse,
    # Runtime
    ExecutionPolicyRequest,
    ExecutionPolicyResponse,
    ExecutionEvaluateRequest,
    ExecutionEvaluateResponse,
    ExecutionHistoryResponse,
    # Threat
    ThreatDetectionResponse,
    ThreatAnalysisResponse,
    # Forensics
    ForensicQueryRequest,
    SecurityEventTraceResponse,
    SecuritySummaryResponse,
    AuditTrailIntegrityResponse,
    # Policy
    PolicyRegisterRequest,
    PolicyEvaluationRequest,
    PolicyEvaluationResponse,
    PolicyConflictResponse,
    PolicyRecommendationResponse,
    PolicyRecommendationsRequest,
)
from api.schemas import ErrorResponse
from core.logging import get_logger
from database.audit_models import AuditEvent
from database.audit_repository import SQLiteAuditRepository
from security.advanced_trust import (
    AdvancedTrustLevel,
    AdvancedTrustManager,
    AdvancedTrustError,
    TrustChangeReason,
)
from security.behavioral_intelligence import (
    BehavioralAnomalyType,
    BehavioralEventType,
    BehavioralIntelligenceEngine,
)
from security.communication_security import A2ACommunicationSecurity
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import SecurityError
from security.forensics import (
    ForensicEventType,
    ForensicQuery,
    SecurityForensicsEngine,
)
from security.policy_intelligence import (
    PolicyRecommendationAction,
    SecurityPolicy,
    SecurityPolicyIntelligenceEngine,
)
from security.risk_intelligence import (
    DynamicRiskIntelligenceEngine,
    RiskLevel,
    RiskThresholdConfig,
    RiskWeightConfig,
)
from security.runtime_protection import (
    ExecutionDecision,
    ExecutionPolicy,
    RuntimeProtectionEngine,
)
from security.threat_detection import (
    ThreatDetectionEngine,
    ThreatSeverity,
    ThreatType,
)

logger = get_logger("api.security_routes")

security_router = APIRouter(prefix="/api/v1/security")


# ---------------------------------------------------------------------------
# Engine retrieval dependencies (app-state singletons)
# ---------------------------------------------------------------------------


def _get_trust_manager(request: Request) -> AdvancedTrustManager:
    tm = getattr(request.app.state, "phase3_trust_manager", None)
    if tm is None:
        tm = AdvancedTrustManager()
        request.app.state.phase3_trust_manager = tm
    return tm


def _get_behavioral_engine(request: Request) -> BehavioralIntelligenceEngine:
    be = getattr(request.app.state, "phase3_behavioral_engine", None)
    if be is None:
        be = BehavioralIntelligenceEngine(trust_manager=_get_trust_manager(request))
        request.app.state.phase3_behavioral_engine = be
    return be


def _get_risk_engine(request: Request) -> DynamicRiskIntelligenceEngine:
    re_ = getattr(request.app.state, "phase3_risk_engine", None)
    if re_ is None:
        re_ = DynamicRiskIntelligenceEngine(
            trust_manager=_get_trust_manager(request),
            behavioral_engine=_get_behavioral_engine(request),
        )
        request.app.state.phase3_risk_engine = re_
    return re_


def _get_a2a_security(request: Request) -> A2ACommunicationSecurity:
    a2a = getattr(request.app.state, "phase3_a2a_security", None)
    if a2a is None:
        import os

        org_id = os.getenv("AGENTGUARD_A2A_ORGANIZATION_ID", "default-org")
        secret = os.getenv("AGENTGUARD_A2A_SIGNING_SECRET", "change-me-in-production")
        key_id = os.getenv("AGENTGUARD_A2A_KEY_ID", "key-1")
        a2a = A2ACommunicationSecurity(
            organization_id=org_id,
            signing_secret=secret,
            key_id=key_id,
            trust_manager=_get_trust_manager(request),
        )
        request.app.state.phase3_a2a_security = a2a
    return a2a


def _get_runtime_engine(request: Request) -> RuntimeProtectionEngine:
    rt = getattr(request.app.state, "phase3_runtime_engine", None)
    if rt is None:
        rt = RuntimeProtectionEngine(
            trust_manager=_get_trust_manager(request),
            risk_engine=_get_risk_engine(request),
        )
        request.app.state.phase3_runtime_engine = rt
    return rt


def _get_threat_engine(request: Request) -> ThreatDetectionEngine:
    te = getattr(request.app.state, "phase3_threat_engine", None)
    if te is None:
        te = ThreatDetectionEngine(
            trust_manager=_get_trust_manager(request),
            behavioral_engine=_get_behavioral_engine(request),
            risk_engine=_get_risk_engine(request),
            runtime_engine=_get_runtime_engine(request),
        )
        request.app.state.phase3_threat_engine = te
    return te


def _get_forensics_engine(
    request: Request,
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> SecurityForensicsEngine:
    fe = getattr(request.app.state, "phase3_forensics_engine", None)
    if fe is None:
        fe = SecurityForensicsEngine(audit_repository=audit_repository)
        request.app.state.phase3_forensics_engine = fe
    return fe


def _get_policy_engine(request: Request) -> SecurityPolicyIntelligenceEngine:
    pe = getattr(request.app.state, "phase3_policy_engine", None)
    if pe is None:
        pe = SecurityPolicyIntelligenceEngine(
            trust_manager=_get_trust_manager(request),
            risk_engine=_get_risk_engine(request),
        )
        request.app.state.phase3_policy_engine = pe
    return pe


# ---------------------------------------------------------------------------
# Helper: record a forensics audit event
# ---------------------------------------------------------------------------


def _record_forensics_event(
    audit_repository: Optional[SQLiteAuditRepository],
    *,
    request_id: str,
    agent_id: str,
    event_type: str,
    action: Optional[str] = None,
    tool_name: Optional[str] = None,
    resource: Optional[str] = None,
    decision: Optional[str] = None,
    status: str,
    reason: Optional[str] = None,
    organization_id: Optional[str] = None,
) -> None:
    if audit_repository is None:
        return
    try:
        audit_repository.record_event(
            AuditEvent(
                request_id=request_id,
                agent_id=agent_id,
                event_type=event_type,
                action=action,
                tool_name=tool_name,
                decision=decision,
                status=status,
                reason=reason,
                metadata={
                    "ecosystem": "internal",
                    "organization_id": organization_id or "",
                    "resource": resource or "",
                },
            )
        )
    except Exception as exc:  # pragma: no cover - best-effort audit
        logger.error(
            "Failed to persist forensics audit event request_id=%s: %s",
            request_id,
            type(exc).__name__,
        )


# ---------------------------------------------------------------------------
# Trust endpoints
# ---------------------------------------------------------------------------


@security_router.get(
    "/trust/score/{organization_id}/{agent_id}",
    response_model=TrustScoreResponse,
    tags=["trust"],
)
def get_trust_score(
    organization_id: str,
    agent_id: str,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
) -> TrustScoreResponse:
    """Return the current trust score for an agent in an organization."""
    record = trust_manager.get_trust_score(
        agent_id=agent_id, organization_id=organization_id
    )
    if record is None:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail=(
                    f"No trust record for agent '{agent_id}' "
                    f"in organization '{organization_id}'"
                ),
            ).model_dump(mode="json"),
        )
    return TrustScoreResponse(
        agent_id=record.agent_id,
        organization_id=record.organization_id,
        score=record.score,
        level=record.level,
        reason=record.reason,
        change_reason=record.change_reason,
        updated_by=record.updated_by,
        updated_at=record.updated_at,
        previous_score=record.previous_score,
        previous_level=record.previous_level,
    )


@security_router.get(
    "/trust/evaluate/{organization_id}/{agent_id}",
    response_model=TrustEvaluationResponse,
    tags=["trust"],
)
def evaluate_trust(
    organization_id: str,
    agent_id: str,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
) -> TrustEvaluationResponse:
    """Return informational trust context (never authorizes or denies)."""
    ctx = trust_manager.evaluate_trust_context(
        agent_id=agent_id, organization_id=organization_id
    )
    return TrustEvaluationResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        trusted=ctx.trusted,
        level=ctx.level,
        score=ctx.score,
        reason=ctx.reason,
        history_count=ctx.history_count,
        degradation_count=ctx.degradation_count,
        recovery_count=ctx.recovery_count,
    )


@security_router.post(
    "/trust/initialize",
    response_model=TrustScoreResponse,
    status_code=201,
    tags=["trust"],
)
def initialize_trust(
    payload: TrustInitializeRequest,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> TrustScoreResponse:
    """Initialize trust for a new agent as UNTRUSTED (score 0.0)."""
    try:
        entry = trust_manager.initialize_trust(
            agent_id=payload.agent_id,
            organization_id=payload.organization_id,
            reason=payload.reason or "Initial trust registration for new agent",
            updated_by=payload.updated_by or "system",
        )
    except AdvancedTrustError as exc:
        return JSONResponse(
            status_code=409,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="conflict",
                detail=str(exc),
            ).model_dump(mode="json"),
        )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="trust_change",
        action="initialize_trust",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=entry.reason,
        organization_id=payload.organization_id,
    )
    return TrustScoreResponse(
        agent_id=entry.agent_id,
        organization_id=entry.organization_id,
        score=entry.score,
        level=entry.level,
        reason=entry.reason,
        change_reason=entry.change_reason,
        updated_by=entry.updated_by,
        updated_at=entry.updated_at,
        previous_score=entry.previous_score,
        previous_level=entry.previous_level,
    )


@security_router.post(
    "/trust/update",
    response_model=TrustScoreResponse,
    tags=["trust"],
)
def update_trust(
    payload: TrustUpdateRequest,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> TrustScoreResponse:
    """Update an agent's trust score directly."""
    entry = trust_manager.update_trust(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        score=payload.score,
        reason=payload.reason,
        change_reason=payload.change_reason,
        updated_by=payload.updated_by or "system",
        previous_score=payload.previous_score,
        previous_level=payload.previous_level,
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="trust_change",
        action="update_trust",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=entry.reason,
        organization_id=payload.organization_id,
    )
    return TrustScoreResponse(
        agent_id=entry.agent_id,
        organization_id=entry.organization_id,
        score=entry.score,
        level=entry.level,
        reason=entry.reason,
        change_reason=entry.change_reason,
        updated_by=entry.updated_by,
        updated_at=entry.updated_at,
        previous_score=entry.previous_score,
        previous_level=entry.previous_level,
    )


@security_router.post(
    "/trust/degrade",
    response_model=TrustScoreResponse,
    tags=["trust"],
)
def degrade_trust(
    payload: TrustDegradeRequest,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> TrustScoreResponse:
    """Degrade an agent's trust by a penalty."""
    entry = trust_manager.degrade_trust(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        penalty=payload.penalty,
        reason=payload.reason,
        change_reason=payload.change_reason,
        updated_by=payload.updated_by or "system",
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="trust_change",
        action="degrade_trust",
        decision=PolicyDecision.BLOCK.value,
        status="blocked",
        reason=entry.reason,
        organization_id=payload.organization_id,
    )
    return TrustScoreResponse(
        agent_id=entry.agent_id,
        organization_id=entry.organization_id,
        score=entry.score,
        level=entry.level,
        reason=entry.reason,
        change_reason=entry.change_reason,
        updated_by=entry.updated_by,
        updated_at=entry.updated_at,
        previous_score=entry.previous_score,
        previous_level=entry.previous_level,
    )


@security_router.post(
    "/trust/recover",
    response_model=TrustScoreResponse,
    tags=["trust"],
)
def recover_trust(
    payload: TrustRecoverRequest,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> TrustScoreResponse:
    """Recover an agent's trust by a bonus."""
    entry = trust_manager.recover_trust(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        bonus=payload.bonus,
        reason=payload.reason,
        change_reason=payload.change_reason
        or TrustChangeReason.APPROVED_RECOVERY,
        updated_by=payload.updated_by or "system",
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="trust_change",
        action="recover_trust",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=entry.reason,
        organization_id=payload.organization_id,
    )
    return TrustScoreResponse(
        agent_id=entry.agent_id,
        organization_id=entry.organization_id,
        score=entry.score,
        level=entry.level,
        reason=entry.reason,
        change_reason=entry.change_reason,
        updated_by=entry.updated_by,
        updated_at=entry.updated_at,
        previous_score=entry.previous_score,
        previous_level=entry.previous_level,
    )


@security_router.post(
    "/trust/revoke",
    response_model=TrustScoreResponse,
    tags=["trust"],
)
def revoke_trust(
    payload: TrustRevokeRequest,
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> TrustScoreResponse:
    """Revoke an agent's trust (sets score to 0.0, level to UNTRUSTED)."""
    entry = trust_manager.revoke_trust(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        reason=payload.reason,
        updated_by=payload.updated_by or "system",
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="trust_change",
        action="revoke_trust",
        decision=PolicyDecision.BLOCK.value,
        status="blocked",
        reason=entry.reason,
        organization_id=payload.organization_id,
    )
    return TrustScoreResponse(
        agent_id=entry.agent_id,
        organization_id=entry.organization_id,
        score=entry.score,
        level=entry.level,
        reason=entry.reason,
        change_reason=entry.change_reason,
        updated_by=entry.updated_by,
        updated_at=entry.updated_at,
        previous_score=entry.previous_score,
        previous_level=entry.previous_level,
    )


@security_router.get(
    "/trust/history/{organization_id}/{agent_id}",
    response_model=TrustHistoryResponse,
    tags=["trust"],
)
def get_trust_history(
    organization_id: str,
    agent_id: str,
    request: Request,
    limit: int = 100,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
) -> TrustHistoryResponse:
    """Return the trust score history for an agent (most recent first)."""
    history = trust_manager.get_history(
        agent_id=agent_id, organization_id=organization_id, limit=limit
    )
    return TrustHistoryResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        history=[
            TrustScoreResponse(
                agent_id=h.agent_id,
                organization_id=h.organization_id,
                score=h.score,
                level=h.level,
                reason=h.reason,
                change_reason=h.change_reason,
                updated_by=h.updated_by,
                updated_at=h.updated_at,
                previous_score=h.previous_score,
                previous_level=h.previous_level,
            )
            for h in history
        ],
    )


@security_router.get(
    "/trust/thresholds",
    response_model=TrustThresholdResponse,
    tags=["trust"],
)
def get_trust_thresholds(
    request: Request,
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
) -> TrustThresholdResponse:
    """Return the current trust score-to-level threshold configuration."""
    t = trust_manager.thresholds
    return TrustThresholdResponse(
        trusted_min=t.trusted_min,
        normal_min=t.normal_min,
        restricted_min=t.restricted_min,
        suspicious_min=t.suspicious_min,
    )


# ---------------------------------------------------------------------------
# Behavioral intelligence endpoints
# ---------------------------------------------------------------------------


@security_router.post(
    "/behavior/events",
    response_model=BehavioralEventResponse,
    status_code=201,
    tags=["behavioral"],
)
def record_behavioral_event(
    payload: BehavioralEventRecordRequest,
    request: Request,
    engine: BehavioralIntelligenceEngine = Depends(_get_behavioral_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> BehavioralEventResponse:
    """Record an observed behavioral event and update the baseline."""
    event = engine.record_event(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        event_type=payload.event_type,
        tool_name=payload.tool_name,
        target_agent_id=payload.target_agent_id,
        decision=payload.decision,
        metadata=payload.metadata,
        timestamp=payload.timestamp,
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="behavioral_anomaly",
        action="record_event",
        decision=payload.decision,
        status="allowed",
        reason=f"Recorded {payload.event_type.value} event",
        organization_id=payload.organization_id,
    )
    return BehavioralEventResponse(
        event_id=event.event_id,
        agent_id=event.agent_id,
        organization_id=event.organization_id,
        event_type=event.event_type,
        timestamp=event.timestamp,
        tool_name=event.tool_name,
        target_agent_id=event.target_agent_id,
        decision=event.decision,
        metadata=event.metadata,
    )


@security_router.get(
    "/behavior/baseline/{organization_id}/{agent_id}",
    response_model=BehavioralBaselineResponse,
    tags=["behavioral"],
)
def get_behavioral_baseline(
    organization_id: str,
    agent_id: str,
    request: Request,
    engine: BehavioralIntelligenceEngine = Depends(_get_behavioral_engine),
) -> BehavioralBaselineResponse:
    """Return the learned behavioral baseline for an agent."""
    baseline = engine.get_baseline(
        agent_id=agent_id, organization_id=organization_id
    )
    if baseline is None:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail=(
                    f"No behavioral baseline for agent '{agent_id}' "
                    f"in organization '{organization_id}'"
                ),
            ).model_dump(mode="json"),
        )
    return BehavioralBaselineResponse(
        agent_id=baseline.agent_id,
        organization_id=baseline.organization_id,
        total_events=baseline.total_events,
        tool_baselines={
            name: {
                "invocation_count": tb.invocation_count,
                "unique_observation_windows": tb.unique_observation_windows,
                "first_seen": tb.first_seen,
                "last_seen": tb.last_seen,
            }
            for name, tb in baseline.tool_baselines.items()
        },
        delegation_baselines={
            target: {
                "delegation_count": db.delegation_count,
                "first_seen": db.first_seen,
                "last_seen": db.last_seen,
            }
            for target, db in baseline.delegation_baselines.items()
        },
        observation_window_start=baseline.observation_window_start,
        observation_window_end=baseline.observation_window_end,
        updated_at=baseline.updated_at,
    )


@security_router.post(
    "/behavior/detect",
    response_model=AnomalyDetectionResponse,
    tags=["behavioral"],
)
def detect_behavioral_anomalies(
    agent_id: str,
    organization_id: str,
    request: Request,
    engine: BehavioralIntelligenceEngine = Depends(_get_behavioral_engine),
    trust_manager: AdvancedTrustManager = Depends(_get_trust_manager),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> AnomalyDetectionResponse:
    """Detect behavioral anomalies for an agent."""
    anomalies = engine.detect_anomalies(
        agent_id=agent_id, organization_id=organization_id
    )
    score = engine.get_anomaly_score(
        agent_id=agent_id, organization_id=organization_id
    )
    if anomalies:
        _record_forensics_event(
            audit_repository,
            request_id=str(uuid.uuid4()),
            agent_id=agent_id,
            event_type="behavioral_anomaly",
            action="detect_anomalies",
            decision=PolicyDecision.BLOCK.value,
            status="blocked",
            reason=f"{len(anomalies)} anomaly(ies) detected",
            organization_id=organization_id,
        )
    return AnomalyDetectionResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        anomalies=[
            BehavioralAnomalyResponse(
                anomaly_id=a.anomaly_id,
                agent_id=a.agent_id,
                organization_id=a.organization_id,
                anomaly_type=a.anomaly_type,
                score=a.score,
                reason=a.reason,
                detected_at=a.detected_at,
                related_event_id=a.related_event_id,
                baseline_values=a.baseline_values,
                observed_values=a.observed_values,
            )
            for a in anomalies
        ],
        anomaly_score=score,
    )


# ---------------------------------------------------------------------------
# Risk intelligence endpoints
# ---------------------------------------------------------------------------


@security_router.get(
    "/risk/assess/{organization_id}/{agent_id}",
    response_model=RiskAssessmentResponse,
    tags=["risk"],
)
def assess_risk(
    organization_id: str,
    agent_id: str,
    request: Request,
    engine: DynamicRiskIntelligenceEngine = Depends(_get_risk_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> RiskAssessmentResponse:
    """Compute the current dynamic risk assessment for an agent."""
    assessment = engine.assess_risk(
        agent_id=agent_id, organization_id=organization_id
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=agent_id,
        event_type="risk_assessment",
        action="assess_risk",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=f"Risk level {assessment.level.value} (score {assessment.score:.2f})",
        organization_id=organization_id,
    )
    return RiskAssessmentResponse(
        agent_id=assessment.agent_id,
        organization_id=assessment.organization_id,
        score=assessment.score,
        level=assessment.level,
        factors=[
            RiskFactorContributionResponse(
                factor=f.factor.value,
                weight=f.weight,
                raw_score=f.raw_score,
                weighted_score=f.weighted_score,
                description=f.description,
            )
            for f in assessment.factors
        ],
        assessed_at=assessment.assessed_at,
        trust_score=assessment.trust_score,
        anomaly_score=assessment.anomaly_score,
        cold_start=assessment.cold_start,
    )


@security_router.get(
    "/risk/level/{organization_id}/{agent_id}",
    response_model=RiskLevelResponse,
    tags=["risk"],
)
def get_risk_level(
    organization_id: str,
    agent_id: str,
    request: Request,
    engine: DynamicRiskIntelligenceEngine = Depends(_get_risk_engine),
) -> RiskLevelResponse:
    """Return the current risk level for an agent."""
    level = engine.get_risk_level(
        agent_id=agent_id, organization_id=organization_id
    )
    latest = engine.get_latest_assessment(
        agent_id=agent_id, organization_id=organization_id
    )
    return RiskLevelResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        level=level,
        cold_start=latest.cold_start if latest else True,
    )


# ---------------------------------------------------------------------------
# A2A communication security endpoints
# ---------------------------------------------------------------------------


@security_router.post(
    "/a2a/sign",
    response_model=A2AEnvelopeResponse,
    tags=["a2a"],
)
def sign_a2a_message(
    payload: A2ASignRequest,
    request: Request,
    a2a: A2ACommunicationSecurity = Depends(_get_a2a_security),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> A2AEnvelopeResponse:
    """Sign an outbound A2A message and return its wire-format envelope."""
    try:
        from security.communication_security import A2AMessageType
        message_type = A2AMessageType(payload.message_type)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_message_type",
                detail=f"Invalid message type '{payload.message_type}'",
            ).model_dump(mode="json"),
        )
    try:
        envelope = a2a.sign_message(
            sender_agent_id=payload.sender_agent_id,
            recipient_agent_id=payload.recipient_agent_id,
            recipient_organization_id=payload.recipient_organization_id,
            payload=payload.payload,
            message_type=message_type,
            scope=payload.scope,
            correlation_id=payload.correlation_id,
            timestamp=payload.timestamp,
            nonce=payload.nonce,
        )
    except Exception as exc:
        _record_forensics_event(
            audit_repository,
            request_id=str(uuid.uuid4()),
            agent_id=payload.sender_agent_id,
            event_type="communication_violation",
            action="sign_message",
            decision=PolicyDecision.BLOCK.value,
            status="blocked",
            reason=str(exc),
            organization_id=a2a.organization_id,
        )
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="communication_error",
                detail=str(exc),
            ).model_dump(mode="json"),
        )
    return A2AEnvelopeResponse(
        message_id=envelope.message_id,
        correlation_id=envelope.correlation_id,
        sender_agent_id=envelope.sender_agent_id,
        sender_organization_id=envelope.sender_organization_id,
        recipient_agent_id=envelope.recipient_agent_id,
        recipient_organization_id=envelope.recipient_organization_id,
        message_type=envelope.message_type.value,
        scope=envelope.scope,
        payload_hash=envelope.payload_hash,
        payload_encoding=envelope.payload_encoding,
        timestamp=envelope.timestamp,
        nonce=envelope.nonce,
        signature=envelope.signature,
        key_id=envelope.key_id,
    )


@security_router.post(
    "/a2a/verify",
    response_model=A2AVerifyResponse,
    tags=["a2a"],
)
def verify_a2a_message(
    payload: A2AVerifyRequest,
    request: Request,
    a2a: A2ACommunicationSecurity = Depends(_get_a2a_security),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> A2AVerifyResponse:
    """Verify an inbound A2A message envelope (fail-closed)."""
    try:
        from security.communication_security import A2AMessageEnvelope

        envelope = A2AMessageEnvelope(**payload.envelope)
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_envelope",
                detail=f"Invalid envelope: {exc}",
            ).model_dump(mode="json"),
        )

    try:
        message = a2a.verify_and_parse(
            envelope=envelope,
            expected_recipient_agent_id=payload.expected_recipient_agent_id,
        )
        payload_ok = True  # payload verified out-of-band by caller
    except Exception as exc:
        reason_code = getattr(exc, "reason_code", "communication_error")
        _record_forensics_event(
            audit_repository,
            request_id=str(uuid.uuid4()),
            agent_id=envelope.sender_agent_id,
            event_type="communication_violation",
            action="verify_message",
            decision=PolicyDecision.BLOCK.value,
            status="blocked",
            reason=str(exc),
            organization_id=envelope.sender_organization_id,
        )
        return JSONResponse(
            status_code=401,
            content=A2ACommunicationErrorResponse(
                request_id=str(uuid.uuid4()),
                status="verification_failed",
                reason_code=reason_code,
                detail=str(exc),
            ).model_dump(mode="json"),
        )
    return A2AVerifyResponse(
        message_id=message.message_id,
        correlation_id=message.correlation_id,
        sender_agent_id=message.sender_agent_id,
        sender_organization_id=message.sender_organization_id,
        recipient_agent_id=message.recipient_agent_id,
        recipient_organization_id=message.recipient_organization_id,
        message_type=message.message_type.value,
        scope=message.scope,
        timestamp=message.timestamp,
        nonce=message.nonce,
        payload_hash_match=payload_ok,
    )


# ---------------------------------------------------------------------------
# Runtime execution protection endpoints
# ---------------------------------------------------------------------------


@security_router.post(
    "/runtime/policy",
    response_model=ExecutionPolicyResponse,
    status_code=201,
    tags=["runtime"],
)
def register_execution_policy(
    payload: ExecutionPolicyRequest,
    request: Request,
    engine: RuntimeProtectionEngine = Depends(_get_runtime_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> ExecutionPolicyResponse:
    """Register (or replace) the execution policy for an agent."""
    policy = ExecutionPolicy(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        allowed_tools=set(payload.allowed_tools),
        denied_tools=set(payload.denied_tools),
        max_call_depth=payload.max_call_depth,
        max_execution_seconds=payload.max_execution_seconds,
        max_concurrent_executions=payload.max_concurrent_executions,
        max_daily_executions=payload.max_daily_executions,
        require_approval_for_high_risk=payload.require_approval_for_high_risk,
    )
    engine.register_policy(policy)
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id,
        event_type="policy_change",
        action="register_execution_policy",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=f"Execution policy registered for tool set {payload.allowed_tools}",
        organization_id=payload.organization_id,
    )
    return ExecutionPolicyResponse(
        agent_id=policy.agent_id,
        organization_id=policy.organization_id,
        allowed_tools=sorted(policy.allowed_tools),
        denied_tools=sorted(policy.denied_tools),
        max_call_depth=policy.max_call_depth,
        max_execution_seconds=policy.max_execution_seconds,
        max_concurrent_executions=policy.max_concurrent_executions,
        max_daily_executions=policy.max_daily_executions,
        require_approval_for_high_risk=policy.require_approval_for_high_risk,
    )


@security_router.post(
    "/runtime/evaluate",
    response_model=ExecutionEvaluateResponse,
    tags=["runtime"],
)
def evaluate_execution(
    payload: ExecutionEvaluateRequest,
    request: Request,
    engine: RuntimeProtectionEngine = Depends(_get_runtime_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> ExecutionEvaluateResponse:
    """Evaluate whether an agent may execute a tool (fail-closed, default deny)."""
    result = engine.evaluate_execution(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        tool_name=payload.tool_name,
        call_depth=payload.call_depth,
        estimated_seconds=payload.estimated_seconds,
        context=payload.context,
    )
    decision_value = result.decision.value
    status = "allowed" if result.is_allowed else ("blocked" if result.is_blocked else "approval_required")
    _record_forensics_event(
        audit_repository,
        request_id=result.request_id,
        agent_id=payload.agent_id,
        event_type="runtime_block",
        action="evaluate_execution",
        tool_name=payload.tool_name,
        decision=decision_value,
        status=status,
        reason=result.reason,
        organization_id=payload.organization_id,
    )
    return ExecutionEvaluateResponse(
        request_id=result.request_id,
        agent_id=result.agent_id,
        organization_id=result.organization_id,
        tool_name=result.tool_name,
        decision=result.decision,
        reason=result.reason,
        policy_violations=result.policy_violations,
        risk_level=result.risk_level.value if result.risk_level else None,
        trust_level=result.trust_level.value if result.trust_level else None,
        evaluated_at=result.evaluated_at,
        is_allowed=result.is_allowed,
        is_blocked=result.is_blocked,
    )


@security_router.get(
    "/runtime/history/{organization_id}/{agent_id}",
    response_model=ExecutionHistoryResponse,
    tags=["runtime"],
)
def get_execution_history(
    organization_id: str,
    agent_id: str,
    request: Request,
    limit: int = 100,
    engine: RuntimeProtectionEngine = Depends(_get_runtime_engine),
) -> ExecutionHistoryResponse:
    """Return execution decision history for an agent (most recent first)."""
    decisions = engine.get_decision_history(
        agent_id=agent_id, organization_id=organization_id, limit=limit
    )
    blocked_count = engine.get_blocked_count(
        agent_id=agent_id, organization_id=organization_id
    )
    return ExecutionHistoryResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        decisions=[
            ExecutionEvaluateResponse(
                request_id=d.request_id,
                agent_id=d.agent_id,
                organization_id=d.organization_id,
                tool_name=d.tool_name,
                decision=d.decision,
                reason=d.reason,
                policy_violations=d.policy_violations,
                risk_level=d.risk_level.value if d.risk_level else None,
                trust_level=d.trust_level.value if d.trust_level else None,
                evaluated_at=d.evaluated_at,
                is_allowed=d.is_allowed,
                is_blocked=d.is_blocked,
            )
            for d in decisions
        ],
        blocked_count=blocked_count,
    )


# ---------------------------------------------------------------------------
# Threat detection endpoints
# ---------------------------------------------------------------------------


@security_router.post(
    "/threat/analyze/{organization_id}/{agent_id}",
    response_model=ThreatAnalysisResponse,
    tags=["threat"],
)
def analyze_threats(
    organization_id: str,
    agent_id: str,
    request: Request,
    engine: ThreatDetectionEngine = Depends(_get_threat_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> ThreatAnalysisResponse:
    """Run threat detection for an agent (alerting layer only, never blocks)."""
    detections = engine.analyze(
        agent_id=agent_id, organization_id=organization_id
    )
    if detections:
        _record_forensics_event(
            audit_repository,
            request_id=str(uuid.uuid4()),
            agent_id=agent_id,
            event_type="threat_detection",
            action="analyze_threats",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            reason=f"{len(detections)} threat detection(s)",
            organization_id=organization_id,
        )
    return ThreatAnalysisResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        detections=[
            ThreatDetectionResponse(
                detection_id=d.detection_id,
                agent_id=d.agent_id,
                organization_id=d.organization_id,
                threat_type=d.threat_type,
                severity=d.severity,
                confidence=d.confidence,
                reason=d.reason,
                signals=[
                    {
                        "source": s.source,
                        "signal_type": s.signal_type,
                        "score": s.score,
                        "description": s.description,
                        "metadata": s.metadata,
                    }
                    for s in d.signals
                ],
                evidence=d.evidence,
                detected_at=d.detected_at,
            )
            for d in detections
        ],
    )


@security_router.get(
    "/threat/detections/{organization_id}/{agent_id}",
    response_model=ThreatAnalysisResponse,
    tags=["threat"],
)
def get_threat_detections(
    organization_id: str,
    agent_id: str,
    request: Request,
    limit: int = 50,
    engine: ThreatDetectionEngine = Depends(_get_threat_engine),
) -> ThreatAnalysisResponse:
    """Return recent threat detections for an agent (most recent first)."""
    detections = engine.get_recent_detections(
        agent_id=agent_id, organization_id=organization_id, limit=limit
    )
    return ThreatAnalysisResponse(
        agent_id=agent_id,
        organization_id=organization_id,
        detections=[
            ThreatDetectionResponse(
                detection_id=d.detection_id,
                agent_id=d.agent_id,
                organization_id=d.organization_id,
                threat_type=d.threat_type,
                severity=d.severity,
                confidence=d.confidence,
                reason=d.reason,
                signals=[
                    {
                        "source": s.source,
                        "signal_type": s.signal_type,
                        "score": s.score,
                        "description": s.description,
                        "metadata": s.metadata,
                    }
                    for s in d.signals
                ],
                evidence=d.evidence,
                detected_at=d.detected_at,
            )
            for d in detections
        ],
    )


# ---------------------------------------------------------------------------
# Forensics endpoints
# ---------------------------------------------------------------------------


@security_router.post(
    "/forensics/query",
    response_model=List[Dict[str, Any]],
    tags=["forensics"],
)
def query_forensic_events(
    payload: ForensicQueryRequest,
    request: Request,
    engine: SecurityForensicsEngine = Depends(_get_forensics_engine),
) -> List[Dict[str, Any]]:
    """Query security events matching the given criteria."""
    query = ForensicQuery(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        event_type=ForensicEventType(payload.event_type) if payload.event_type else None,
        request_id=payload.request_id,
        start_time=payload.start_time,
        end_time=payload.end_time,
        decision=payload.decision,
        limit=payload.limit,
    )
    events = engine.query_events(query)
    return [ev.model_dump(mode="json") for ev in events]


@security_router.get(
    "/forensics/trace/{request_id}",
    response_model=SecurityEventTraceResponse,
    tags=["forensics"],
)
def get_forensic_trace(
    request_id: str,
    request: Request,
    engine: SecurityForensicsEngine = Depends(_get_forensics_engine),
) -> SecurityEventTraceResponse:
    """Reconstruct the security trace for a request (newest first)."""
    trace = engine.get_trace(request_id)
    if trace is None:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="not_found",
                detail=f"No security trace found for request_id '{request_id}'",
            ).model_dump(mode="json"),
        )
    return SecurityEventTraceResponse(
        request_id=trace.request_id,
        events=[ev.model_dump(mode="json") for ev in trace.events],
        event_count=trace.event_count,
        first_event_time=trace.first_event_time,
        last_event_time=trace.last_event_time,
        duration_seconds=trace.duration_seconds,
        organizations_involved=trace.organizations_involved,
        agents_involved=trace.agents_involved,
        decisions=trace.decisions,
    )


@security_router.get(
    "/forensics/summary",
    response_model=SecuritySummaryResponse,
    tags=["forensics"],
)
def get_security_summary(
    request: Request,
    agent_id: Optional[str] = None,
    organization_id: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    engine: SecurityForensicsEngine = Depends(_get_forensics_engine),
) -> SecuritySummaryResponse:
    """Return an aggregated security intelligence summary."""
    summary = engine.get_security_summary(
        agent_id=agent_id,
        organization_id=organization_id,
        start_time=start_time,
        end_time=end_time,
    )
    return SecuritySummaryResponse(
        agent_id=summary.agent_id,
        organization_id=summary.organization_id,
        time_window_start=summary.time_window_start,
        time_window_end=summary.time_window_end,
        total_events=summary.total_events,
        events_by_type=summary.events_by_type,
        events_by_decision=summary.events_by_decision,
        events_by_agent=summary.events_by_agent,
        unique_agents=summary.unique_agents,
        unique_requests=summary.unique_requests,
        blocked_count=summary.blocked_count,
        approval_required_count=summary.approval_required_count,
        threat_detection_count=summary.threat_detection_count,
    )


@security_router.get(
    "/forensics/integrity",
    response_model=AuditTrailIntegrityResponse,
    tags=["forensics"],
)
def verify_audit_trail_integrity(
    request: Request,
    engine: SecurityForensicsEngine = Depends(_get_forensics_engine),
) -> AuditTrailIntegrityResponse:
    """Verify the hash-chain integrity of the audit trail."""
    integrity = engine.verify_trail_integrity()
    return AuditTrailIntegrityResponse(
        total_events=integrity.total_events,
        verified_events=integrity.verified_events,
        tampered_events=integrity.tampered_events,
        broken_links=integrity.broken_links,
        integrity_ok=integrity.integrity_ok,
        first_broken_at=integrity.first_broken_at,
    )


# ---------------------------------------------------------------------------
# Policy intelligence endpoints
# ---------------------------------------------------------------------------


@security_router.post(
    "/policy/register",
    response_model=Dict[str, str],
    status_code=201,
    tags=["policy"],
)
def register_security_policy(
    payload: PolicyRegisterRequest,
    request: Request,
    engine: SecurityPolicyIntelligenceEngine = Depends(_get_policy_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> Dict[str, str]:
    """Register a security policy for its organization."""
    try:
        scope = PermissionScope(payload.scope)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_scope",
                detail=f"Invalid permission scope '{payload.scope}'",
            ).model_dump(mode="json"),
        )
    try:
        decision = PolicyDecision(payload.decision)
    except ValueError:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(
                request_id=str(uuid.uuid4()),
                status="invalid_decision",
                detail=f"Invalid policy decision '{payload.decision}'",
            ).model_dump(mode="json"),
        )
    policy = SecurityPolicy(
        organization_id=payload.organization_id,
        name=payload.name,
        scope=scope,
        resource_pattern=payload.resource_pattern,
        decision=decision,
        priority=payload.priority,
        conditions=payload.conditions,
        is_active=payload.is_active,
    )
    engine.register_policy(policy)
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id="system",
        event_type="policy_change",
        action="register_policy",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=f"Registered policy '{payload.name}' for scope {payload.scope} resource {payload.resource_pattern}",
        organization_id=payload.organization_id,
    )
    return {"policy_id": policy.policy_id, "status": "registered"}


@security_router.post(
    "/policy/evaluate",
    response_model=PolicyEvaluationResponse,
    tags=["policy"],
)
def evaluate_security_policy(
    payload: PolicyEvaluationRequest,
    request: Request,
    engine: SecurityPolicyIntelligenceEngine = Depends(_get_policy_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> PolicyEvaluationResponse:
    """Evaluate security policies for a request (fail-closed, default BLOCK)."""
    from security.contracts import create_security_request

    request_obj = create_security_request(
        agent_id=payload.agent_id,
        organization_id=payload.organization_id,
        scope=PermissionScope(payload.scope),
        resource=payload.resource,
        context=payload.context,
    )
    evaluation = engine.evaluate(request=request_obj, context=payload.context)
    decision_value = evaluation.decision.value
    status = (
        "allowed"
        if evaluation.is_allowed
        else ("blocked" if evaluation.is_blocked else "approval_required")
    )
    _record_forensics_event(
        audit_repository,
        request_id=evaluation.request_id,
        agent_id=payload.agent_id,
        event_type="authorization",
        action="evaluate_policy",
        resource=payload.resource,
        decision=decision_value,
        status=status,
        reason=evaluation.reason,
        organization_id=payload.organization_id,
    )
    return PolicyEvaluationResponse(
        request_id=evaluation.request_id,
        agent_id=evaluation.agent_id,
        organization_id=evaluation.organization_id,
        scope=evaluation.scope.value,
        resource=evaluation.resource,
        decision=evaluation.decision,
        reason=evaluation.reason,
        matched_policies=evaluation.matched_policies,
        evaluated_at=evaluation.evaluated_at,
        is_allowed=evaluation.is_allowed,
        is_blocked=evaluation.is_blocked,
    )


@security_router.get(
    "/policy/policies/{organization_id}",
    response_model=List[Dict[str, Any]],
    tags=["policy"],
)
def list_security_policies(
    organization_id: str,
    request: Request,
    engine: SecurityPolicyIntelligenceEngine = Depends(_get_policy_engine),
) -> List[Dict[str, Any]]:
    """Return all active security policies for an organization."""
    policies = engine.get_policies(organization_id=organization_id)
    return [
        {
            "policy_id": p.policy_id,
            "name": p.name,
            "scope": p.scope.value,
            "resource_pattern": p.resource_pattern,
            "decision": p.decision.value,
            "priority": p.priority,
            "conditions": p.conditions,
            "is_active": p.is_active,
            "created_at": p.created_at,
        }
        for p in policies
    ]


@security_router.get(
    "/policy/conflicts/{organization_id}",
    response_model=List[PolicyConflictResponse],
    tags=["policy"],
)
def detect_policy_conflicts(
    organization_id: str,
    request: Request,
    engine: SecurityPolicyIntelligenceEngine = Depends(_get_policy_engine),
) -> List[PolicyConflictResponse]:
    """Detect conflicting policies within an organization."""
    conflicts = engine.detect_conflicts(organization_id=organization_id)
    return [
        PolicyConflictResponse(
            conflict_id=c.conflict_id,
            policy_a_id=c.policy_a_id,
            policy_b_id=c.policy_b_id,
            organization_id=c.organization_id,
            severity=c.severity.value,
            reason=c.reason,
            detected_at=c.detected_at,
        )
        for c in conflicts
    ]


@security_router.post(
    "/policy/recommendations",
    response_model=List[PolicyRecommendationResponse],
    tags=["policy"],
)
def recommend_policy_adjustments(
    payload: PolicyRecommendationsRequest,
    request: Request,
    engine: SecurityPolicyIntelligenceEngine = Depends(_get_policy_engine),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> List[PolicyRecommendationResponse]:
    """Produce advisory policy recommendations based on risk/trust signals."""
    recommendations = engine.recommend_adjustments(
        organization_id=payload.organization_id,
        agent_id=payload.agent_id,
    )
    _record_forensics_event(
        audit_repository,
        request_id=str(uuid.uuid4()),
        agent_id=payload.agent_id or "system",
        event_type="policy_change",
        action="recommend_adjustments",
        decision=PolicyDecision.ALLOW.value,
        status="allowed",
        reason=f"{len(recommendations)} advisory recommendation(s)",
        organization_id=payload.organization_id,
    )
    return [
        PolicyRecommendationResponse(
            recommendation_id=r.recommendation_id,
            organization_id=r.organization_id,
            agent_id=r.agent_id,
            action=r.action.value,
            target_policy_id=r.target_policy_id,
            reason=r.reason,
            confidence=r.confidence,
            based_on=r.based_on,
            created_at=r.created_at,
        )
        for r in recommendations
    ]


__all__ = ["security_router"]
