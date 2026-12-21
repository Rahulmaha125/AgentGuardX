"""Pydantic v2 request and response schemas for the AgentGuard Phase 3 Security API.

All endpoints are organization-isolated. Responses never expose plaintext
secrets, credentials, or internal security state beyond what is necessary
for the caller to make informed decisions.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from security.advanced_trust import AdvancedTrustLevel, TrustChangeReason
from security.behavioral_intelligence import (
    BehavioralAnomalyType,
    BehavioralEventType,
)
from security.risk_intelligence import RiskLevel
from security.runtime_protection import ExecutionDecision
from security.threat_detection import ThreatSeverity, ThreatType


# ---------------------------------------------------------------------------
# Trust API Schemas
# ---------------------------------------------------------------------------


class TrustScoreResponse(BaseModel):
    """Current trust score for an agent in an organization."""

    agent_id: str
    organization_id: str
    score: float = Field(..., ge=0.0, le=1.0)
    level: AdvancedTrustLevel
    reason: str
    change_reason: TrustChangeReason
    updated_by: str
    updated_at: datetime
    previous_score: Optional[float] = None
    previous_level: Optional[AdvancedTrustLevel] = None


class TrustInitializeRequest(BaseModel):
    """Request to initialize trust for a new agent."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    reason: Optional[str] = Field(default=None)
    updated_by: Optional[str] = Field(default=None)

    @field_validator("agent_id", "organization_id", "reason", "updated_by")
    @classmethod
    def _clean_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


class TrustUpdateRequest(BaseModel):
    """Request to update an agent's trust score directly."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    score: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., min_length=1)
    change_reason: TrustChangeReason
    updated_by: Optional[str] = Field(default=None)
    previous_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    previous_level: Optional[AdvancedTrustLevel] = Field(default=None)

    @field_validator("agent_id", "organization_id", "reason", "updated_by")
    @classmethod
    def _clean_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


class TrustDegradeRequest(BaseModel):
    """Request to degrade an agent's trust by a penalty."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    penalty: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., min_length=1)
    change_reason: TrustChangeReason
    updated_by: Optional[str] = Field(default=None)

    @field_validator("agent_id", "organization_id", "reason", "updated_by")
    @classmethod
    def _clean_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


class TrustRecoverRequest(BaseModel):
    """Request to recover an agent's trust by a bonus."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    bonus: float = Field(..., ge=0.0, le=1.0)
    reason: str = Field(..., min_length=1)
    change_reason: Optional[TrustChangeReason] = Field(default=None)
    updated_by: Optional[str] = Field(default=None)

    @field_validator("agent_id", "organization_id", "reason", "updated_by")
    @classmethod
    def _clean_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


class TrustRevokeRequest(BaseModel):
    """Request to revoke an agent's trust (score -> 0.0)."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    reason: str = Field(..., min_length=1)
    updated_by: Optional[str] = Field(default=None)

    @field_validator("agent_id", "organization_id", "reason", "updated_by")
    @classmethod
    def _clean_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


class TrustEvaluationResponse(BaseModel):
    """Informational trust evaluation result (never authorizes or denies)."""

    agent_id: str
    organization_id: str
    trusted: bool
    level: AdvancedTrustLevel
    score: float = Field(..., ge=0.0, le=1.0)
    reason: str
    history_count: int = Field(default=0, ge=0)
    degradation_count: int = Field(default=0, ge=0)
    recovery_count: int = Field(default=0, ge=0)


class TrustHistoryResponse(BaseModel):
    """Trust score history for an agent (most recent first)."""

    agent_id: str
    organization_id: str
    history: List[TrustScoreResponse]


class TrustThresholdResponse(BaseModel):
    """Current trust score-to-level threshold configuration."""

    trusted_min: float
    normal_min: float
    restricted_min: float
    suspicious_min: float


# ---------------------------------------------------------------------------
# Behavioral Intelligence API Schemas
# ---------------------------------------------------------------------------


class BehavioralEventRecordRequest(BaseModel):
    """Request to record an observed behavioral event."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    event_type: BehavioralEventType
    tool_name: Optional[str] = Field(default=None)
    target_agent_id: Optional[str] = Field(default=None)
    decision: Optional[str] = Field(default=None)
    metadata: Dict[str, Any] = Field(default_factory=dict)
    timestamp: Optional[datetime] = Field(default=None)

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _clean_str(cls, v: str) -> str:
        return v.strip()


class BehavioralEventResponse(BaseModel):
    """Recorded behavioral event."""

    event_id: str
    agent_id: str
    organization_id: str
    event_type: BehavioralEventType
    timestamp: datetime
    tool_name: Optional[str] = None
    target_agent_id: Optional[str] = None
    decision: Optional[str] = None
    metadata: Dict[str, Any]


class BehavioralBaselineResponse(BaseModel):
    """Learned behavioral baseline for an agent."""

    agent_id: str
    organization_id: str
    total_events: int = Field(..., ge=0)
    tool_baselines: Dict[str, Dict[str, Any]]
    delegation_baselines: Dict[str, Dict[str, Any]]
    observation_window_start: Optional[datetime] = None
    observation_window_end: Optional[datetime] = None
    updated_at: datetime


class BehavioralAnomalyResponse(BaseModel):
    """Detected behavioral anomaly."""

    anomaly_id: str
    agent_id: str
    organization_id: str
    anomaly_type: BehavioralAnomalyType
    score: float = Field(..., ge=0.0, le=1.0)
    reason: str
    detected_at: datetime
    related_event_id: Optional[str] = None
    baseline_values: Dict[str, Any]
    observed_values: Dict[str, Any]


class AnomalyDetectionResponse(BaseModel):
    """Result of running anomaly detection for an agent."""

    agent_id: str
    organization_id: str
    anomalies: List[BehavioralAnomalyResponse]
    anomaly_score: float = Field(..., ge=0.0, le=1.0)


# ---------------------------------------------------------------------------
# Risk Intelligence API Schemas
# ---------------------------------------------------------------------------


class RiskFactorContributionResponse(BaseModel):
    """A single risk factor contribution."""

    factor: str
    weight: float = Field(..., ge=0.0, le=1.0)
    raw_score: float = Field(..., ge=0.0, le=1.0)
    weighted_score: float = Field(..., ge=0.0, le=1.0)
    description: str


class RiskAssessmentResponse(BaseModel):
    """Dynamic risk assessment for an agent."""

    agent_id: str
    organization_id: str
    score: float = Field(..., ge=0.0, le=1.0)
    level: RiskLevel
    factors: List[RiskFactorContributionResponse]
    assessed_at: datetime
    trust_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    anomaly_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    cold_start: bool = False


class RiskLevelResponse(BaseModel):
    """Current risk level for an agent."""

    agent_id: str
    organization_id: str
    level: Optional[RiskLevel] = None
    cold_start: bool = False


# ---------------------------------------------------------------------------
# A2A Communication Security API Schemas
# ---------------------------------------------------------------------------


class A2ASignRequest(BaseModel):
    """Request to sign an outbound A2A message."""

    model_config = {"extra": "forbid"}

    sender_agent_id: str = Field(..., min_length=1)
    recipient_agent_id: str = Field(..., min_length=1)
    recipient_organization_id: str = Field(..., min_length=1)
    payload: Dict[str, Any] = Field(default_factory=dict)
    message_type: str = Field(default="request")
    scope: str = Field(..., min_length=1)
    correlation_id: Optional[str] = Field(default=None)
    timestamp: Optional[str] = Field(default=None)
    nonce: Optional[str] = Field(default=None)

    @field_validator("sender_agent_id", "recipient_agent_id", "recipient_organization_id", "scope")
    @classmethod
    def _clean_str(cls, v: str) -> str:
        return v.strip()


class A2AEnvelopeResponse(BaseModel):
    """Signed A2A message envelope (wire format)."""

    message_id: str
    correlation_id: Optional[str] = None
    sender_agent_id: str
    sender_organization_id: str
    recipient_agent_id: str
    recipient_organization_id: str
    message_type: str
    scope: str
    payload_hash: str
    payload_encoding: str
    timestamp: str
    nonce: str
    signature: str
    key_id: str


class A2AVerifyRequest(BaseModel):
    """Request to verify an inbound A2A message envelope."""

    model_config = {"extra": "forbid"}

    envelope: Dict[str, Any]
    expected_recipient_agent_id: Optional[str] = Field(default=None)


class A2AVerifyResponse(BaseModel):
    """Result of verifying an inbound A2A message."""

    message_id: str
    correlation_id: Optional[str] = None
    sender_agent_id: str
    sender_organization_id: str
    recipient_agent_id: str
    recipient_organization_id: str
    message_type: str
    scope: str
    timestamp: str
    nonce: str
    payload_hash_match: bool


class A2ACommunicationErrorResponse(BaseModel):
    """Error response for A2A communication security failures."""

    request_id: str
    status: str
    reason_code: str
    detail: str


# ---------------------------------------------------------------------------
# Runtime Protection API Schemas
# ---------------------------------------------------------------------------


class ExecutionPolicyRequest(BaseModel):
    """Request to register an execution policy for an agent."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    allowed_tools: List[str] = Field(default_factory=list)
    denied_tools: List[str] = Field(default_factory=list)
    max_call_depth: int = Field(default=5, ge=0)
    max_execution_seconds: float = Field(default=30.0, gt=0)
    max_concurrent_executions: int = Field(default=3, ge=0)
    max_daily_executions: int = Field(default=1000, ge=0)
    require_approval_for_high_risk: bool = Field(default=True)

    @field_validator("agent_id", "organization_id")
    @classmethod
    def _clean_str(cls, v: str) -> str:
        return v.strip()


class ExecutionPolicyResponse(BaseModel):
    """Execution policy for an agent."""

    agent_id: str
    organization_id: str
    allowed_tools: List[str]
    denied_tools: List[str]
    max_call_depth: int
    max_execution_seconds: float
    max_concurrent_executions: int
    max_daily_executions: int
    require_approval_for_high_risk: bool


class ExecutionEvaluateRequest(BaseModel):
    """Request to evaluate whether an agent may execute a tool."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    call_depth: int = Field(default=0, ge=0)
    estimated_seconds: Optional[float] = Field(default=None, gt=0)
    context: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("agent_id", "organization_id", "tool_name")
    @classmethod
    def _clean_str(cls, v: str) -> str:
        return v.strip()


class ExecutionEvaluateResponse(BaseModel):
    """Result of evaluating runtime execution permission."""

    request_id: str
    agent_id: str
    organization_id: str
    tool_name: str
    decision: ExecutionDecision
    reason: str
    policy_violations: List[str]
    risk_level: Optional[str] = None
    trust_level: Optional[str] = None
    evaluated_at: datetime
    is_allowed: bool = False
    is_blocked: bool = False


class ExecutionHistoryResponse(BaseModel):
    """Execution decision history for an agent."""

    agent_id: str
    organization_id: str
    decisions: List[ExecutionEvaluateResponse]
    blocked_count: int


# ---------------------------------------------------------------------------
# Threat Detection API Schemas
# ---------------------------------------------------------------------------


class ThreatDetectionResponse(BaseModel):
    """Detected threat record."""

    detection_id: str
    agent_id: str
    organization_id: str
    threat_type: ThreatType
    severity: ThreatSeverity
    confidence: float = Field(..., ge=0.0, le=1.0)
    reason: str
    signals: List[Dict[str, Any]]
    evidence: Dict[str, Any]
    detected_at: datetime


class ThreatAnalysisResponse(BaseModel):
    """Result of running threat detection for an agent."""

    agent_id: str
    organization_id: str
    detections: List[ThreatDetectionResponse]


# ---------------------------------------------------------------------------
# Forensics API Schemas
# ---------------------------------------------------------------------------


class ForensicQueryRequest(BaseModel):
    """Criteria for forensic querying of security events."""

    model_config = {"extra": "forbid"}

    agent_id: Optional[str] = Field(default=None)
    organization_id: Optional[str] = Field(default=None)
    event_type: Optional[str] = Field(default=None)
    request_id: Optional[str] = Field(default=None)
    start_time: Optional[datetime] = Field(default=None)
    end_time: Optional[datetime] = Field(default=None)
    decision: Optional[str] = Field(default=None)
    limit: int = Field(default=100, ge=1, le=10000)

    @field_validator("agent_id", "organization_id", "event_type", "request_id", "decision")
    @classmethod
    def _clean_optional_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


class SecurityEventTraceResponse(BaseModel):
    """Trace of related security events linked by request_id."""

    request_id: str
    events: List[Dict[str, Any]]
    event_count: int = Field(..., ge=0)
    first_event_time: Optional[datetime] = None
    last_event_time: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    organizations_involved: List[str]
    agents_involved: List[str]
    decisions: List[str]


class SecuritySummaryResponse(BaseModel):
    """Aggregated security intelligence summary."""

    agent_id: Optional[str] = None
    organization_id: Optional[str] = None
    time_window_start: Optional[datetime] = None
    time_window_end: Optional[datetime] = None
    total_events: int = Field(..., ge=0)
    events_by_type: Dict[str, int]
    events_by_decision: Dict[str, int]
    events_by_agent: Dict[str, int]
    unique_agents: int = Field(..., ge=0)
    unique_requests: int = Field(..., ge=0)
    blocked_count: int = Field(..., ge=0)
    approval_required_count: int = Field(..., ge=0)
    threat_detection_count: int = Field(..., ge=0)


class AuditTrailIntegrityResponse(BaseModel):
    """Result of verifying the audit trail hash chain."""

    total_events: int = Field(..., ge=0)
    verified_events: int = Field(..., ge=0)
    tampered_events: int = Field(..., ge=0)
    broken_links: int = Field(..., ge=0)
    integrity_ok: bool = False
    first_broken_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Policy Intelligence API Schemas
# ---------------------------------------------------------------------------


class PolicyRegisterRequest(BaseModel):
    """Request to register a security policy."""

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    scope: str = Field(..., min_length=1)
    resource_pattern: str = Field(..., min_length=1)
    decision: str = Field(..., min_length=1)
    priority: int = Field(default=0)
    conditions: Dict[str, Any] = Field(default_factory=dict)
    is_active: bool = Field(default=True)

    @field_validator("organization_id", "name", "resource_pattern", "scope", "decision")
    @classmethod
    def _clean_str(cls, v: str) -> str:
        return v.strip()


class PolicyEvaluationRequest(BaseModel):
    """Request to evaluate security policies for an action."""

    model_config = {"extra": "forbid"}

    agent_id: str = Field(..., min_length=1)
    organization_id: str = Field(..., min_length=1)
    scope: str = Field(..., min_length=1)
    resource: str = Field(..., min_length=1)
    context: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("agent_id", "organization_id", "scope", "resource")
    @classmethod
    def _clean_str(cls, v: str) -> str:
        return v.strip()


class PolicyEvaluationResponse(BaseModel):
    """Result of evaluating security policies."""

    request_id: str
    agent_id: str
    organization_id: str
    scope: str
    resource: str
    decision: str
    reason: str
    matched_policies: List[str]
    evaluated_at: datetime
    is_allowed: bool = False
    is_blocked: bool = False


class PolicyConflictResponse(BaseModel):
    """Detected conflict between two policies."""

    conflict_id: str
    policy_a_id: str
    policy_b_id: str
    organization_id: str
    severity: str
    reason: str
    detected_at: datetime


class PolicyRecommendationResponse(BaseModel):
    """Advisory policy recommendation (never auto-applied)."""

    recommendation_id: str
    organization_id: str
    agent_id: Optional[str] = None
    action: str
    target_policy_id: Optional[str] = None
    reason: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    based_on: List[str]
    created_at: datetime


class PolicyRecommendationsRequest(BaseModel):
    """Request for advisory policy recommendations."""

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    agent_id: Optional[str] = Field(default=None)

    @field_validator("organization_id", "agent_id")
    @classmethod
    def _clean_optional_str(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        clean = v.strip()
        return clean if clean else None


__all__ = [
    # Trust
    "TrustScoreResponse",
    "TrustInitializeRequest",
    "TrustUpdateRequest",
    "TrustDegradeRequest",
    "TrustRecoverRequest",
    "TrustRevokeRequest",
    "TrustEvaluationResponse",
    "TrustHistoryResponse",
    "TrustThresholdResponse",
    # Behavioral
    "BehavioralEventRecordRequest",
    "BehavioralEventResponse",
    "BehavioralBaselineResponse",
    "BehavioralAnomalyResponse",
    "AnomalyDetectionResponse",
    # Risk
    "RiskFactorContributionResponse",
    "RiskAssessmentResponse",
    "RiskLevelResponse",
    # A2A
    "A2ASignRequest",
    "A2AEnvelopeResponse",
    "A2AVerifyRequest",
    "A2AVerifyResponse",
    "A2ACommunicationErrorResponse",
    # Runtime
    "ExecutionPolicyRequest",
    "ExecutionPolicyResponse",
    "ExecutionEvaluateRequest",
    "ExecutionEvaluateResponse",
    "ExecutionHistoryResponse",
    # Threat
    "ThreatDetectionResponse",
    "ThreatAnalysisResponse",
    # Forensics
    "ForensicQueryRequest",
    "SecurityEventTraceResponse",
    "SecuritySummaryResponse",
    "AuditTrailIntegrityResponse",
    # Policy
    "PolicyRegisterRequest",
    "PolicyEvaluationRequest",
    "PolicyEvaluationResponse",
    "PolicyConflictResponse",
    "PolicyRecommendationResponse",
    "PolicyRecommendationsRequest",
]
