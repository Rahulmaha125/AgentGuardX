"""Pydantic v2 request and response schemas for the External Agent Integration API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from external_integration.models import ExternalAgentView, ExternalConnectionStatus


class ExternalOrganizationCreateRequest(BaseModel):
    """Payload to register an external organization boundary."""

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)

    @field_validator("organization_id", "name")
    @classmethod
    def _clean_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


class ExternalOrganizationResponse(BaseModel):
    """Safe view of a registered external organization."""

    organization_id: str
    name: str
    active: bool
    created_at: datetime


class ExternalAgentRegisterRequest(BaseModel):
    """Payload to register an external agent identity (status starts REGISTERED).

    Plaintext credentials are hashed immediately server-side and never returned.
    """

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    role: str = Field(default="external_agent", min_length=1)
    allowed_tools: List[str] = Field(default_factory=list)
    credential: str = Field(..., min_length=8)

    @field_validator("organization_id", "agent_id", "name", "role", "credential")
    @classmethod
    def _clean_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


class ExternalConnectRequest(BaseModel):
    """Handshake payload to authenticate and activate a registered external agent."""

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)

    @field_validator("organization_id", "agent_id")
    @classmethod
    def _clean_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


class ExternalRevokeRequest(BaseModel):
    """Payload to revoke/disconnect an external agent integration."""

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)

    @field_validator("organization_id", "agent_id")
    @classmethod
    def _clean_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


class ExternalAgentRotateCredentialRequest(BaseModel):
    """Admin-authenticated request to replace an external agent credential."""

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    credential: str = Field(..., min_length=8)

    @field_validator("organization_id", "agent_id", "credential")
    @classmethod
    def _clean_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


class ExternalExecuteRequest(BaseModel):
    """Structured tool execution request submitted by an external organization agent.

    Client-supplied code, callables, or self-declared permissions are prohibited.
    """

    model_config = {"extra": "forbid"}

    organization_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    tool_name: str = Field(..., min_length=1)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    context: Dict[str, Any] = Field(default_factory=dict)
    delegated_from_agent_id: Optional[str] = Field(default=None)
    request_id: Optional[str] = Field(default=None, min_length=1)
    timestamp: Optional[datetime] = Field(default=None)
    nonce: Optional[str] = Field(default=None, min_length=1)

    @field_validator("organization_id", "agent_id", "tool_name")
    @classmethod
    def _clean_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()


class ExternalExecuteResponse(BaseModel):
    """Structured execution response returned to an authorized external caller."""

    request_id: str
    organization_id: str
    agent_id: str
    tool_name: str
    decision: str
    status: str
    result: Dict[str, Any]
    delegation_id: Optional[str] = None


class ExternalBlockedResponse(BaseModel):
    """Safe security denial response for blocked/unauthenticated external requests."""

    request_id: str
    organization_id: Optional[str] = None
    agent_id: Optional[str] = None
    tool_name: Optional[str] = None
    decision: str
    status: str
    approval_required: bool = False
    detail: str


class ExternalAdapterInfoResponse(BaseModel):
    """Read-only descriptor for a registered server-side external tool adapter."""

    tool_name: str
    description: str
    input_schema: Dict[str, Any]
    allowed_organizations: Optional[List[str]] = None
    execution_status: str = "registered"


class ExternalOrganizationSummary(BaseModel):
    """Safe organization summary without secret material."""

    organization_id: str
    name: str
    active: bool
    created_at: datetime
    total_agents: int
    active_agents: int


class AuditMetricsSummary(BaseModel):
    """Deterministic audit metrics derived strictly from persisted AuditEvent rows."""

    total_events: int
    allowed_count: int
    blocked_count: int
    approval_required_count: int
    error_count: int
    security_alerts_count: int
    success_rate: Optional[float] = Field(
        default=None,
        description="Percentage of ALLOW decisions out of (ALLOW + BLOCK + REQUIRE_APPROVAL), or None when 0 decision events",
    )


class AuditEventsPageResponse(BaseModel):
    """Paginated, filtered read-only response from SQLiteAuditRepository."""

    total_count: int
    limit: int
    offset: int
    metrics: AuditMetricsSummary
    events: List[Dict[str, Any]]


class EcosystemOverviewResponse(BaseModel):
    """Backend ecosystem state prepared for Step 12 dynamic Dashboard switching.

    Internal and external ecosystems are strictly separated and never merged.
    """

    active_ecosystem: str
    default_ecosystem: str = "internal"
    organization_id: Optional[str] = None
    connected: bool
    agents: List[Dict[str, Any]]
    connected_organizations: List[Dict[str, Any]]
    recent_audit_events: List[Dict[str, Any]]


__all__ = [
    "AuditEventsPageResponse",
    "AuditMetricsSummary",
    "EcosystemOverviewResponse",
    "ExternalAdapterInfoResponse",
    "ExternalAgentRegisterRequest",
    "ExternalAgentRotateCredentialRequest",
    "ExternalAgentView",
    "ExternalBlockedResponse",
    "ExternalConnectRequest",
    "ExternalConnectionStatus",
    "ExternalExecuteRequest",
    "ExternalExecuteResponse",
    "ExternalOrganizationCreateRequest",
    "ExternalOrganizationResponse",
    "ExternalOrganizationSummary",
    "ExternalRevokeRequest",
]
