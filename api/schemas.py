"""Pydantic v2 request and response schemas for the AgentGuard Core API."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field, field_validator

from core.schemas import InvestigationFinding, RiskAssessment, TransactionRecord


class HealthResponse(BaseModel):
    """Minimal safe health check payload."""

    status: str = Field(default="ok", description="API health status")
    service: str = Field(default="agentguard-api", description="Service identifier")


class WorkflowRunRequest(BaseModel):
    """Validated request body for executing the AgentGuard workflow."""

    model_config = {"extra": "forbid"}

    user_request: str = Field(
        ...,
        min_length=1,
        description="Compliance or security analysis request from the caller",
    )
    transaction_data: TransactionRecord = Field(
        ...,
        description="Transaction record validated by core.schemas.TransactionRecord",
    )

    @field_validator("user_request")
    @classmethod
    def _validate_user_request(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("user_request must be a non-empty string")
        return value.strip()


class WorkflowRunResponse(BaseModel):
    """Safe workflow execution response returned to API clients."""

    request_id: str = Field(..., description="Unique server-generated UUID request ID")
    workflow_status: str = Field(..., description="Final workflow execution status")
    final_report: Optional[str] = Field(None, description="Synthesized workflow report")
    risk_assessment: Optional[RiskAssessment] = Field(
        None, description="Deterministic risk assessment output, if produced"
    )
    investigation_findings: List[InvestigationFinding] = Field(
        default_factory=list, description="Structured findings from investigation"
    )
    delegation_chain: List[str] = Field(
        default_factory=list, description="Ordered list of participating agents"
    )
    approval_required: bool = Field(
        default=False,
        description="Whether execution halted awaiting human approval",
    )
    errors: List[str] = Field(
        default_factory=list, description="Non-sensitive operational messages"
    )
    synthetic_demo: bool = Field(
        default=True,
        description="Indicates this workflow used synthetic demo data and simulated tools.",
    )


class WorkflowBlockedResponse(BaseModel):
    """Safe authorization denial response returned when security controls block execution."""

    request_id: str = Field(..., description="Unique server-generated UUID request ID")
    workflow_status: str = Field(..., description="blocked or approval_required")
    approval_required: bool = Field(
        default=False,
        description="True when a REQUIRE_APPROVAL policy halted execution",
    )
    detail: str = Field(..., description="Safe explanation of authorization denial")
    final_report: Optional[str] = Field(
        None, description="Denial summary emitted by the security denial node"
    )


class ErrorResponse(BaseModel):
    """Safe generic error response without stack traces or secrets."""

    request_id: Optional[str] = Field(
        None, description="Unique request ID associated with the failure, if assigned"
    )
    status: str = Field(..., description="Error classification")
    detail: str = Field(..., description="Safe client-facing error message")
