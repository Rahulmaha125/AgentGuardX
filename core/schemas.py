"""Pydantic v2 data schemas for AgentGuard.

These models represent the core business entities that will flow through the
workflow:

* **TransactionRecord** – the raw banking transaction to be investigated.
* **RiskAssessment** – the deterministic security engine's risk score for a
  transaction.
* **InvestigationFinding** – a finding produced during the analysis.
* **AgentOutput** – the final response emitted by the LangGraph agent.

All models include field‑level validation and clear documentation strings.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional, Any

from pydantic import BaseModel, Field, PositiveFloat, field_validator


class TransactionRecord(BaseModel):
    """A banking transaction that the security platform will analyse.

    Attributes
    ----------
    transaction_id: str
        Unique identifier for the transaction (e.g., UUID).
    amount: PositiveFloat
        Transaction monetary amount – must be greater than zero.
    currency: str
        Three‑letter ISO 4217 currency code (uppercase).
    timestamp: datetime
        Date and time when the transaction occurred (UTC).
    sender_account: str
        Identifier of the account sending the funds.
    receiver_account: str
        Identifier of the account receiving the funds.
    description: Optional[str]
        Free‑form description supplied by the originating system.
    """

    transaction_id: str = Field(..., description="Unique transaction identifier")
    amount: PositiveFloat = Field(..., description="Transaction amount (> 0)")
    currency: str = Field(..., description="ISO 4217 three‑letter currency code")
    timestamp: datetime = Field(..., description="Timestamp of the transaction (UTC)")
    sender_account: str = Field(..., description="Source account identifier")
    receiver_account: str = Field(..., description="Destination account identifier")
    description: Optional[str] = Field(
        None, description="Optional user‑provided description"
    )

    @field_validator("currency")
    @classmethod
    def currency_must_be_uppercase_three_letters(cls, v: str) -> str:
        if len(v) != 3 or not v.isalpha() or not v.isupper():
            raise ValueError("currency must be a three‑letter uppercase ISO code")
        return v

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, v: datetime) -> datetime:
        # Require timezone‑aware datetime and normalise to UTC.
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone‑aware")
        return v.astimezone(timezone.utc)


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RiskAssessment(BaseModel):
    """Result of the deterministic security engine for a transaction.

    Attributes
    ----------
    transaction_id: str
        Identifier of the transaction being assessed.
    risk_score: float
        Normalised risk score in the range ``0.0`` – ``1.0``.
    risk_level: RiskLevel
        Categorical risk classification derived from ``risk_score``.
    reasons: List[str]
        Human‑readable explanations for the evaluated risk.
    """

    transaction_id: str = Field(..., description="Transaction being assessed")
    risk_score: float = Field(
        ..., ge=0.0, le=1.0, description="Risk score between 0.0 and 1.0"
    )
    risk_level: RiskLevel = Field(..., description="Categorical risk level")
    reasons: List[str] = Field(
        default_factory=list, description="Explanations for the risk score"
    )

    # No redundant validator – field constraints enforce bounds.


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class InvestigationFinding(BaseModel):
    """A single finding produced during transaction investigation.

    Attributes
    ----------
    finding_id: str
        Unique identifier for the finding (non‑empty).
    transaction_id: str
        The transaction to which this finding relates (non‑empty).
    description: str
        Human‑readable explanation of the finding (non‑empty).
    severity: Severity
        How serious the finding is.
    timestamp: datetime
        When the finding was generated (timezone‑aware UTC).
    """

    finding_id: str = Field(..., description="Unique identifier for the finding")
    transaction_id: str = Field(..., description="Related transaction identifier")
    description: str = Field(..., description="Explanation of the finding")
    severity: Severity = Field(..., description="Severity level of the finding")
    timestamp: datetime = Field(..., description="When the finding was recorded")

    @field_validator("finding_id", "transaction_id", "description")
    @classmethod
    def non_empty_strings(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non‑empty string")
        return v

    @field_validator("timestamp")
    @classmethod
    def ensure_utc_timestamp(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone‑aware")
        return v.astimezone(timezone.utc)


class AgentStatus(str, Enum):
    SUCCESS = "success"
    ERROR = "error"
    PENDING = "pending"


class AgentOutput(BaseModel):
    """Standardised output produced by the LangGraph agent.

    Attributes
    ----------
    request_id: str
        Identifier linking the output back to the original request (non‑empty).
    status: AgentStatus
        High‑level status of the processing.
    message: str
        Human‑readable message summarising the result (non‑empty).
    data: Optional[Dict[str, Any]]
        Additional structured payload (e.g., the final report).
    """

    request_id: str = Field(..., description="Original request identifier")
    status: AgentStatus = Field(..., description="Processing status")
    message: str = Field(..., description="Human‑readable summary message")
    data: Optional[Dict[str, Any]] = Field(
        None, description="Optional additional payload"
    )

    @field_validator("request_id", "message")
    @classmethod
    def non_empty_strings(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non‑empty string")
        return v
