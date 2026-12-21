"""Tests for the updated Pydantic schemas.

These tests verify that the new validation rules work as intended, including
strict timezone handling and risk score bounds.
"""

import pytest
from datetime import datetime, timezone, timedelta
from core.schemas import (
    TransactionRecord,
    InvestigationFinding,
    AgentOutput,
    RiskAssessment,
    RiskLevel,
    Severity,
    AgentStatus,
)

# Helper datetimes
_naive_dt = datetime(2023, 1, 1, 12, 0, 0)
_aware_dt = datetime(2023, 1, 1, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))  # UTC+2

# ---------- TransactionRecord ----------

def test_transaction_record_valid():
    tr = TransactionRecord(
        transaction_id="tx-123",
        amount=100.0,
        currency="USD",
        timestamp=_aware_dt,
        sender_account="A1",
        receiver_account="B2",
        description="test",
    )
    assert tr.currency == "USD"
    # Timestamp should be normalised to UTC (14:00+02 -> 12:00 UTC)
    assert tr.timestamp.tzinfo == timezone.utc
    assert tr.timestamp.hour == 12

def test_transaction_record_invalid_currency():
    with pytest.raises(ValueError):
        TransactionRecord(
            transaction_id="tx-123",
            amount=10.0,
            currency="usd",  # not uppercase
            timestamp=_aware_dt,
            sender_account="A",
            receiver_account="B",
        )

def test_transaction_record_naive_timestamp_rejected():
    with pytest.raises(ValueError):
        TransactionRecord(
            transaction_id="tx-123",
            amount=10.0,
            currency="USD",
            timestamp=_naive_dt,
            sender_account="A",
            receiver_account="B",
        )

# ---------- InvestigationFinding ----------

def test_investigation_finding_valid():
    finding = InvestigationFinding(
        finding_id="f1",
        transaction_id="tx-123",
        description="Suspicious activity",
        severity=Severity.WARNING,
        timestamp=_aware_dt,
    )
    assert finding.timestamp.tzinfo == timezone.utc
    assert finding.timestamp.hour == 12

def test_investigation_finding_naive_timestamp_rejected():
    with pytest.raises(ValueError):
        InvestigationFinding(
            finding_id="f1",
            transaction_id="tx-123",
            description="desc",
            severity=Severity.INFO,
            timestamp=_naive_dt,
        )

@pytest.mark.parametrize(
    "field,value",
    [
        ("finding_id", ""),
        ("transaction_id", "   "),
        ("description", None),
    ],
)
def test_investigation_finding_non_empty_strings(field, value):
    kwargs = {
        "finding_id": "f1",
        "transaction_id": "tx-123",
        "description": "desc",
        "severity": Severity.INFO,
        "timestamp": _aware_dt,
    }
    kwargs[field] = value
    with pytest.raises(ValueError):
        InvestigationFinding(**kwargs)

# ---------- AgentOutput ----------

def test_agent_output_valid():
    out = AgentOutput(
        request_id="req-1",
        status=AgentStatus.SUCCESS,
        message="All good",
        data={"key": "value"},
    )
    assert out.request_id == "req-1"
    assert out.message == "All good"
    assert out.data == {"key": "value"}

@pytest.mark.parametrize(
    "field,value",
    [
        ("request_id", ""),
        ("message", "   "),
    ],
)
def test_agent_output_non_empty_strings(field, value):
    kwargs = {
        "request_id": "req-1",
        "status": AgentStatus.SUCCESS,
        "message": "msg",
    }
    kwargs[field] = value
    with pytest.raises(ValueError):
        AgentOutput(**kwargs)

# ---------- RiskAssessment ----------

def test_risk_assessment_score_bounds():
    # valid
    ra = RiskAssessment(
        transaction_id="tx-1",
        risk_score=0.0,
        risk_level=RiskLevel.LOW,
        reasons=["test"],
    )
    assert ra.risk_score == 0.0
    ra = RiskAssessment(
        transaction_id="tx-1",
        risk_score=1.0,
        risk_level=RiskLevel.HIGH,
        reasons=["test"],
    )
    assert ra.risk_score == 1.0
    # out of bounds low
    with pytest.raises(ValueError):
        RiskAssessment(
            transaction_id="tx-1",
            risk_score=-0.1,
            risk_level=RiskLevel.LOW,
            reasons=[],
        )
    # out of bounds high
    with pytest.raises(ValueError):
        RiskAssessment(
            transaction_id="tx-1",
            risk_score=1.5,
            risk_level=RiskLevel.HIGH,
            reasons=[],
        )
