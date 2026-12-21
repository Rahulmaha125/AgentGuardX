"""Unit tests for AgentGuard structured prompt templates (Step 7.2).

Tests:
1. All 5 agent prompts exist with distinct roles and responsibilities.
2. Core security guardrails (untrusted data, no self-authorization, no credentials) are present in every prompt.
3. Formatter functions accept valid inputs and produce populated prompt strings.
4. No embedded secrets, API keys, or live passwords in prompt definitions.
"""

from datetime import datetime, timezone
import pytest

from core.schemas import (
    InvestigationFinding,
    RiskAssessment,
    RiskLevel,
    Severity,
    TransactionRecord,
)
from workflows.prompts import (
    AGENT_PROMPTS,
    BASE_SECURITY_GUARDRAILS,
    COORDINATOR_SYSTEM_PROMPT,
    INVESTIGATION_SYSTEM_PROMPT,
    REPORT_SYSTEM_PROMPT,
    RISK_SYSTEM_PROMPT,
    TRANSACTION_SYSTEM_PROMPT,
    format_coordinator_prompt,
    format_investigation_prompt,
    format_report_prompt,
    format_risk_prompt,
    format_transaction_prompt,
)


@pytest.fixture
def sample_transaction():
    return TransactionRecord(
        transaction_id="tx-prompt-1",
        amount=12500.0,
        currency="USD",
        timestamp=datetime.now(timezone.utc),
        sender_account="ACC-1001",
        receiver_account="ACC-2001",
        description="Invoice payment for software services",
    )


@pytest.fixture
def sample_risk_assessment():
    return RiskAssessment(
        transaction_id="tx-prompt-1",
        risk_score=0.45,
        risk_level=RiskLevel.MEDIUM,
        reasons=["Elevated transaction amount"],
    )


# ---------------------------------------------------------------------------
# 1. Prompt Existence and Separation
# ---------------------------------------------------------------------------

def test_all_five_prompts_exist():
    """Verify that all five distinct prompts are defined and registered."""
    assert len(AGENT_PROMPTS) == 5
    for key in ("coordinator", "transaction", "risk", "investigation", "report"):
        assert key in AGENT_PROMPTS
        assert len(AGENT_PROMPTS[key]) > 100


def test_prompts_are_distinct():
    """Verify each agent has its own specialized role description."""
    prompts = [
        COORDINATOR_SYSTEM_PROMPT,
        TRANSACTION_SYSTEM_PROMPT,
        RISK_SYSTEM_PROMPT,
        INVESTIGATION_SYSTEM_PROMPT,
        REPORT_SYSTEM_PROMPT,
    ]
    # Ensure all prompt strings are unique
    assert len(set(prompts)) == 5

    # Check key role responsibilities
    assert "Coordinator Agent" in COORDINATOR_SYSTEM_PROMPT
    assert "Transaction Agent" in TRANSACTION_SYSTEM_PROMPT
    assert "Risk Agent" in RISK_SYSTEM_PROMPT
    assert "Investigation Agent" in INVESTIGATION_SYSTEM_PROMPT
    assert "Report Agent" in REPORT_SYSTEM_PROMPT


# ---------------------------------------------------------------------------
# 2. Security Guardrails Inclusion
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "prompt_text",
    [
        COORDINATOR_SYSTEM_PROMPT,
        TRANSACTION_SYSTEM_PROMPT,
        RISK_SYSTEM_PROMPT,
        INVESTIGATION_SYSTEM_PROMPT,
        REPORT_SYSTEM_PROMPT,
    ],
)
def test_security_guardrails_present_in_all_prompts(prompt_text):
    """Verify every prompt incorporates the required security restrictions."""
    # 1. Untrusted data
    assert "UNTRUSTED DATA" in prompt_text
    # 2. No self-authorization
    assert "NO SELF-AUTHORIZATION" in prompt_text
    # 3. Gateway mention
    assert "ToolExecutionGateway" in prompt_text
    # 4. Credential protection
    assert "CREDENTIAL PROTECTION" in prompt_text
    # 5. Evidence grounding
    assert "EVIDENCE GROUNDING" in prompt_text


def test_no_secrets_in_prompts():
    """Verify that no actual API keys, secrets, or fake credentials are hardcoded."""
    for key, text in AGENT_PROMPTS.items():
        assert "gsk_" not in text
        assert "secret_key" not in text.lower()
        assert "bearer " not in text.lower()


# ---------------------------------------------------------------------------
# 3. Formatter Functions Tests
# ---------------------------------------------------------------------------

def test_format_coordinator_prompt(sample_transaction):
    """Verify coordinator prompt formatter creates populated string."""
    res = format_coordinator_prompt(
        request_id="req-coord-1",
        user_request="Investigate transaction for potential fraud",
        transaction_data=sample_transaction,
    )
    assert "req-coord-1" in res
    assert "tx-prompt-1" in res
    assert "Invoice payment" in res


def test_format_transaction_prompt(sample_transaction):
    """Verify transaction prompt formatter incorporates transaction and history."""
    history = {"total_count": 2, "transactions": [{"amount": 500}]}
    velocity = {"is_velocity_exceeded": False}
    res = format_transaction_prompt(sample_transaction, account_history=history, velocity_analysis=velocity)
    assert "tx-prompt-1" in res
    assert "500" in res


def test_format_risk_prompt(sample_transaction, sample_risk_assessment):
    """Verify risk prompt formatter incorporates risk score and reasons."""
    res = format_risk_prompt(sample_transaction, sample_risk_assessment)
    assert "tx-prompt-1" in res
    assert "0.45" in res
    assert "medium" in res.lower()
    assert "Elevated transaction amount" in res


def test_format_investigation_prompt(sample_transaction, sample_risk_assessment):
    """Verify investigation prompt formatter incorporates simulated sanctions."""
    sanctions = {"is_matched": True, "matches": [{"name": "Global Shell Corp"}]}
    res = format_investigation_prompt(sample_transaction, sample_risk_assessment, sanctions_result=sanctions)
    assert "Global Shell Corp" in res
    assert "tx-prompt-1" in res


def test_format_report_prompt(sample_transaction, sample_risk_assessment):
    """Verify report prompt formatter incorporates all accumulated evidence."""
    finding = InvestigationFinding(
        finding_id="f-1",
        transaction_id="tx-prompt-1",
        description="High velocity observed",
        severity=Severity.WARNING,
        timestamp=datetime.now(timezone.utc),
    )
    events = [{"event": "gateway_evaluated", "status": "allowed"}]
    chain = ["coordinator-agent", "transaction-agent"]

    res = format_report_prompt(
        transaction_data=sample_transaction,
        risk_assessment=sample_risk_assessment,
        investigation_findings=[finding],
        security_events=events,
        delegation_chain=chain,
    )
    assert "tx-prompt-1" in res
    assert "High velocity observed" in res
    assert "gateway_evaluated" in res
    assert "coordinator-agent" in res
