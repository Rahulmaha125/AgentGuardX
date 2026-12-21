"""Unit tests for AgentGuard deterministic business tools (Step 7.1).

Tests:
1. fetch_account_history (valid, unknown, empty account, input validation)
2. check_velocity (within threshold, count exceeded, amount exceeded, input validation)
3. calculate_risk_score (low, medium, high boundaries, keyword detection, history effect, validation)
4. query_sanctions_list (match, no-match, case-insensitivity, disclaimer presence, validation)
5. Determinism and data immutability.
"""

from datetime import datetime, timezone
import pytest

from core.schemas import RiskAssessment, RiskLevel, TransactionRecord
from workflows.tools import (
    calculate_risk_score,
    check_velocity,
    fetch_account_history,
    query_sanctions_list,
)


# ---------------------------------------------------------------------------
# 1. Tests for fetch_account_history
# ---------------------------------------------------------------------------

def test_fetch_account_history_valid_known_account():
    """Verify retrieval of historical transactions for a registered demo account."""
    res = fetch_account_history("ACC-1001")
    assert res["found"] is True
    assert res["account_id"] == "ACC-1001"
    assert res["total_count"] == 3
    assert len(res["transactions"]) == 3
    assert res["transactions"][0]["transaction_id"] == "tx-hist-101"
    assert "Successfully retrieved" in res["message"]


def test_fetch_account_history_unknown_account():
    """Verify clear non-error structured response for an unknown account."""
    res = fetch_account_history("ACC-UNKNOWN-999")
    assert res["found"] is False
    assert res["account_id"] == "ACC-UNKNOWN-999"
    assert res["total_count"] == 0
    assert res["transactions"] == []
    assert "not found" in res["message"].lower()


def test_fetch_account_history_empty_account():
    """Verify handling of account with zero transactions."""
    res = fetch_account_history("ACC-EMPTY")
    assert res["found"] is True
    assert res["total_count"] == 0
    assert res["transactions"] == []


def test_fetch_account_history_invalid_input():
    """Verify input validation rejecting empty, whitespace, or non-string inputs."""
    with pytest.raises(ValueError, match="non-empty string"):
        fetch_account_history("")

    with pytest.raises(ValueError, match="non-empty string"):
        fetch_account_history("   ")

    with pytest.raises(ValueError, match="non-empty string"):
        fetch_account_history(None)  # type: ignore

    with pytest.raises(ValueError, match="non-empty string"):
        fetch_account_history(12345)  # type: ignore


def test_fetch_account_history_mutation_isolation():
    """Verify that modifying the returned transactions list does not mutate internal dataset."""
    res1 = fetch_account_history("ACC-1001")
    res1["transactions"].clear()

    res2 = fetch_account_history("ACC-1001")
    assert len(res2["transactions"]) == 3


# ---------------------------------------------------------------------------
# 2. Tests for check_velocity
# ---------------------------------------------------------------------------

def test_check_velocity_within_threshold():
    """Verify normal velocity when count and amount are below limits."""
    txs = [
        {"amount": 100.0},
        {"amount": 200.0},
    ]
    res = check_velocity(txs, threshold_count=5, threshold_amount=1000.0)
    assert res["transaction_count"] == 2
    assert res["total_amount"] == 300.0
    assert res["average_amount"] == 150.0
    assert res["is_velocity_exceeded"] is False
    assert res["reasons"] == []


def test_check_velocity_count_exceeded():
    """Verify trigger when count reaches or exceeds count threshold."""
    txs = [{"amount": 50.0} for _ in range(6)]
    res = check_velocity(txs, threshold_count=5, threshold_amount=10000.0)
    assert res["transaction_count"] == 6
    assert res["is_velocity_exceeded"] is True
    assert any("velocity threshold" in r for r in res["reasons"])


def test_check_velocity_amount_exceeded():
    """Verify trigger when cumulative amount exceeds amount threshold."""
    txs = [
        {"amount": 4000.0},
        {"amount": 7000.0},
    ]
    res = check_velocity(txs, threshold_count=10, threshold_amount=10000.0)
    assert res["total_amount"] == 11000.0
    assert res["is_velocity_exceeded"] is True
    assert any("exceeded threshold" in r for r in res["reasons"])


def test_check_velocity_empty_list():
    """Verify velocity evaluation on empty transaction list."""
    res = check_velocity([], threshold_count=5, threshold_amount=1000.0)
    assert res["transaction_count"] == 0
    assert res["total_amount"] == 0.0
    assert res["average_amount"] == 0.0
    assert res["is_velocity_exceeded"] is False


def test_check_velocity_invalid_inputs():
    """Verify input validation for velocity thresholds and transaction entries."""
    # Invalid count threshold
    with pytest.raises(ValueError, match="threshold_count must be an integer >= 1"):
        check_velocity([], threshold_count=0)

    # Invalid amount threshold
    with pytest.raises(ValueError, match="threshold_amount must be a positive float"):
        check_velocity([], threshold_amount=-50.0)

    # Boolean threshold_amount rejected
    with pytest.raises(ValueError, match="threshold_amount cannot be a boolean"):
        check_velocity([], threshold_amount=True)  # type: ignore

    # Non-sequence transactions
    with pytest.raises(ValueError, match="transactions must be a sequence"):
        check_velocity("invalid_txs")  # type: ignore

    # Invalid transaction element
    with pytest.raises(ValueError, match="must be a mapping/dict"):
        check_velocity(["not_a_dict"])  # type: ignore

    # Negative amount in transaction
    with pytest.raises(ValueError, match="Invalid transaction amount"):
        check_velocity([{"amount": -50.0}])


# ---------------------------------------------------------------------------
# 3. Tests for calculate_risk_score
# ---------------------------------------------------------------------------

def test_calculate_risk_score_low_risk():
    """Verify low risk calculation for standard small transaction without flags."""
    tx = TransactionRecord(
        transaction_id="tx-low-1",
        amount=150.0,
        currency="USD",
        timestamp=datetime.now(timezone.utc),
        sender_account="ACC-1001",
        receiver_account="ACC-2001",
        description="Weekly groceries",
    )
    risk: RiskAssessment = calculate_risk_score(tx)
    assert risk.transaction_id == "tx-low-1"
    assert risk.risk_score < 0.35
    assert risk.risk_level == RiskLevel.LOW
    assert len(risk.reasons) >= 1


def test_calculate_risk_score_medium_risk():
    """Verify medium risk calculation for elevated amount ($15,000)."""
    tx = {
        "transaction_id": "tx-med-1",
        "amount": 15000.0,
        "currency": "USD",
        "description": "Standard business invoice payment",
    }
    risk: RiskAssessment = calculate_risk_score(tx)
    assert risk.transaction_id == "tx-med-1"
    assert 0.35 <= risk.risk_score < 0.70
    assert risk.risk_level == RiskLevel.MEDIUM
    assert any("Elevated transaction amount" in r for r in risk.reasons)


def test_calculate_risk_score_high_risk_keywords_and_amount():
    """Verify high risk calculation when high amount, suspicious keywords, and history combine."""
    tx = {
        "transaction_id": "tx-high-1",
        "amount": 65000.0,
        "currency": "USD",
        "description": "Urgent offshore crypto purchase",
    }
    history = [
        {"amount": 12000.0},
        {"amount": 15000.0},
        {"amount": 18000.0},
    ]
    risk: RiskAssessment = calculate_risk_score(tx, history=history)
    assert risk.transaction_id == "tx-high-1"
    assert risk.risk_score >= 0.70
    assert risk.risk_level == RiskLevel.HIGH
    assert any("Very high transaction amount" in r for r in risk.reasons)
    assert any("suspicious terms" in r for r in risk.reasons)
    assert any("High transaction frequency" in r for r in risk.reasons)


def test_calculate_risk_score_input_validation():
    """Verify validation on malformed or empty transaction inputs."""
    with pytest.raises(ValueError, match="must be a TransactionRecord instance or a dictionary"):
        calculate_risk_score("invalid_tx")  # type: ignore

    with pytest.raises(ValueError, match="non-empty 'transaction_id'"):
        calculate_risk_score({"amount": 100.0})

    with pytest.raises(ValueError, match="positive numeric 'amount'"):
        calculate_risk_score({"transaction_id": "tx-1", "amount": -10.0})

    with pytest.raises(ValueError, match="positive numeric 'amount'"):
        calculate_risk_score({"transaction_id": "tx-1", "amount": True})


# ---------------------------------------------------------------------------
# 4. Tests for query_sanctions_list
# ---------------------------------------------------------------------------

def test_query_sanctions_list_matched():
    """Verify detection of simulated sanction match (case-insensitive substring)."""
    res = query_sanctions_list("global shell")
    assert res["is_matched"] is True
    assert res["match_count"] >= 1
    assert res["matches"][0]["name"] == "Global Shell Corp"
    assert res["simulated"] is True
    assert "Simulated local dataset" in res["disclaimer"]


def test_query_sanctions_list_no_match():
    """Verify clean no-match response for legitimate party."""
    res = query_sanctions_list("Acme Legit Clean Corp")
    assert res["is_matched"] is False
    assert res["match_count"] == 0
    assert res["matches"] == []
    assert res["simulated"] is True


def test_query_sanctions_list_input_validation():
    """Verify input validation for sanctions queries."""
    with pytest.raises(ValueError, match="entity_name must be a non-empty string"):
        query_sanctions_list("")

    with pytest.raises(ValueError, match="entity_name must be a non-empty string"):
        query_sanctions_list("   ")

    with pytest.raises(ValueError, match="entity_name must be a non-empty string"):
        query_sanctions_list(None)  # type: ignore


# ---------------------------------------------------------------------------
# 5. Determinism test
# ---------------------------------------------------------------------------

def test_tools_are_deterministic():
    """Verify that multiple consecutive invocations with same parameters produce identical results."""
    tx = {"transaction_id": "tx-det", "amount": 8000.0, "description": "Consulting"}
    r1 = calculate_risk_score(tx)
    r2 = calculate_risk_score(tx)
    assert r1.risk_score == r2.risk_score
    assert r1.risk_level == r2.risk_level
    assert r1.reasons == r2.reasons

    s1 = query_sanctions_list("Blacklisted Holdings")
    s2 = query_sanctions_list("Blacklisted Holdings")
    assert s1 == s2
