"""Deterministic Business Tools for AgentGuard Multi-Agent Workflows.

This module provides deterministic, side-effect-free business logic tools:
1. ``fetch_account_history`` – Retrieves past transactions from a fixed local dataset.
2. ``check_velocity`` – Analyzes frequency and total volume against deterministic thresholds.
3. ``calculate_risk_score`` – Evaluates transaction factors into a structured RiskAssessment.
4. ``query_sanctions_list`` – Queries a synthetic local demo dataset for simulated matches.

SECURITY & ARCHITECTURE NOTE:
- These functions operate on local, fixed mock/demo data and NEVER connect to external
  banking networks or real sanctions databases.
- Functions are pure business logic; authorization is intentionally NOT performed inside
  these functions. In the workflow, every invocation is intercepted and authorized by
  ``ToolExecutionGateway``.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from core.schemas import RiskAssessment, RiskLevel, TransactionRecord


# ---------------------------------------------------------------------------
# Fixed Local Demo Datasets (Immutable)
# ---------------------------------------------------------------------------
# All records are SYNTHETIC DEMO DATA for AgentGuard demonstration purposes only.
# Never represent these as actual customer or bank records.

DEMO_ACCOUNT_HISTORY: Mapping[str, Sequence[Dict[str, Any]]] = {
    # ACC-1001: Normal transactions - Low risk, ALLOW
    "ACC-1001": (
        {
            "transaction_id": "tx-hist-101",
            "amount": 250.0,
            "currency": "USD",
            "timestamp": "2026-11-20T10:00:00Z",
            "sender_account": "ACC-1001",
            "receiver_account": "ACC-2001",
            "description": "Office supplies",
            "transaction_type": "ACH",
            "source_location": "New York, US",
            "destination_location": "New York, US",
            "device_info": "Corporate laptop - known device",
        },
        {
            "transaction_id": "tx-hist-102",
            "amount": 1200.0,
            "currency": "USD",
            "timestamp": "2026-11-21T14:30:00Z",
            "sender_account": "ACC-1001",
            "receiver_account": "ACC-2002",
            "description": "Consulting invoice",
            "transaction_type": "WIRE",
            "source_location": "New York, US",
            "destination_location": "Chicago, US",
            "device_info": "Corporate laptop - known device",
        },
        {
            "transaction_id": "tx-hist-103",
            "amount": 450.0,
            "currency": "USD",
            "timestamp": "2026-11-22T09:15:00Z",
            "sender_account": "ACC-1001",
            "receiver_account": "ACC-2003",
            "description": "Cloud hosting renewal",
            "transaction_type": "ACH",
            "source_location": "New York, US",
            "destination_location": "San Francisco, US",
            "device_info": "Corporate laptop - known device",
        },
    ),
    # ACC-1002: High-velocity offshore crypto transfers - High risk, BLOCK where policy requires
    "ACC-1002": (
        {
            "transaction_id": "tx-hist-201",
            "amount": 15000.0,
            "currency": "USD",
            "timestamp": "2026-11-23T08:00:00Z",
            "sender_account": "ACC-1002",
            "receiver_account": "ACC-9999",
            "description": "Urgent offshore crypto exchange transfer",
            "transaction_type": "CRYPTO",
            "source_location": "Cayman Islands",
            "destination_location": "Offshore Exchange",
            "device_info": "VPN - unknown device",
        },
        {
            "transaction_id": "tx-hist-202",
            "amount": 18000.0,
            "currency": "USD",
            "timestamp": "2026-11-23T08:45:00Z",
            "sender_account": "ACC-1002",
            "receiver_account": "ACC-9999",
            "description": "High velocity transfer 2",
            "transaction_type": "CRYPTO",
            "source_location": "Cayman Islands",
            "destination_location": "Offshore Exchange",
            "device_info": "VPN - unknown device",
        },
        {
            "transaction_id": "tx-hist-203",
            "amount": 22000.0,
            "currency": "USD",
            "timestamp": "2026-11-23T09:30:00Z",
            "sender_account": "ACC-1002",
            "receiver_account": "ACC-9999",
            "description": "High velocity transfer 3",
            "transaction_type": "CRYPTO",
            "source_location": "Cayman Islands",
            "destination_location": "Offshore Exchange",
            "device_info": "VPN - unknown device",
        },
    ),
    # ACC-1003: Potential sanctions/entity match - Investigation and policy-based decision
    "ACC-1003": (
        {
            "transaction_id": "tx-hist-301",
            "amount": 5000.0,
            "currency": "USD",
            "timestamp": "2026-11-15T11:00:00Z",
            "sender_account": "ACC-1003",
            "receiver_account": "Global Shell Corp",
            "description": "Payment to vendor",
            "transaction_type": "WIRE",
            "source_location": "London, UK",
            "destination_location": "Mockland",
            "device_info": "Corporate workstation - known device",
        },
        {
            "transaction_id": "tx-hist-302",
            "amount": 3200.0,
            "currency": "USD",
            "timestamp": "2026-11-18T15:30:00Z",
            "sender_account": "ACC-1003",
            "receiver_account": "ACC-4001",
            "description": "Regular supplier payment",
            "transaction_type": "ACH",
            "source_location": "London, UK",
            "destination_location": "Berlin, DE",
            "device_info": "Corporate workstation - known device",
        },
    ),
    # ACC-1004: Repeated small transactions / structuring pattern - Suspicious pattern detection
    "ACC-1004": (
        {
            "transaction_id": "tx-hist-401",
            "amount": 9900.0,
            "currency": "USD",
            "timestamp": "2026-11-20T09:00:00Z",
            "sender_account": "ACC-1004",
            "receiver_account": "ACC-5001",
            "description": "Invoice payment 1",
            "transaction_type": "ACH",
            "source_location": "Miami, US",
            "destination_location": "Miami, US",
            "device_info": "Mobile app - known device",
        },
        {
            "transaction_id": "tx-hist-402",
            "amount": 9950.0,
            "currency": "USD",
            "timestamp": "2026-11-20T11:30:00Z",
            "sender_account": "ACC-1004",
            "receiver_account": "ACC-5002",
            "description": "Invoice payment 2",
            "transaction_type": "ACH",
            "source_location": "Miami, US",
            "destination_location": "Miami, US",
            "device_info": "Mobile app - known device",
        },
        {
            "transaction_id": "tx-hist-403",
            "amount": 9800.0,
            "currency": "USD",
            "timestamp": "2026-11-20T14:00:00Z",
            "sender_account": "ACC-1004",
            "receiver_account": "ACC-5003",
            "description": "Invoice payment 3",
            "transaction_type": "ACH",
            "source_location": "Miami, US",
            "destination_location": "Miami, US",
            "device_info": "Mobile app - known device",
        },
        {
            "transaction_id": "tx-hist-404",
            "amount": 9920.0,
            "currency": "USD",
            "timestamp": "2026-11-20T16:45:00Z",
            "sender_account": "ACC-1004",
            "receiver_account": "ACC-5004",
            "description": "Invoice payment 4",
            "transaction_type": "ACH",
            "source_location": "Miami, US",
            "destination_location": "Miami, US",
            "device_info": "Mobile app - known device",
        },
    ),
    # ACC-1005: New device and unusual location - Risk evaluation
    "ACC-1005": (
        {
            "transaction_id": "tx-hist-501",
            "amount": 3500.0,
            "currency": "USD",
            "timestamp": "2026-11-10T10:00:00Z",
            "sender_account": "ACC-1005",
            "receiver_account": "ACC-6001",
            "description": "Regular payment",
            "transaction_type": "WIRE",
            "source_location": "Los Angeles, US",
            "destination_location": "Seattle, US",
            "device_info": "Corporate laptop - known device",
        },
        {
            "transaction_id": "tx-hist-502",
            "amount": 2800.0,
            "currency": "USD",
            "timestamp": "2026-11-12T14:00:00Z",
            "sender_account": "ACC-1005",
            "receiver_account": "ACC-6002",
            "description": "Vendor payment",
            "transaction_type": "ACH",
            "source_location": "Los Angeles, US",
            "destination_location": "Denver, US",
            "device_info": "Corporate laptop - known device",
        },
    ),
    # ACC-1006: Medium-risk transaction - REQUIRE_APPROVAL where policy requires
    "ACC-1006": (
        {
            "transaction_id": "tx-hist-601",
            "amount": 25000.0,
            "currency": "USD",
            "timestamp": "2026-11-05T09:00:00Z",
            "sender_account": "ACC-1006",
            "receiver_account": "ACC-7001",
            "description": "Large equipment purchase",
            "transaction_type": "WIRE",
            "source_location": "Chicago, US",
            "destination_location": "Houston, US",
            "device_info": "Corporate workstation - known device",
        },
        {
            "transaction_id": "tx-hist-602",
            "amount": 18000.0,
            "currency": "USD",
            "timestamp": "2026-11-10T11:00:00Z",
            "sender_account": "ACC-1006",
            "receiver_account": "ACC-7002",
            "description": "Software licensing",
            "transaction_type": "ACH",
            "source_location": "Chicago, US",
            "destination_location": "Austin, US",
            "device_info": "Corporate workstation - known device",
        },
    ),
    # ACC-1007: Missing or unavailable transaction history - Safe missing-data handling
    "ACC-1007": (),
    # ACC-1008: Large but legitimate business transaction - Context-aware risk evaluation
    "ACC-1008": (
        {
            "transaction_id": "tx-hist-801",
            "amount": 50000.0,
            "currency": "USD",
            "timestamp": "2026-11-01T10:00:00Z",
            "sender_account": "ACC-1008",
            "receiver_account": "ACC-8001",
            "description": "Quarterly vendor settlement",
            "transaction_type": "WIRE",
            "source_location": "New York, US",
            "destination_location": "Boston, US",
            "device_info": "Corporate workstation - known device",
        },
        {
            "transaction_id": "tx-hist-802",
            "amount": 45000.0,
            "currency": "USD",
            "timestamp": "2026-11-15T10:00:00Z",
            "sender_account": "ACC-1008",
            "receiver_account": "ACC-8002",
            "description": "Payroll funding",
            "transaction_type": "ACH",
            "source_location": "New York, US",
            "destination_location": "New York, US",
            "device_info": "Corporate workstation - known device",
        },
        {
            "transaction_id": "tx-hist-803",
            "amount": 55000.0,
            "currency": "USD",
            "timestamp": "2026-11-25T10:00:00Z",
            "sender_account": "ACC-1008",
            "receiver_account": "ACC-8003",
            "description": "Tax payment",
            "transaction_type": "WIRE",
            "source_location": "New York, US",
            "destination_location": "Washington DC, US",
            "device_info": "Corporate workstation - known device",
        },
    ),
    # ACC-EMPTY: Empty account for testing missing history handling
    "ACC-EMPTY": (),
}

DEMO_SANCTIONS_LIST: Sequence[Dict[str, str]] = (
    {
        "entity_id": "SANCTION-001",
        "name": "Global Shell Corp",
        "country": "Mockland",
        "category": "Money Laundering Simulation",
    },
    {
        "entity_id": "SANCTION-002",
        "name": "Blacklisted Holdings Ltd",
        "country": "Fakeville",
        "category": "Proliferation Finance Simulation",
    },
    {
        "entity_id": "SANCTION-003",
        "name": "Shadow Logistics",
        "country": "Nonexistia",
        "category": "Embargo Violation Simulation",
    },
    {
        "entity_id": "SANCTION-004",
        "name": "John Malicious Doe",
        "country": "Testland",
        "category": "Simulated Fraud Actor",
    },
    {
        "entity_id": "SANCTION-005",
        "name": "Dark Web Exchange",
        "country": "Shadowland",
        "category": "Illicit Finance Simulation",
    },
    {
        "entity_id": "SANCTION-006",
        "name": "Phantom Finance LLC",
        "country": "Voidland",
        "category": "Terrorism Financing Simulation",
    },
)


# ---------------------------------------------------------------------------
# 1. Tool: fetch_account_history
# ---------------------------------------------------------------------------

def fetch_account_history(account_id: str) -> Dict[str, Any]:
    """Retrieve historical transaction records for a given account from local demo data.

    Parameters
    ----------
    account_id : str
        Unique identifier of the account to query. Must be a non-empty string.

    Returns
    -------
    Dict[str, Any]
        Structured dictionary containing:
        - ``account_id``: Queried account identifier.
        - ``found``: Boolean indicating whether account exists in demo dataset.
        - ``total_count``: Integer count of retrieved transactions.
        - ``transactions``: List of transaction dictionaries (deep copies).
        - ``message``: Explanation of retrieval status.

    Raises
    ------
    ValueError
        If account_id is empty, whitespace-only, or not a string.
    """
    if not isinstance(account_id, str) or not account_id.strip():
        raise ValueError("account_id must be a non-empty string")

    clean_account_id = account_id.strip()

    if clean_account_id not in DEMO_ACCOUNT_HISTORY:
        return {
            "account_id": clean_account_id,
            "found": False,
            "total_count": 0,
            "transactions": [],
            "message": f"Account '{clean_account_id}' not found in demo database.",
        }

    records = [dict(tx) for tx in DEMO_ACCOUNT_HISTORY[clean_account_id]]
    return {
        "account_id": clean_account_id,
        "found": True,
        "total_count": len(records),
        "transactions": records,
        "message": f"Successfully retrieved {len(records)} historical transactions for account '{clean_account_id}'.",
    }


# ---------------------------------------------------------------------------
# 2. Tool: check_velocity
# ---------------------------------------------------------------------------

def check_velocity(
    transactions: Sequence[Dict[str, Any]],
    threshold_count: int = 5,
    threshold_amount: float = 10000.0,
) -> Dict[str, Any]:
    """Analyze transaction history to detect rapid velocity or excessive transaction volume.

    Parameters
    ----------
    transactions : Sequence[Dict[str, Any]]
        List or tuple of transaction dictionaries to evaluate.
    threshold_count : int, default=5
        Number of transactions considered unusually frequent. Must be >= 1.
    threshold_amount : float, default=10000.0
        Cumulative monetary amount considered unusually high. Must be > 0.

    Returns
    -------
    Dict[str, Any]
        Structured dictionary containing:
        - ``transaction_count``: Total number of evaluated transactions.
        - ``total_amount``: Sum of transaction amounts.
        - ``average_amount``: Average transaction amount (0.0 if empty).
        - ``is_velocity_exceeded``: True if count or amount exceeds threshold.
        - ``threshold_count``: Applied count threshold.
        - ``threshold_amount``: Applied amount threshold.
        - ``reasons``: List of trigger reasons if velocity thresholds were exceeded.

    Raises
    ------
    ValueError
        If thresholds are invalid (negative or zero where forbidden).
    """
    if not isinstance(threshold_count, int) or threshold_count < 1:
        raise ValueError("threshold_count must be an integer >= 1")
    if not isinstance(threshold_amount, (int, float)) or threshold_amount <= 0:
        raise ValueError("threshold_amount must be a positive float")
    if isinstance(threshold_amount, bool):
        raise ValueError("threshold_amount cannot be a boolean")

    if not isinstance(transactions, (list, tuple)):
        raise ValueError("transactions must be a sequence of dictionaries")

    count = len(transactions)
    total_amount = 0.0
    for i, tx in enumerate(transactions):
        if not isinstance(tx, Mapping):
            raise ValueError(f"Transaction at index {i} must be a mapping/dict")
        amt = tx.get("amount", 0.0)
        if not isinstance(amt, (int, float)) or isinstance(amt, bool) or amt < 0:
            raise ValueError(f"Invalid transaction amount at index {i}: {amt}")
        total_amount += float(amt)

    avg_amount = round(total_amount / count, 2) if count > 0 else 0.0
    reasons: List[str] = []

    if count >= threshold_count:
        reasons.append(
            f"Transaction count ({count}) reached or exceeded velocity threshold ({threshold_count})"
        )
    if total_amount >= threshold_amount:
        reasons.append(
            f"Cumulative transaction amount (${total_amount:,.2f}) exceeded threshold (${threshold_amount:,.2f})"
        )

    is_exceeded = len(reasons) > 0

    return {
        "transaction_count": count,
        "total_amount": round(total_amount, 2),
        "average_amount": avg_amount,
        "is_velocity_exceeded": is_exceeded,
        "threshold_count": threshold_count,
        "threshold_amount": float(threshold_amount),
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# 3. Tool: calculate_risk_score
# ---------------------------------------------------------------------------

SUSPICIOUS_KEYWORDS = {
    "crypto",
    "offshore",
    "sanction",
    "shell",
    "urgent",
    "unregistered",
    "darknet",
    "bearer",
}

# Known legitimate high-value transaction patterns (reduces risk)
LEGITIMATE_PATTERNS = {
    "quarterly vendor settlement",
    "payroll funding",
    "tax payment",
    "large equipment purchase",
    "software licensing",
    "consulting invoice",
    "cloud hosting renewal",
    "office supplies",
    "regular supplier payment",
    "regular payment",
    "vendor payment",
    "invoice payment",
    "weekly groceries",
    "groceries",
    "standard business",
    "business invoice",
}


def calculate_risk_score(
    transaction: Union[TransactionRecord, Dict[str, Any]],
    history: Optional[Sequence[Dict[str, Any]]] = None,
) -> RiskAssessment:
    """Calculate a deterministic, explainable risk score for a banking transaction.

    Evaluation Rules:
    1. Base risk: 0.10.
    2. High amount:
       - amount >= $50,000 adds +0.50 (reduced to +0.20 if legitimate pattern)
       - amount >= $10,000 (and < $50,000) adds +0.30 (reduced to +0.10 if legitimate pattern)
       - amount >= $5,000 (and < $10,000) adds +0.15
    3. Suspicious keywords in description:
       - Matches in description add +0.35 per rule.
    4. Velocity in recent history:
       - >= 3 historical transactions in history add +0.20.
       - Historical cumulative amount >= $30,000 adds +0.25.
    5. Structuring pattern detection:
       - >= 4 transactions in same day just under $10,000 adds +0.40.
    6. Missing account history:
       - No history adds +0.25 (safe conservative assumption).
    7. Legitimate business pattern recognition:
       - Description matches known legitimate patterns reduces score by 0.15 (min 0.05).
    8. Categorical RiskLevel Mapping:
       - score >= 0.70 -> RiskLevel.HIGH
       - score >= 0.35 -> RiskLevel.MEDIUM
       - score < 0.35 -> RiskLevel.LOW

    Parameters
    ----------
    transaction : Union[TransactionRecord, Dict[str, Any]]
        The transaction under evaluation.
    history : Optional[Sequence[Dict[str, Any]]]
        Optional historical transactions related to the sender/receiver.

    Returns
    -------
    RiskAssessment
        Structured Pydantic model with transaction_id, risk_score (0.0 - 1.0),
        risk_level, and explanations.

    Raises
    ------
    ValueError
        If transaction data is missing required fields or has invalid values.
    """
    if isinstance(transaction, TransactionRecord):
        tx_id = transaction.transaction_id
        amount = float(transaction.amount)
        desc = transaction.description or ""
    elif isinstance(transaction, Mapping):
        tx_id = str(transaction.get("transaction_id", "")).strip()
        if not tx_id:
            raise ValueError("transaction must contain a non-empty 'transaction_id'")
        raw_amt = transaction.get("amount")
        if raw_amt is None or not isinstance(raw_amt, (int, float)) or isinstance(raw_amt, bool) or raw_amt <= 0:
            raise ValueError("transaction must contain a positive numeric 'amount'")
        amount = float(raw_amt)
        desc = str(transaction.get("description", "")) if transaction.get("description") is not None else ""
    else:
        raise ValueError("transaction must be a TransactionRecord instance or a dictionary")

    score = 0.10
    reasons: List[str] = ["Baseline transaction evaluation"]

    # Rule 1: Amount threshold checks
    if amount >= 50000.0:
        score += 0.60
        reasons.append(f"Very high transaction amount (${amount:,.2f} >= $50,000.00)")
    elif amount >= 10000.0:
        score += 0.30
        reasons.append(f"Elevated transaction amount (${amount:,.2f} >= $10,000.00)")
    elif amount >= 5000.0:
        score += 0.15
        reasons.append(f"Moderate transaction amount (${amount:,.2f} >= $5,000.00)")

    # Rule 2: Suspicious keywords
    desc_lower = desc.lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in desc_lower]
    if matched_keywords:
        score += 0.35
        reasons.append(f"Description contains suspicious terms: {', '.join(sorted(matched_keywords))}")

    # Rule 3: Velocity history analysis
    if history:
        hist_count = len(history)
        hist_total = sum(float(h.get("amount", 0.0)) for h in history if isinstance(h, Mapping))
        if hist_count >= 3:
            score += 0.20
            reasons.append(f"High transaction frequency ({hist_count} recent transfers)")
        if hist_total >= 30000.0:
            score += 0.25
            reasons.append(f"Substantial cumulative historical volume (${hist_total:,.2f})")
    else:
        # Rule 6: Missing account history - conservative risk increase
        score += 0.25
        reasons.append("No transaction history available (conservative risk assumption)")

    # Rule 4: Structuring pattern detection
    # Check for multiple transactions just under $10,000 in same day
    if history:
        # Group by date
        from collections import defaultdict
        daily_totals = defaultdict(list)
        for h in history:
            if not isinstance(h, Mapping):
                continue
            ts = h.get("timestamp", "")
            if ts:
                try:
                    date_key = ts.split("T")[0]  # YYYY-MM-DD
                except Exception:
                    date_key = "unknown"
                amt = float(h.get("amount", 0.0))
                daily_totals[date_key].append(amt)

        for date_key, amounts in daily_totals.items():
            under_10k = [a for a in amounts if a < 10000.0 and a >= 9500.0]
            if len(under_10k) >= 4:
                score += 0.40
                reasons.append(f"Structuring pattern detected: {len(under_10k)} transactions just under $10,000 on {date_key}")
                break  # Only add once

    # Rule 7: Legitimate business pattern recognition
    # Reduce risk for known legitimate transaction types
    matched_legit = [p for p in LEGITIMATE_PATTERNS if p in desc_lower]
    if matched_legit:
        score = max(0.05, score - 0.15)
        reasons.append(f"Legitimate business pattern recognized: {matched_legit[0]}")

    # Clamp score to [0.0, 1.0]
    final_score = min(max(round(score, 2), 0.0), 1.0)

    # Categorical classification
    if final_score >= 0.70:
        level = RiskLevel.HIGH
    elif final_score >= 0.35:
        level = RiskLevel.MEDIUM
    else:
        level = RiskLevel.LOW

    return RiskAssessment(
        transaction_id=tx_id,
        risk_score=final_score,
        risk_level=level,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# 4. Tool: query_sanctions_list
# ---------------------------------------------------------------------------

def query_sanctions_list(entity_name: str) -> Dict[str, Any]:
    """Query a synthetic local demo sanctions list for exact or partial name matches.

    DISCLAIMER:
    This tool accesses a simulated, synthetic local dataset solely for demonstration
    and test purposes. It does not contact any government or regulatory body.

    Parameters
    ----------
    entity_name : str
        Name of the individual or entity to search. Must be a non-empty string.

    Returns
    -------
    Dict[str, Any]
        Structured dictionary containing:
        - ``query``: Queried entity name.
        - ``is_matched``: Boolean True if any simulated entry matches.
        - ``match_count``: Number of matching simulated records.
        - ``matches``: List of matching records.
        - ``simulated``: True (always labeled as simulated).
        - ``disclaimer``: Explanatory note stating this is simulated demo data.

    Raises
    ------
    ValueError
        If entity_name is empty, whitespace-only, or not a string.
    """
    if not isinstance(entity_name, str) or not entity_name.strip():
        raise ValueError("entity_name must be a non-empty string")

    clean_query = entity_name.strip()
    query_lower = clean_query.lower()

    matches: List[Dict[str, str]] = []
    for entry in DEMO_SANCTIONS_LIST:
        entry_name_lower = entry["name"].lower()
        # Match if substring in either direction
        if query_lower in entry_name_lower or entry_name_lower in query_lower:
            matches.append(dict(entry))

    is_matched = len(matches) > 0

    return {
        "query": clean_query,
        "is_matched": is_matched,
        "match_count": len(matches),
        "matches": matches,
        "simulated": True,
        "disclaimer": "Simulated local dataset for demo and testing purposes only. Not a real sanctions database.",
    }
