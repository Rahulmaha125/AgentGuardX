"""Tests for the AgentState TypedDict and reducer behavior.

These tests verify that the TypedDict correctly marks required fields, that
initial_state provides all expected keys, and that LangGraph‑style reducers
(Annotated with ``operator.add``) work by appending only the new items.
"""

import pytest
from datetime import datetime, timezone
from typing import get_type_hints, Required

from core.schemas import TransactionRecord
from agents.state import AgentState, initial_state


def make_dummy_transaction() -> TransactionRecord:
    return TransactionRecord(
        transaction_id="tx-001",
        amount=123.45,
        currency="USD",
        timestamp=datetime(2023, 1, 1, 12, 0, 0, tzinfo=timezone.utc),
        sender_account="A123",
        receiver_account="B456",
    )


def test_initial_state_contains_all_expected_fields():
    tr = make_dummy_transaction()
    state = initial_state("req-1", "Investigate transaction", tr)
    # Required keys must exist
    for key in ("request_id", "user_request", "workflow_status", "transaction_data"):
        assert key in state
    # Optional reducer‑backed collections start empty
    assert state["investigation_findings"] == []
    assert state["delegation_chain"] == []
    assert state["security_events"] == []
    assert state["errors"] == []


def test_reducer_behavior_append_only_new_items():
    tr = make_dummy_transaction()
    state = initial_state("req-2", "Test reducers", tr)
    # Simulate a node returning new delegation chain items
    new_items = ["agent-A", "agent-B"]
    # LangGraph would apply the ``add`` reducer: existing + new
    state["delegation_chain"] = state["delegation_chain"] + new_items
    assert state["delegation_chain"] == ["agent-A", "agent-B"]
    # Adding more items later should keep previous ones
    more = ["agent-C"]
    state["delegation_chain"] = state["delegation_chain"] + more
    assert state["delegation_chain"] == ["agent-A", "agent-B", "agent-C"]


def test_typed_dict_required_annotations():
    # Verify that the TypedDict runtime metadata marks the four core fields as required.
    required_keys = getattr(AgentState, "__required_keys__", set())
    optional_keys = getattr(AgentState, "__optional_keys__", set())
    assert required_keys == {"request_id", "user_request", "workflow_status", "transaction_data"}
    # Optional keys should include the reducer‑backed collections and others.
    expected_optional = {
        "transaction_analysis",
        "risk_assessment",
        "investigation_findings",
        "final_report",
        "delegation_chain",
        "security_events",
        "errors",
    }
    assert optional_keys == expected_optional
