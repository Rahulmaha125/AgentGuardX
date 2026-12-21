"""AgentGuard shared state representation for LangGraph workflows.

The state is a ``TypedDict`` so that LangGraph can treat it as a mutable
mapping while still providing static type information. Only the fields that
are required for the initial banking‑transaction demonstration are made
mandatory; everything else is optional and can be added throughout the
workflow.
"""

from typing import List, TypedDict, Optional, Dict, Any, Annotated, Required
from operator import add

from core.schemas import (
    TransactionRecord,
    RiskAssessment,
    InvestigationFinding,
)


class AgentState(TypedDict, total=False):
    """TypedDict describing the shared mutable state for an agent workflow.

    Required keys (must be present at the start of the workflow):
        * ``request_id`` – unique identifier for the incoming request.
        * ``user_request`` – raw user query or description.
        * ``workflow_status`` – high‑level status such as ``\"pending\"`` or ``\"complete\"``.
        * ``transaction_data`` – the :class:`~core.schemas.TransactionRecord` being examined.

    Optional keys (populated later):
        * ``transaction_analysis`` – arbitrary dict with intermediate analysis results.
        * ``risk_assessment`` – :class:`~core.schemas.RiskAssessment` produced by the security engine.
        * ``investigation_findings`` – list of :class:`~core.schemas.InvestigationFinding` objects.
        * ``final_report`` – plain‑text report produced once the workflow finishes.
        * ``delegation_chain`` – list of agent identifiers that have handled the request.
        * ``security_events`` – list of dicts describing logged security‑related events.
        * ``errors`` – list of error messages captured during processing.

    Reducer‑backed fields (agents should return only the new items to be
    appended; LangGraph will apply the ``add`` reducer to merge them into the
    existing list):
        * ``investigation_findings``
        * ``delegation_chain``
        * ``security_events``
        * ``errors``
    """

    # Required fields – use ``Required`` so static type‑checkers know they must exist.
    request_id: Required[str]
    user_request: Required[str]
    workflow_status: Required[str]
    transaction_data: Required[TransactionRecord]

    # Optional fields (populated later)
    transaction_analysis: Optional[Dict[str, Any]]
    risk_assessment: Optional[RiskAssessment]
    investigation_findings: Annotated[List[InvestigationFinding], add]
    final_report: Optional[str]
    delegation_chain: Annotated[List[str], add]
    security_events: Annotated[List[Dict[str, Any]], add]
    errors: Annotated[List[str], add]


def initial_state(
    request_id: str,
    user_request: str,
    transaction_data: TransactionRecord,
) -> AgentState:
    """Create a minimal ``AgentState`` containing only required fields.

    ``workflow_status`` starts as ``\"pending\"`` and the mutable collections are
    initialised as empty lists so that reducers can safely ``append``.
    """
    return {
        "request_id": request_id,
        "user_request": user_request,
        "workflow_status": "pending",
        "transaction_data": transaction_data,
        "transaction_analysis": None,
        "risk_assessment": None,
        "investigation_findings": [],
        "final_report": None,
        "delegation_chain": [],
        "security_events": [],
        "errors": [],
    }
