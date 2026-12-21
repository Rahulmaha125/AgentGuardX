"""LangGraph StateGraph construction for AgentGuard workflow.

The graph stitches together the workflow node callables defined in
`workflows.nodes.WorkflowNodes`.  It respects the security-centric routing
requirements:

* Any node that sets ``workflow_status == "blocked"`` routes to the
  ``security_denial`` node and terminates.
* Normal flow is ``coordinator → transaction → risk``.
* After the risk node a low-risk assessment ends the workflow at the ``report``
  node; medium or high risk proceeds to ``investigation`` and then
  ``security_decision``.
* The ``security_decision`` node evaluates the final transaction security
  decision. If BLOCK or REQUIRE_APPROVAL, routes to ``security_denial``;
  otherwise continues to ``report``.
* The ``report`` node produces the final report and ends the workflow.
* The ``security_denial`` node handles blocked operations.

The function is deliberately lightweight – it only builds and returns a compiled
``StateGraph[AgentState]`` instance.  All security primitives (gateway, identity
verifier, delegation engine, etc.) are provided via the caller-supplied
``WorkflowSecurityContext``.
"""

from __future__ import annotations

from typing import Callable

# LangGraph imports – the library is part of the project dependencies.
# If the import path differs in the installed version, the test suite will
# surface the error.
from langgraph.graph import StateGraph, END

from agents.state import AgentState
from core.schemas import RiskLevel
from workflows.nodes import create_workflow_nodes, WorkflowSecurityContext


def build_workflow_graph(context: WorkflowSecurityContext) -> Callable[[AgentState], AgentState]:
    """Create and compile the LangGraph ``StateGraph`` for the AgentGuard workflow.

    Parameters
    ----------
    context:
        A fully-initialised ``WorkflowSecurityContext`` containing the security
        registries, policy engine, tool gateway and (optionally) an LLM.

    Returns
    -------
    Callable[[AgentState], AgentState]
        The compiled graph – calling it with an ``AgentState`` runs the entire
        multi-agent workflow and returns the final state.
    """

    # Instantiate the node container – each method matches the expected LangGraph
    # signature ``(state: AgentState) -> dict``.
    nodes = create_workflow_nodes(context)

    graph = StateGraph(AgentState)

    # Register node callables.
    graph.add_node("coordinator", nodes.coordinator_node)
    graph.add_node("transaction", nodes.transaction_node)
    graph.add_node("risk", nodes.risk_node)
    graph.add_node("investigation", nodes.investigation_node)
    graph.add_node("security_decision", nodes.security_decision_node)
    graph.add_node("report", nodes.report_node)
    graph.add_node("security_denial", nodes.security_denial_node)

    # Entry point for the workflow.
    graph.set_entry_point("coordinator")

    # ---------------------------------------------------------------------
    # Conditional routing helpers
    # ---------------------------------------------------------------------
    def _post_coordinator(state: AgentState) -> str:
        """After the coordinator either continue or abort.

        The coordinator sets ``workflow_status`` to ``"blocked"`` on any error.
        """
        return "security_denial" if state.get("workflow_status") == "blocked" else "transaction"

    def _post_transaction(state: AgentState) -> str:
        """After the transaction node – abort on block otherwise proceed to risk."""
        return "security_denial" if state.get("workflow_status") == "blocked" else "risk"

    def _post_risk(state: AgentState) -> str:
        """Routing after risk assessment.

        * If the workflow is already blocked, go to denial.
        * If no ``risk_assessment`` is present (should not happen), also deny.
        * LOW risk → security_decision, otherwise → investigation.
        """
        if state.get("workflow_status") == "blocked":
            return "security_denial"
        risk = state.get("risk_assessment")
        if risk is None:
            return "security_denial"
        return "security_decision" if risk.risk_level == RiskLevel.LOW else "investigation"

    def _post_investigation(state: AgentState) -> str:
        """After investigation, always go to security_decision."""
        if state.get("workflow_status") == "blocked":
            return "security_denial"
        return "security_decision"

    def _post_security_decision(state: AgentState) -> str:
        """Routing after security decision evaluation.

        * BLOCK or REQUIRE_APPROVAL → security_denial
        * ALLOW → report
        """
        if state.get("workflow_status") in ("blocked", "approval_required"):
            return "security_denial"
        return "report"

    # Conditional edges
    graph.add_conditional_edges("coordinator", _post_coordinator, ["transaction", "security_denial"])
    graph.add_conditional_edges("transaction", _post_transaction, ["risk", "security_denial"])
    graph.add_conditional_edges("risk", _post_risk, ["security_decision", "investigation", "security_denial"])
    graph.add_conditional_edges("investigation", _post_investigation, ["security_decision", "security_denial"])
    graph.add_conditional_edges("security_decision", _post_security_decision, ["report", "security_denial"])

    # Linear edges for the remaining deterministic flow.
    graph.add_edge("report", END)
    graph.add_edge("security_denial", END)

    # Compile the graph into an executable callable.
    return graph.compile()
