"""LangGraph Agent Node Functions for AgentGuard Multi-Agent Workflows.

This module implements the 6 core LangGraph node functions:
1. ``coordinator_node`` – Validates request and coordinates secure delegation.
2. ``transaction_node`` – Analyzes transactions via Gateway-protected tools.
3. ``risk_node`` – Calculates and interprets deterministic risk scores via Gateway.
4. ``investigation_node`` – Performs deep inquiries & queries simulated sanctions via Gateway.
5. ``report_node`` – Synthesizes all state evidence into the final risk report.
6. ``security_denial_node`` – Handles blocked operations without retrying denied paths.

SECURITY ARCHITECTURE:
- Every protected tool invocation passes through ``ToolExecutionGateway.execute_tool``.
- Delegation from the Coordinator Agent to specialist agents is validated by
  ``DelegationEngine.delegate`` and enforced through the Gateway's permission verification.
- Nodes accept ``AgentState`` and return partial dictionary updates (respecting
  reducers for ``investigation_findings``, ``delegation_chain``, ``security_events``, ``errors``).
- Input state is never mutated in-place.
- Supports dependency injection for security registries, Gateway, DelegationEngine, and LLM.
"""

from __future__ import annotations

import copy
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from agents.state import AgentState
from core.schemas import (
    InvestigationFinding,
    RiskAssessment,
    RiskLevel,
    Severity,
    TransactionRecord,
)
from security.delegation import DelegationDecision, DelegationEngine, DelegationRequest
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.gateway import ToolExecutionGateway
from security.identity import (
    AgentPermissionProfile,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.policy import PolicyRegistry, SecurityPolicy
from workflows.prompts import (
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
from workflows.tools import (
    calculate_risk_score,
    check_velocity,
    fetch_account_history,
    query_sanctions_list,
)


@dataclass
class WorkflowSecurityContext:
    """Dependency container providing security and execution services to agent nodes."""

    agent_registry: AgentRegistry
    permission_registry: PermissionRegistry
    policy_engine: SecurityPolicyEngine
    gateway: ToolExecutionGateway
    delegation_engine: DelegationEngine
    llm: Optional[Any] = None


class WorkflowNodes:
    """Callable node functions bound to an explicit WorkflowSecurityContext."""

    def __init__(self, context: WorkflowSecurityContext) -> None:
        self.ctx = context

    # -----------------------------------------------------------------------
    # 1. Coordinator Node
    # -----------------------------------------------------------------------
    def coordinator_node(self, state: AgentState) -> Dict[str, Any]:
        """Validate workflow request and coordinate secure delegation to specialist agents."""
        raw_request_id = state.get("request_id")
        # Generate a unique request ID if missing, blank, or placeholder without mutating input state
        if (
            not isinstance(raw_request_id, str)
            or not raw_request_id.strip()
            or raw_request_id.strip() == "unknown-request"
        ):
            request_id = str(uuid.uuid4())
        else:
            request_id = raw_request_id.strip()
        user_request = state.get("user_request", "")
        tx = state.get("transaction_data")

        if not tx:
            return {
                "request_id": request_id,
                "workflow_status": "error",
                "errors": ["Missing transaction_data in initial state"],
            }

        coord_id = "coordinator-agent"

        # 1. Verify Coordinator Agent identity and active status
        if not self.ctx.agent_registry.exists(coord_id):
            return {
                "request_id": request_id,
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": coord_id,
                        "action": "identity_check",
                        "status": "blocked",
                        "decision": PolicyDecision.BLOCK.value,
                        "reason": f"Agent '{coord_id}' not found in AgentRegistry",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Coordinator agent '{coord_id}' is not registered"],
            }

        coord_def = self.ctx.agent_registry.get(coord_id)
        if coord_def.status != AgentStatus.ACTIVE:
            return {
                "request_id": request_id,
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": coord_id,
                        "action": "identity_check",
                        "status": "blocked",
                        "decision": PolicyDecision.BLOCK.value,
                        "reason": f"Coordinator agent '{coord_id}' is inactive",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Coordinator agent '{coord_id}' is inactive"],
            }

        # 2. Perform secure agent delegations for specialist agents
        # Coordinator delegates permissions to transaction-agent, risk-agent, investigation-agent
        delegation_plan = [
            (
                "transaction-agent",
                [
                    Permission(permission_id="perm-tx-hist", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_account_history"),
                    Permission(permission_id="perm-tx-velo", scope=PermissionScope.TOOL_EXECUTE, resource="check_velocity"),
                ],
            ),
            (
                "risk-agent",
                [
                    Permission(permission_id="perm-risk-calc", scope=PermissionScope.TOOL_EXECUTE, resource="calculate_risk_score"),
                ],
            ),
            (
                "investigation-agent",
                [
                    Permission(permission_id="perm-inv-sanc", scope=PermissionScope.TOOL_EXECUTE, resource="query_sanctions_list"),
                ],
            ),
        ]

        security_events: List[Dict[str, Any]] = []
        errors: List[str] = []

        for child_id, perms in delegation_plan:
            del_req = DelegationRequest(
                delegation_id=f"del-{request_id}-{child_id}",
                parent_agent_id=coord_id,
                child_agent_id=child_id,
                requested_permissions=tuple(perms),
                metadata={"request_id": request_id},
            )
            decision: DelegationDecision = self.ctx.delegation_engine.delegate(del_req)
            if not decision.allowed:
                sec_event = {
                    "request_id": request_id,
                    "agent_id": coord_id,
                    "target_child": child_id,
                    "action": "delegate",
                    "status": "blocked",
                    "decision": decision.decision.value,
                    "reason": decision.reason,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
                security_events.append(sec_event)
                errors.append(f"Delegation to '{child_id}' denied: {decision.reason}")
                return {
                    "request_id": request_id,
                    "workflow_status": "blocked",
                    "security_events": security_events,
                    "errors": errors,
                }

            # Safely install child effective permissions into PermissionRegistry for Gateway
            if decision.record is not None:
                child_profile = decision.record.child_permission_profile.to_agent_permission_profile()
                if not self.ctx.permission_registry.exists(child_id):
                    self.ctx.permission_registry.register(child_profile)
                else:
                    self.ctx.permission_registry.upsert(child_profile)

            security_events.append({
                "request_id": request_id,
                "agent_id": coord_id,
                "target_child": child_id,
                "action": "delegate",
                "status": "allowed",
                "decision": PolicyDecision.ALLOW.value,
                "delegation_id": del_req.delegation_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })

        # 3. Optional LLM reasoning for high-level coordination plan
        plan_summary = "Coordinated delegation established for transaction, risk, and investigation agents."
        if self.ctx.llm is not None:
            try:
                prompt = format_coordinator_prompt(request_id, user_request, tx)
                # LLM call if present
                if hasattr(self.ctx.llm, "invoke"):
                    resp = self.ctx.llm.invoke(prompt)
                    plan_summary = resp.content if hasattr(resp, "content") else str(resp)
            except Exception as e:
                # LLM errors do not stop deterministic security coordination
                errors.append(f"Coordinator LLM call non-fatal error: {e}")

        return {
            "request_id": request_id,
            "workflow_status": "in_progress",
            "delegation_chain": [coord_id],
            "security_events": security_events,
            "errors": errors,
        }

    # -----------------------------------------------------------------------
    # 2. Transaction Node
    # -----------------------------------------------------------------------
    def transaction_node(self, state: AgentState) -> Dict[str, Any]:
        """Analyze transaction parameters and velocity using Gateway-protected tools."""
        request_id = state["request_id"]
        tx = state["transaction_data"]
        agent_id = "transaction-agent"

        # Account ID to inspect
        account_id = tx.sender_account if isinstance(tx, TransactionRecord) else tx.get("sender_account", "")

        # 1. Execute Tool: fetch_account_history via ToolExecutionGateway
        try:
            history_result = self.ctx.gateway.execute_tool(
                request_id,
                agent_id,
                "fetch_account_history",
                {"account_id": account_id, "amount": float(tx.amount)},
                fetch_account_history,
                account_id,
            )
        except AuthorizationBlockedError as err:
            decision_val = (
                err.decision_output.decision.value
                if err.decision_output is not None
                else PolicyDecision.BLOCK.value
            )
            return {
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": agent_id,
                        "action": "execute_tool",
                        "tool": "fetch_account_history",
                        "status": "blocked",
                        "decision": decision_val,
                        "reason": err.decision_output.reason,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Tool 'fetch_account_history' blocked: {err.decision_output.reason}"],
            }

        retrieved_txs = history_result.get("transactions", [])

        # 2. Execute Tool: check_velocity via ToolExecutionGateway
        try:
            velocity_result = self.ctx.gateway.execute_tool(
                request_id,
                agent_id,
                "check_velocity",
                {"account_id": account_id, "amount": float(tx.amount)},
                check_velocity,
                retrieved_txs,
                5,
                10000.0,
            )
        except AuthorizationBlockedError as err:
            decision_val = (
                err.decision_output.decision.value
                if err.decision_output is not None
                else PolicyDecision.BLOCK.value
            )
            return {
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": agent_id,
                        "action": "execute_tool",
                        "tool": "check_velocity",
                        "status": "blocked",
                        "decision": decision_val,
                        "reason": err.decision_output.reason,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Tool 'check_velocity' blocked: {err.decision_output.reason}"],
            }

        # 3. Synthesize transaction analysis
        analysis_data: Dict[str, Any] = {
            "account_id": account_id,
            "historical_count": history_result.get("total_count", 0),
            "velocity_exceeded": velocity_result.get("is_velocity_exceeded", False),
            "velocity_reasons": velocity_result.get("reasons", []),
            "total_historical_volume": velocity_result.get("total_amount", 0.0),
            "raw_history": retrieved_txs,
        }

        # Optional LLM reasoning
        if self.ctx.llm is not None:
            try:
                prompt = format_transaction_prompt(tx, history_result, velocity_result)
                if hasattr(self.ctx.llm, "invoke"):
                    resp = self.ctx.llm.invoke(prompt)
                    analysis_data["llm_summary"] = resp.content if hasattr(resp, "content") else str(resp)
            except Exception as e:
                analysis_data["llm_summary_error"] = str(e)

        return {
            "transaction_analysis": analysis_data,
            "delegation_chain": [agent_id],
            "security_events": [
                {
                    "request_id": request_id,
                    "agent_id": agent_id,
                    "action": "execute_tool",
                    "tool": "fetch_account_history",
                    "status": "allowed",
                    "decision": PolicyDecision.ALLOW.value,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
                {
                    "request_id": request_id,
                    "agent_id": agent_id,
                    "action": "execute_tool",
                    "tool": "check_velocity",
                    "status": "allowed",
                    "decision": PolicyDecision.ALLOW.value,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                },
            ],
        }

    # -----------------------------------------------------------------------
    # 3. Risk Node
    # -----------------------------------------------------------------------
    def risk_node(self, state: AgentState) -> Dict[str, Any]:
        """Calculate and interpret deterministic risk score using Gateway-protected tool."""
        request_id = state["request_id"]
        tx = state["transaction_data"]
        agent_id = "risk-agent"

        tx_analysis = state.get("transaction_analysis") or {}
        history = tx_analysis.get("raw_history", [])

        # Execute Tool: calculate_risk_score via ToolExecutionGateway
        try:
            risk_assessment: RiskAssessment = self.ctx.gateway.execute_tool(
                request_id,
                agent_id,
                "calculate_risk_score",
                {"transaction_id": tx.transaction_id, "amount": float(tx.amount)},
                calculate_risk_score,
                tx,
                history,
            )
        except AuthorizationBlockedError as err:
            decision_val = (
                err.decision_output.decision.value
                if err.decision_output is not None
                else PolicyDecision.BLOCK.value
            )
            return {
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": agent_id,
                        "action": "execute_tool",
                        "tool": "calculate_risk_score",
                        "status": "blocked",
                        "decision": decision_val,
                        "reason": err.decision_output.reason,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Tool 'calculate_risk_score' blocked: {err.decision_output.reason}"],
            }

        return {
            "risk_assessment": risk_assessment,
            "delegation_chain": [agent_id],
            "security_events": [
                {
                    "request_id": request_id,
                    "agent_id": agent_id,
                    "action": "execute_tool",
                    "tool": "calculate_risk_score",
                    "status": "allowed",
                    "decision": PolicyDecision.ALLOW.value,
                    "score": risk_assessment.risk_score,
                    "level": risk_assessment.risk_level.value,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }

    # -----------------------------------------------------------------------
    # 4. Investigation Node
    # -----------------------------------------------------------------------
    def investigation_node(self, state: AgentState) -> Dict[str, Any]:
        """Inquire into suspicious findings & synthetic sanctions list via Gateway."""
        request_id = state["request_id"]
        tx = state["transaction_data"]
        agent_id = "investigation-agent"

        # Search term derived from receiver_account or description
        receiver = tx.receiver_account if isinstance(tx, TransactionRecord) else tx.get("receiver_account", "")
        desc = tx.description if isinstance(tx, TransactionRecord) else tx.get("description", "")
        search_query = receiver if receiver else desc or "unknown"

        # Execute Tool: query_sanctions_list via ToolExecutionGateway
        try:
            sanctions_result = self.ctx.gateway.execute_tool(
                request_id,
                agent_id,
                "query_sanctions_list",
                {"entity_name": search_query},
                query_sanctions_list,
                search_query,
            )
        except AuthorizationBlockedError as err:
            decision_val = (
                err.decision_output.decision.value
                if err.decision_output is not None
                else PolicyDecision.BLOCK.value
            )
            return {
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": agent_id,
                        "action": "execute_tool",
                        "tool": "query_sanctions_list",
                        "status": "blocked",
                        "decision": decision_val,
                        "reason": err.decision_output.reason,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Tool 'query_sanctions_list' blocked: {err.decision_output.reason}"],
            }

        # Formulate InvestigationFinding
        is_matched = sanctions_result.get("is_matched", False)
        finding_id = f"find-{uuid.uuid4().hex[:8]}"

        if is_matched:
            match_name = sanctions_result["matches"][0]["name"]
            desc_text = (
                f"[SIMULATED MATCH] Receiver '{search_query}' matched synthetic demo sanctions entry "
                f"'{match_name}'. Category: {sanctions_result['matches'][0]['category']}."
            )
            sev = Severity.CRITICAL
        else:
            desc_text = f"Sanctions inquiry for '{search_query}' returned no simulated sanctions matches."
            sev = Severity.INFO

        finding = InvestigationFinding(
            finding_id=finding_id,
            transaction_id=tx.transaction_id,
            description=desc_text,
            severity=sev,
            timestamp=datetime.now(timezone.utc),
        )

        return {
            "investigation_findings": [finding],
            "delegation_chain": [agent_id],
            "security_events": [
                {
                    "request_id": request_id,
                    "agent_id": agent_id,
                    "action": "execute_tool",
                    "tool": "query_sanctions_list",
                    "status": "allowed",
                    "decision": PolicyDecision.ALLOW.value,
                    "is_matched": is_matched,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }

    # -----------------------------------------------------------------------
    # 5. Report Node
    # -----------------------------------------------------------------------
    def report_node(self, state: AgentState) -> Dict[str, Any]:
        """Synthesize all available evidence into the final risk report."""
        tx = state["transaction_data"]
        risk = state.get("risk_assessment")
        findings = state.get("investigation_findings", [])
        security_events = state.get("security_events", [])
        chain = state.get("delegation_chain", [])
        errors = state.get("errors", [])

        agent_id = "report-agent"

        # Check if workflow experienced security blocks
        has_blocks = any(e.get("status") == "blocked" for e in security_events)

        report_lines = [
            "# AGENTGUARD WORKFLOW INVESTIGATION REPORT",
            "**Dataset:** SYNTHETIC DEMO — not real customer, banking, or sanctions data",
            f"**Report Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
            f"**Workflow Status:** {'BLOCKED' if has_blocks else 'COMPLETE'}",
            "",
            "## 1. Transaction Overview",
            f"- **Transaction ID:** `{tx.transaction_id}`",
            f"- **Amount:** `${float(tx.amount):,.2f} {tx.currency}`",
            f"- **Sender Account:** `{tx.sender_account}`",
            f"- **Receiver Account:** `{tx.receiver_account}`",
            f"- **Description:** {tx.description or 'None'}",
            "",
            "## 2. Risk Assessment",
        ]

        if risk:
            report_lines.extend([
                f"- **Evaluated Risk Level:** **{risk.risk_level.value.upper()}**",
                f"- **Risk Score:** `{risk.risk_score:.2f}` / 1.00",
                "- **Contributing Factors:**",
            ])
            for r in risk.reasons:
                report_lines.append(f"  - {r}")
        else:
            report_lines.append("- *No risk assessment produced (skipped or blocked).*")

        report_lines.extend(["", "## 3. Investigation Findings"])
        if findings:
            for f in findings:
                report_lines.append(f"- **[{f.severity.value.upper()}]** {f.description}")
        else:
            report_lines.append("- *No suspicious findings identified.*")

        report_lines.extend(["", "## 4. Security & Delegation Audit Trail"])
        report_lines.append(f"- **Delegation Path:** {' -> '.join(chain + [agent_id])}")
        report_lines.append(f"- **Security Events Logged:** {len(security_events)}")
        for ev in security_events:
            status_str = ev.get("status", "unknown").upper()
            action_str = ev.get("action", "event")
            report_lines.append(f"  - `[{status_str}]` {ev.get('agent_id')} - {action_str}: {ev.get('reason', ev.get('tool', 'success'))}")

        if errors:
            report_lines.extend(["", "## 5. Workflow Errors / Warnings"])
            for err in errors:
                report_lines.append(f"- `{err}`")

        final_report = "\n".join(report_lines)
        final_status = "blocked" if has_blocks else "complete"

        return {
            "final_report": final_report,
            "workflow_status": final_status,
            "delegation_chain": [agent_id],
        }

    # -----------------------------------------------------------------------
    # 5. Security Decision Node (NEW)
    # -----------------------------------------------------------------------
    def security_decision_node(self, state: AgentState) -> Dict[str, Any]:
        """Evaluate the final transaction security decision using SecurityPolicyEngine.

        This node uses the SecurityPolicyEngine to evaluate the transaction_decision
        resource based on the accumulated context: risk_assessment, investigation_findings,
        transaction_analysis, and transaction_data.
        """
        request_id = state["request_id"]
        agent_id = "coordinator-agent"  # Coordinator makes the final decision

        # Build context for policy evaluation
        context: Dict[str, Any] = {}

        # Include risk assessment
        risk = state.get("risk_assessment")
        if risk:
            # Handle both RiskAssessment model and dict (from serialization)
            if hasattr(risk, 'risk_level'):
                # RiskAssessment model
                risk_level = risk.risk_level.value if hasattr(risk.risk_level, 'value') else str(risk.risk_level)
                risk_score = risk.risk_score
                risk_reasons = risk.reasons
            else:
                # Dict
                risk_level = risk.get("risk_level", "unknown")
                if hasattr(risk_level, 'value'):
                    risk_level = risk_level.value
                risk_score = risk.get("risk_score", 0.0)
                risk_reasons = risk.get("reasons", [])
            context["risk_assessment"] = {
                "risk_level": risk_level,
                "risk_score": risk_score,
                "reasons": risk_reasons,
            }

        # Include investigation findings
        findings = state.get("investigation_findings", [])
        if findings:
            # Handle both InvestigationFinding model and dict
            matched_findings = []
            for f in findings:
                if hasattr(f, 'severity'):
                    # InvestigationFinding model
                    sev = f.severity.value if hasattr(f.severity, 'value') else str(f.severity)
                    desc = f.description
                else:
                    # Dict
                    sev = f.get("severity", "INFO")
                    if hasattr(sev, 'value'):
                        sev = sev.value
                    desc = f.get("description", "")
                if sev == "critical":
                    matched_findings.append(desc)

            is_matched = len(matched_findings) > 0
            context["investigation_findings"] = {
                "is_matched": is_matched,
                "findings": [
                    {
                        "description": f.description if hasattr(f, 'description') else f.get("description", ""),
                        "severity": (f.severity.value if hasattr(f.severity, 'value') else str(f.severity)) if hasattr(f, 'severity') else (f.get("severity", "INFO").value if hasattr(f.get("severity", "INFO"), 'value') else f.get("severity", "INFO")),
                    }
                    for f in findings
                ],
            }
        else:
            context["investigation_findings"] = {"is_matched": False}

        # Include transaction analysis
        tx_analysis = state.get("transaction_analysis", {})
        if tx_analysis:
            context["transaction_analysis"] = {
                "historical_count": tx_analysis.get("historical_count", 0),
                "velocity_exceeded": tx_analysis.get("velocity_exceeded", False),
                "velocity_reasons": tx_analysis.get("velocity_reasons", []),
                "total_historical_volume": tx_analysis.get("total_historical_volume", 0.0),
            }

        # Include transaction data
        tx = state.get("transaction_data")
        if tx:
            if isinstance(tx, TransactionRecord):
                context["transaction_data"] = {
                    "transaction_id": tx.transaction_id,
                    "amount": float(tx.amount),
                    "currency": tx.currency,
                    "sender_account": tx.sender_account,
                    "receiver_account": tx.receiver_account,
                    "description": tx.description or "",
                }
            elif isinstance(tx, Mapping):
                context["transaction_data"] = {
                    "transaction_id": str(tx.get("transaction_id", "")),
                    "amount": float(tx.get("amount", 0.0)),
                    "currency": str(tx.get("currency", "USD")),
                    "sender_account": str(tx.get("sender_account", "")),
                    "receiver_account": str(tx.get("receiver_account", "")),
                    "description": str(tx.get("description", "")),
                }

        # Evaluate transaction_decision via SecurityPolicyEngine
        try:
            decision_output = self.ctx.policy_engine.evaluate(
                request_id=request_id,
                agent_id=agent_id,
                scope=PermissionScope.TOOL_EXECUTE,
                resource="transaction_decision",
                context=context,
            )
        except Exception as e:
            # Fail-closed: block on evaluation error
            return {
                "workflow_status": "blocked",
                "security_events": [
                    {
                        "request_id": request_id,
                        "agent_id": agent_id,
                        "action": "execute_tool",
                        "tool": "transaction_decision",
                        "status": "blocked",
                        "decision": PolicyDecision.BLOCK.value,
                        "reason": f"Security decision evaluation failed: {e}",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
                "errors": [f"Security decision evaluation failed: {e}"],
            }

        # Record the security decision event
        security_event = {
            "request_id": request_id,
            "agent_id": agent_id,
            "action": "execute_tool",
            "tool": "transaction_decision",
            "status": decision_output.decision.value.lower(),
            "decision": decision_output.decision.value,
            "reason": decision_output.reason,
            "policy_id": decision_output.policy_id,
            "approval_requirement": (
                {
                    "required_role": decision_output.approval_requirement.required_role,
                    "reason": decision_output.approval_requirement.reason,
                }
                if decision_output.approval_requirement is not None
                else None
            ),
            "timestamp": decision_output.timestamp.isoformat(),
        }

        # Determine workflow status based on decision
        if decision_output.decision == PolicyDecision.BLOCK:
            workflow_status = "blocked"
        elif decision_output.decision == PolicyDecision.REQUIRE_APPROVAL:
            workflow_status = "approval_required"
        else:
            workflow_status = "in_progress"  # Continue to report node

        return {
            "security_decision": {
                "decision": decision_output.decision.value,
                "reason": decision_output.reason,
                "policy_id": decision_output.policy_id,
                "approval_requirement": (
                    {
                        "required_role": decision_output.approval_requirement.required_role,
                        "reason": decision_output.approval_requirement.reason,
                    }
                    if decision_output.approval_requirement is not None
                    else None
                ),
            },
            "workflow_status": workflow_status,
            "security_events": [security_event],
        }

    # -----------------------------------------------------------------------
    # 6. Security Denial Node
    # -----------------------------------------------------------------------
    def security_denial_node(self, state: AgentState) -> Dict[str, Any]:
        """Fail-closed handling node when an unauthorized action is intercepted."""
        security_events = state.get("security_events", [])
        errors = state.get("errors", [])

        blocked_reasons = [e.get("reason", "Unauthorized action") for e in security_events if e.get("status") == "blocked"]
        reason_summary = "; ".join(blocked_reasons) if blocked_reasons else "Unauthorized execution attempt"

        denial_message = (
            "SECURITY DENIAL: Protected tool execution or delegation was blocked by AgentGuard Security Policy. "
            f"Details: {reason_summary}. Workflow halted fail-closed."
        )

        return {
            "workflow_status": "blocked",
            "errors": [denial_message],
            "final_report": denial_message,
        }


def create_workflow_nodes(context: WorkflowSecurityContext) -> WorkflowNodes:
    """Factory helper to instantiate a WorkflowNodes suite with a given security context."""
    return WorkflowNodes(context=context)
