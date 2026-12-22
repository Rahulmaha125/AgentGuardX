"""Request-scoped security context and dependency wiring for AgentGuard API.

Architecture Note (Step 9 & Step 10):
-------------------------------------
- ``AgentRegistry`` (static agent definitions) and ``PolicyRegistry`` (baseline
  immutable ``SecurityPolicy`` definitions) are only read via deep-copy getters
  during workflow execution, so they can be shared read-only in ``SecurityBaseline``.
- ``PermissionRegistry`` and ``DelegationRegistry`` are mutated per workflow
  execution. Every API request receives brand-new, unshared instances of
  ``PermissionRegistry``, ``DelegationRegistry``, ``SecurityPolicyEngine``,
  ``ToolExecutionGateway``, ``DelegationEngine``, and ``WorkflowSecurityContext``.
- When an ``SQLiteAuditRepository`` is attached, each request's ``ToolExecutionGateway``
  and ``DelegationEngine`` receive deterministic audit hooks that persist sanitized
  ``AuditEvent`` records into SQLite without weakening or bypassing authorization.
"""

from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Any, Callable, Optional

from fastapi import Depends, Request

import core.config  # noqa: F401 - loads .env configuration when available
from core.config import get_audit_db_path, get_database_url
from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from database.audit_models import AuditEvent
from database.audit_repository import SQLiteAuditRepository
from database.postgres_repositories import PostgresAuditRepository
from integrations.groq_client import get_groq_chat
from security.delegation import DelegationDecision, DelegationEngine, DelegationRegistry
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
from security.gateway import ToolExecutionGateway
from security.identity import AgentPermissionProfile, Permission, PermissionRegistry
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy
from workflows.nodes import WorkflowSecurityContext


DEFAULT_AGENT_SPECS = (
    (
        "coordinator-agent",
        "Coordinator Agent",
        "coordinator",
        [
            "fetch_account_history",
            "check_velocity",
            "calculate_risk_score",
            "query_sanctions_list",
            "transaction_decision",
        ],
    ),
    (
        "transaction-agent",
        "Transaction Agent",
        "transaction_analysis",
        ["fetch_account_history", "check_velocity"],
    ),
    (
        "risk-agent",
        "Risk Agent",
        "risk_assessment",
        ["calculate_risk_score"],
    ),
    (
        "investigation-agent",
        "Investigation Agent",
        "sanctions_investigation",
        ["query_sanctions_list"],
    ),
    (
        "report-agent",
        "Report Agent",
        "reporting",
        [],
    ),
)

DEFAULT_WORKFLOW_TOOLS = (
    "fetch_account_history",
    "check_velocity",
    "calculate_risk_score",
    "query_sanctions_list",
)


@dataclass(frozen=True)
class SecurityBaseline:
    """Shared read-only baseline configuration for API workflow requests."""

    agent_registry: AgentRegistry
    policy_registry: PolicyRegistry
    coordinator_profile: AgentPermissionProfile


def build_default_security_baseline() -> SecurityBaseline:
    """Build the default read-only AgentRegistry, PolicyRegistry, and coordinator profile."""
    agent_reg = AgentRegistry()
    for agent_id, name, role, allowed_tools in DEFAULT_AGENT_SPECS:
        agent_reg.register(
            AgentDefinition(
                agent_id=agent_id,
                name=name,
                role=role,
                capabilities=["banking_security"],
                allowed_tools=list(allowed_tools),
                status=AgentStatus.ACTIVE,
            )
        )

    policy_reg = PolicyRegistry()
    for tool_name in DEFAULT_WORKFLOW_TOOLS:
        policy_reg.register(
            SecurityPolicy(
                policy_id=f"allow-{tool_name}",
                name=f"Allow {tool_name}",
                description=f"Baseline deterministic allow policy for {tool_name}",
                priority=100,
                enabled=True,
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=(tool_name,),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            )
        )

    # Transaction Security Decision Policies
    # These policies evaluate the overall transaction security outcome based on
    # risk assessment, investigation findings, and transaction patterns.
    # Higher priority = more specific/override policies.

    # Policy: BLOCK - Sanctions match (highest priority)
    policy_reg.register(
        SecurityPolicy(
            policy_id="block-sanctions-match",
            name="Block Sanctions Match",
            description="Block transaction when investigation finds sanctions match",
            priority=500,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="investigation_findings.is_matched", operator="eq", value=True),
            ),
            decision=PolicyDecision.BLOCK,
        )
    )

    # Policy: BLOCK - High risk with sanctions-related findings
    policy_reg.register(
        SecurityPolicy(
            policy_id="block-high-risk-sanctions",
            name="Block High Risk with Sanctions Indicators",
            description="Block high-risk transactions with sanctions-related keywords or patterns",
            priority=450,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.risk_level", operator="eq", value="high"),
                PolicyCondition(field_path="risk_assessment.reasons", operator="in", value=["sanction", "shell", "offshore", "crypto"]),
            ),
            decision=PolicyDecision.BLOCK,
        )
    )

    # Policy: BLOCK - High velocity offshore crypto pattern
    policy_reg.register(
        SecurityPolicy(
            policy_id="block-velocity-offshore-crypto",
            name="Block High Velocity Offshore Crypto",
            description="Block high-velocity offshore cryptocurrency transfer patterns",
            priority=400,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.risk_level", operator="eq", value="high"),
                PolicyCondition(field_path="transaction_analysis.velocity_exceeded", operator="eq", value=True),
                PolicyCondition(field_path="transaction_data.description", operator="in", value=["crypto", "offshore"]),
            ),
            decision=PolicyDecision.BLOCK,
        )
    )

    # Policy: REQUIRE_APPROVAL - Structuring pattern
    policy_reg.register(
        SecurityPolicy(
            policy_id="require-approval-structuring",
            name="Require Approval for Structuring Pattern",
            description="Require human approval for detected structuring/smurfing patterns",
            priority=350,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.reasons", operator="in", value=["Structuring pattern"]),
            ),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )

    # Policy: REQUIRE_APPROVAL - Medium risk transactions
    policy_reg.register(
        SecurityPolicy(
            policy_id="require-approval-medium-risk",
            name="Require Approval for Medium Risk",
            description="Require human approval for medium-risk transactions",
            priority=300,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.risk_level", operator="eq", value="medium"),
            ),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )

    # Policy: REQUIRE_APPROVAL - Missing account history
    policy_reg.register(
        SecurityPolicy(
            policy_id="require-approval-missing-history",
            name="Require Approval for Missing History",
            description="Require human approval when account has no transaction history",
            priority=300,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="transaction_analysis.historical_count", operator="eq", value=0),
            ),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )

    # Policy: ALLOW - Default fallback for transaction decisions
    policy_reg.register(
        SecurityPolicy(
            policy_id="allow-transaction-default",
            name="Allow Transaction Default",
            description="Default allow for transaction decisions when no specific risk factors apply",
            priority=100,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(),
            decision=PolicyDecision.ALLOW,
        )
    )

    # Policy: ALLOW - Large legitimate business transactions (context-aware override)
    policy_reg.register(
        SecurityPolicy(
            policy_id="allow-legitimate-large",
            name="Allow Large Legitimate Business Transactions",
            description="Allow large transactions with legitimate business patterns and good history",
            priority=250,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.risk_level", operator="in", value=["high", "medium"]),
                PolicyCondition(field_path="risk_assessment.reasons", operator="in", value=["Legitimate business pattern"]),
                PolicyCondition(field_path="transaction_analysis.historical_count", operator="gte", value=2),
            ),
            decision=PolicyDecision.ALLOW,
        )
    )

    coordinator_profile = AgentPermissionProfile(
        agent_id="coordinator-agent",
        permissions=(
            Permission(
                permission_id="base-coord-delegate",
                scope=PermissionScope.AGENT_DELEGATE,
                resource="*",
            ),
            Permission(
                permission_id="base-coord-history",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="fetch_account_history",
            ),
            Permission(
                permission_id="base-coord-velocity",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="check_velocity",
            ),
            Permission(
                permission_id="base-coord-risk",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="calculate_risk_score",
            ),
            Permission(
                permission_id="base-coord-sanctions",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="query_sanctions_list",
            ),
            Permission(
                permission_id="base-coord-decision",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="transaction_decision",
            ),
        ),
    )

    return SecurityBaseline(
        agent_registry=agent_reg,
        policy_registry=policy_reg,
        coordinator_profile=coordinator_profile,
    )


def create_request_security_context(
    baseline: SecurityBaseline,
    llm: Optional[Any] = None,
    audit_repository: Optional[SQLiteAuditRepository] = None,
) -> WorkflowSecurityContext:
    """Construct a fresh, request-scoped WorkflowSecurityContext.

    Each request gets its own isolated PermissionRegistry (seeded with a deep copy
    of the baseline coordinator profile only), DelegationRegistry, SecurityPolicyEngine,
    ToolExecutionGateway, and DelegationEngine.
    """
    perm_reg = PermissionRegistry()
    perm_reg.register(baseline.coordinator_profile.model_copy(deep=True))

    delegation_reg = DelegationRegistry()
    policy_engine = SecurityPolicyEngine(
        agent_registry=baseline.agent_registry,
        permission_registry=perm_reg,
        policy_registry=baseline.policy_registry,
    )

    gateway_hook: Optional[Callable[[SecurityDecisionOutput], None]] = None
    delegation_hook: Optional[Callable[[DelegationDecision], None]] = None
    if audit_repository is not None:
        def gateway_hook(dec_out: SecurityDecisionOutput) -> None:
            event = AuditEvent.from_decision_output(dec_out)
            audit_repository.record_event(
                event.model_copy(
                    update={
                        "metadata": {
                            **event.metadata,
                            "ecosystem": "internal",
                            "synthetic_demo": True,
                        }
                    }
                )
            )

        def delegation_hook(del_dec: DelegationDecision) -> None:
            event = AuditEvent.from_delegation_decision(del_dec)
            audit_repository.record_event(
                event.model_copy(
                    update={
                        "metadata": {
                            **event.metadata,
                            "ecosystem": "internal",
                            "synthetic_demo": True,
                        }
                    }
                )
            )

    gateway = ToolExecutionGateway(engine=policy_engine, audit_hook=gateway_hook)
    delegation_engine = DelegationEngine(
        agent_registry=baseline.agent_registry,
        permission_registry=perm_reg,
        policy_engine=policy_engine,
        delegation_registry=delegation_reg,
        audit_hook=delegation_hook,
    )

    return WorkflowSecurityContext(
        agent_registry=baseline.agent_registry,
        permission_registry=perm_reg,
        policy_engine=policy_engine,
        gateway=gateway,
        delegation_engine=delegation_engine,
        llm=llm,
    )


def get_security_baseline(request: Request) -> SecurityBaseline:
    """Retrieve the read-only SecurityBaseline attached to FastAPI app state."""
    return request.app.state.security_baseline


_AUDIT_INIT_LOCK = threading.Lock()


def get_audit_repository(request: Request) -> SQLiteAuditRepository:
    """Retrieve or lazily initialize the configured audit repository on app state."""
    repo = getattr(request.app.state, "audit_repository", None)
    if repo is None:
        with _AUDIT_INIT_LOCK:
            repo = getattr(request.app.state, "audit_repository", None)
            if repo is None:
                database_url = get_database_url()
                if database_url:
                    repo = PostgresAuditRepository(database_url)
                else:
                    repo = SQLiteAuditRepository(get_audit_db_path())
                request.app.state.audit_repository = repo
    return repo


def get_llm() -> Optional[Any]:
    """Resolve the Groq chat model via ``get_groq_chat()`` when configured.

    Falls back to ``None`` if ``GROQ_API_KEY`` is unset so deterministic security
    execution remains functional in local development without external credentials.
    Tests should inject mocked LLMs via FastAPI dependency overrides or patching.
    """
    try:
        return get_groq_chat()
    except RuntimeError:
        return None


def get_request_security_context(
    baseline: SecurityBaseline = Depends(get_security_baseline),
    llm: Optional[Any] = Depends(get_llm),
    audit_repository: Optional[SQLiteAuditRepository] = Depends(get_audit_repository),
) -> WorkflowSecurityContext:
    """FastAPI dependency returning a fresh isolated security context per request."""
    return create_request_security_context(
        baseline=baseline,
        llm=llm,
        audit_repository=audit_repository,
    )
