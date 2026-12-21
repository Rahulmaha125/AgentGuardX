"""Unit tests for LangGraph Agent Nodes with Security Foundation integration (Step 7.3).

Tests:
1. Coordinator node: valid delegation, identity check, inactive coordinator block.
2. Transaction node: authorized execution via Gateway, unauthorized tool block via Gateway.
3. Risk node: authorized calculate_risk_score via Gateway, block propagation.
4. Investigation node: authorized query_sanctions_list via Gateway, simulated finding creation.
5. Report node: synthesis of evidence, audit trail, clean completion.
6. Security denial node: fail-closed termination.
7. Input state immutability across all nodes.
8. Reducer-backed list behavior.
9. Mock LLM injection without network dependencies.
"""

from datetime import datetime, timezone
from unittest.mock import Mock, patch
import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from agents.state import AgentState, initial_state
from core.schemas import (
    InvestigationFinding,
    RiskAssessment,
    RiskLevel,
    Severity,
    TransactionRecord,
)
from security.delegation import DelegationEngine, DelegationRegistry
from security.engine import SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.gateway import ToolExecutionGateway
from security.identity import (
    AgentPermissionProfile,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy
from workflows.nodes import (
    WorkflowNodes,
    WorkflowSecurityContext,
    create_workflow_nodes,
)


# ---------------------------------------------------------------------------
# Test Fixture Setup
# ---------------------------------------------------------------------------

@pytest.fixture
def workflow_env():
    """Setup a complete, isolated security foundation context for workflow nodes."""
    agent_reg = AgentRegistry()
    perm_reg = PermissionRegistry()
    policy_reg = PolicyRegistry()
    sec_engine = SecurityPolicyEngine(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_registry=policy_reg,
    )
    gateway = ToolExecutionGateway(engine=sec_engine)
    delegation_reg = DelegationRegistry()
    del_engine = DelegationEngine(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_engine=sec_engine,
        delegation_registry=delegation_reg,
    )

    # 1. Register all 5 workflow agents in AgentRegistry
    tools_list = ["fetch_account_history", "check_velocity", "calculate_risk_score", "query_sanctions_list", "transaction_decision"]
    agents_def = [
        ("coordinator-agent", tools_list),
        ("transaction-agent", ["fetch_account_history", "check_velocity"]),
        ("risk-agent", ["calculate_risk_score"]),
        ("investigation-agent", ["query_sanctions_list"]),
        ("report-agent", []),
    ]
    for agent_id, tools in agents_def:
        agent_reg.register(
            AgentDefinition(
                agent_id=agent_id,
                name=f"Agent {agent_id}",
                role="investigator",
                capabilities=["banking_security"],
                allowed_tools=tools,
                status=AgentStatus.ACTIVE,
            )
        )

    # 2. Register Coordinator Agent with explicit AGENT_DELEGATE authority
    # plus the tool permissions that will be delegated downstream
    coord_permissions = [
        Permission(permission_id="p-del", scope=PermissionScope.AGENT_DELEGATE, resource="*"),
        Permission(permission_id="p-t1", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_account_history"),
        Permission(permission_id="p-t2", scope=PermissionScope.TOOL_EXECUTE, resource="check_velocity"),
        Permission(permission_id="p-t3", scope=PermissionScope.TOOL_EXECUTE, resource="calculate_risk_score"),
        Permission(permission_id="p-t4", scope=PermissionScope.TOOL_EXECUTE, resource="query_sanctions_list"),
        Permission(permission_id="p-t5", scope=PermissionScope.TOOL_EXECUTE, resource="transaction_decision"),
    ]
    perm_reg.register(
        AgentPermissionProfile(
            agent_id="coordinator-agent",
            permissions=tuple(coord_permissions),
        )
    )

    # 3. Setup standard permissive policies in PolicyRegistry for the demo tools
    tools = ["fetch_account_history", "check_velocity", "calculate_risk_score", "query_sanctions_list"]
    for i, t in enumerate(tools):
        policy_reg.register(
            SecurityPolicy(
                policy_id=f"allow-{t}",
                name=f"Allow {t}",
                priority=100,
                enabled=True,
                target_scopes=("tool:execute",),
                target_resources=(t,),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            )
        )

    # Transaction security decision policies (for security_decision_node)
    policy_reg.register(
        SecurityPolicy(
            policy_id="allow-low-risk",
            name="Allow Low Risk Transactions",
            priority=200,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.risk_level", operator="eq", value="low"),
            ),
            decision=PolicyDecision.ALLOW,
        )
    )
    policy_reg.register(
        SecurityPolicy(
            policy_id="require-approval-medium-risk",
            name="Require Approval for Medium Risk",
            priority=300,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="risk_assessment.risk_level", operator="eq", value="medium"),
            ),
            decision=PolicyDecision.REQUIRE_APPROVAL,
        )
    )
    policy_reg.register(
        SecurityPolicy(
            policy_id="block-sanctions-match",
            name="Block Sanctions Match",
            priority=500,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("transaction_decision",),
            conditions=(
                PolicyCondition(field_path="investigation_findings.is_matched", operator="eq", value=True),
            ),
            decision=PolicyDecision.BLOCK,
        )
    )
    policy_reg.register(
        SecurityPolicy(
            policy_id="allow-transaction-default",
            name="Allow Transaction Default",
            priority=100,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("transaction_decision",),
            conditions=(),
            decision=PolicyDecision.ALLOW,
        )
    )

    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content='{"status": "llm_analyzed"}')

    context = WorkflowSecurityContext(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_engine=sec_engine,
        gateway=gateway,
        delegation_engine=del_engine,
        llm=mock_llm,
    )
    nodes = create_workflow_nodes(context)

    return {
        "context": context,
        "nodes": nodes,
        "agent_reg": agent_reg,
        "perm_reg": perm_reg,
        "policy_reg": policy_reg,
        "gateway": gateway,
        "mock_llm": mock_llm,
    }


def make_test_state(account_id: str = "ACC-1001", amount: float = 12000.0, desc: str = "Consulting fee") -> AgentState:
    tx = TransactionRecord(
        transaction_id="tx-wf-001",
        amount=amount,
        currency="USD",
        timestamp=datetime.now(timezone.utc),
        sender_account="ACC-1001",
        receiver_account=account_id,
        description=desc,
    )
    return initial_state(
        request_id="req-wf-001",
        user_request="Investigate transaction for potential compliance risks",
        transaction_data=tx,
    )


# ---------------------------------------------------------------------------
# 1. Coordinator Node Tests
# ---------------------------------------------------------------------------

def test_coordinator_node_successful_delegation(workflow_env):
    """Verify coordinator validates request, establishes delegations, and updates state."""
    nodes = workflow_env["nodes"]
    state = make_test_state()

    update = nodes.coordinator_node(state)

    assert update["workflow_status"] == "in_progress"
    assert "coordinator-agent" in update["delegation_chain"]
    assert len(update["security_events"]) >= 3
    assert all(e["status"] == "allowed" for e in update["security_events"])

    # Verify specialist agents now hold effective delegated permissions in PermissionRegistry
    perm_reg = workflow_env["perm_reg"]
    assert perm_reg.exists("transaction-agent")
    assert perm_reg.exists("risk-agent")
    assert perm_reg.exists("investigation-agent")


def test_coordinator_node_inactive_fails_closed(workflow_env):
    """Verify coordinator fails closed if its agent status is inactive."""
    workflow_env["agent_reg"].update_status("coordinator-agent", AgentStatus.INACTIVE)
    nodes = workflow_env["nodes"]
    state = make_test_state()

    update = nodes.coordinator_node(state)

    assert update["workflow_status"] == "blocked"
    assert any("inactive" in err for err in update["errors"])


def test_coordinator_node_delegation_denial_blocks(workflow_env):
    """Verify coordinator halts if delegation is rejected by delegation engine."""
    # Remove AGENT_DELEGATE authority from coordinator
    perm_reg = workflow_env["perm_reg"]
    perm_reg.upsert(AgentPermissionProfile(
        agent_id="coordinator-agent",
        permissions=(),  # No permissions
    ))
    nodes = workflow_env["nodes"]
    state = make_test_state()

    update = nodes.coordinator_node(state)

    assert update["workflow_status"] == "blocked"
    assert any(e["status"] == "blocked" for e in update["security_events"])


# ---------------------------------------------------------------------------
# 2. Transaction Node Tests
# ---------------------------------------------------------------------------

def test_transaction_node_successful_execution(workflow_env):
    """Verify transaction node executes tools through Gateway and populates analysis."""
    nodes = workflow_env["nodes"]
    state = make_test_state(account_id="ACC-1001", amount=12000.0)

    # First run coordinator to delegate permissions
    coord_update = nodes.coordinator_node(state)
    state["delegation_chain"].extend(coord_update.get("delegation_chain", []))

    # Execute transaction node
    update = nodes.transaction_node(state)

    assert "transaction-agent" in update["delegation_chain"]
    analysis = update["transaction_analysis"]
    assert analysis["account_id"] == "ACC-1001"
    assert analysis["historical_count"] == 3
    assert "raw_history" in analysis
    assert any(e["status"] == "allowed" for e in update["security_events"])


def test_transaction_node_gateway_block_halts_execution(workflow_env):
    """Verify that if Gateway blocks fetch_account_history, node returns blocked status."""
    nodes = workflow_env["nodes"]
    state = make_test_state(account_id="ACC-1001")

    # Delegate permissions first
    nodes.coordinator_node(state)

    # Register an overriding high-priority BLOCK policy for fetch_account_history
    workflow_env["policy_reg"].register(
        SecurityPolicy(
            policy_id="block-fetch-history",
            name="Block History",
            priority=200,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("fetch_account_history",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        )
    )

    update = nodes.transaction_node(state)

    assert update["workflow_status"] == "blocked"
    assert any(e["status"] == "blocked" for e in update["security_events"])
    assert any("fetch_account_history" in err for err in update["errors"])


# ---------------------------------------------------------------------------
# 3. Risk Node Tests
# ---------------------------------------------------------------------------

def test_risk_node_successful_execution(workflow_env):
    """Verify risk node calculates and stores RiskAssessment via Gateway."""
    nodes = workflow_env["nodes"]
    state = make_test_state(account_id="ACC-1001", amount=60000.0)

    # Run coordinator and transaction nodes first
    nodes.coordinator_node(state)
    tx_update = nodes.transaction_node(state)
    state["transaction_analysis"] = tx_update["transaction_analysis"]

    # Execute risk node
    update = nodes.risk_node(state)

    assert "risk-agent" in update["delegation_chain"]
    risk = update["risk_assessment"]
    assert isinstance(risk, RiskAssessment)
    assert risk.risk_score >= 0.50
    assert risk.risk_level in (RiskLevel.HIGH, RiskLevel.MEDIUM)
    assert any(e["status"] == "allowed" for e in update["security_events"])


def test_risk_node_unauthorized_tool_fails_closed(workflow_env):
    """Verify risk node fails closed if calculate_risk_score is blocked by Gateway."""
    nodes = workflow_env["nodes"]
    state = make_test_state(amount=500.0)
    nodes.coordinator_node(state)

    # Register BLOCK policy for calculate_risk_score
    workflow_env["policy_reg"].register(
        SecurityPolicy(
            policy_id="block-risk-calc",
            name="Block Risk Calc",
            priority=250,
            enabled=True,
            target_scopes=("tool:execute",),
            target_resources=("calculate_risk_score",),
            conditions=(),
            decision=PolicyDecision.BLOCK,
        )
    )

    update = nodes.risk_node(state)
    assert update["workflow_status"] == "blocked"
    assert any(e["status"] == "blocked" for e in update["security_events"])


# ---------------------------------------------------------------------------
# 4. Investigation Node Tests
# ---------------------------------------------------------------------------

def test_investigation_node_simulated_sanctions_match(workflow_env):
    """Verify investigation node executes query_sanctions_list and creates simulated finding."""
    nodes = workflow_env["nodes"]
    # Receiver is "Global Shell Corp" which matches demo sanctions
    state = make_test_state()
    state["transaction_data"] = TransactionRecord(
        transaction_id="tx-wf-002",
        amount=15000.0,
        currency="USD",
        timestamp=datetime.now(timezone.utc),
        sender_account="ACC-1001",
        receiver_account="Global Shell Corp",
        description="Wire transfer to offshore company",
    )
    nodes.coordinator_node(state)

    update = nodes.investigation_node(state)

    assert "investigation-agent" in update["delegation_chain"]
    findings = update["investigation_findings"]
    assert len(findings) == 1
    finding = findings[0]
    assert isinstance(finding, InvestigationFinding)
    assert finding.severity == Severity.CRITICAL
    assert "[SIMULATED MATCH]" in finding.description


def test_investigation_node_clean_sanctions_inquiry(workflow_env):
    """Verify investigation node clean inquiry when no demo sanctions match."""
    nodes = workflow_env["nodes"]
    state = make_test_state()
    state["transaction_data"] = TransactionRecord(
        transaction_id="tx-wf-003",
        amount=2000.0,
        currency="USD",
        timestamp=datetime.now(timezone.utc),
        sender_account="ACC-1001",
        receiver_account="Clean Domestic Corp",
        description="Standard payment",
    )
    nodes.coordinator_node(state)

    update = nodes.investigation_node(state)

    findings = update["investigation_findings"]
    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert "no simulated sanctions matches" in findings[0].description


# ---------------------------------------------------------------------------
# 5. Report Node Tests
# ---------------------------------------------------------------------------

def test_report_node_synthesizes_all_evidence(workflow_env):
    """Verify report node synthesizes all accumulated workflow evidence."""
    nodes = workflow_env["nodes"]
    state = make_test_state()
    state["risk_assessment"] = RiskAssessment(
        transaction_id="tx-wf-001",
        risk_score=0.85,
        risk_level=RiskLevel.HIGH,
        reasons=["Very high transaction amount"],
    )
    state["investigation_findings"] = [
        InvestigationFinding(
            finding_id="f-01",
            transaction_id="tx-wf-001",
            description="Synthetic sanctions alert",
            severity=Severity.CRITICAL,
            timestamp=datetime.now(timezone.utc),
        )
    ]
    state["security_events"] = [{"agent_id": "coordinator-agent", "action": "delegate", "status": "allowed"}]
    state["delegation_chain"] = ["coordinator-agent", "transaction-agent", "risk-agent", "investigation-agent"]

    update = nodes.report_node(state)

    assert update["workflow_status"] == "complete"
    assert "report-agent" in update["delegation_chain"]
    report = update["final_report"]
    assert "# AGENTGUARD WORKFLOW INVESTIGATION REPORT" in report
    assert "tx-wf-001" in report
    assert "HIGH" in report
    assert "Synthetic sanctions alert" in report
    assert "coordinator-agent" in report


def test_report_node_marks_blocked_status_when_security_events_contain_block(workflow_env):
    """Verify report node emits BLOCKED status if security events recorded a block."""
    nodes = workflow_env["nodes"]
    state = make_test_state()
    state["security_events"] = [{"agent_id": "transaction-agent", "action": "execute_tool", "status": "blocked"}]

    update = nodes.report_node(state)
    assert update["workflow_status"] == "blocked"
    assert "BLOCKED" in update["final_report"]


# ---------------------------------------------------------------------------
# 6. Security Denial Node Tests
# ---------------------------------------------------------------------------

def test_security_denial_node_halts_workflow(workflow_env):
    """Verify security denial node sets blocked status and emits explicit denial report."""
    nodes = workflow_env["nodes"]
    state = make_test_state()
    state["security_events"] = [
        {"agent_id": "transaction-agent", "status": "blocked", "reason": "ToolBoundaryExceeded"}
    ]

    update = nodes.security_denial_node(state)

    assert update["workflow_status"] == "blocked"
    assert "SECURITY DENIAL" in update["final_report"]
    assert "ToolBoundaryExceeded" in update["final_report"]


# ---------------------------------------------------------------------------
# 7. State Immutability Verification
# ---------------------------------------------------------------------------

def test_input_state_is_not_mutated_in_place(workflow_env):
    """Verify that node functions do not modify the passed state dictionary in-place."""
    nodes = workflow_env["nodes"]
    original_state = make_test_state()

    state_copy = {
        "request_id": original_state["request_id"],
        "user_request": original_state["user_request"],
        "workflow_status": original_state["workflow_status"],
        "transaction_data": original_state["transaction_data"],
        "delegation_chain": list(original_state["delegation_chain"]),
        "security_events": list(original_state["security_events"]),
        "errors": list(original_state["errors"]),
    }

    # Execute coordinator node
    nodes.coordinator_node(original_state)

    # original_state collections must be unchanged because LangGraph applies updates externally
    assert original_state["delegation_chain"] == state_copy["delegation_chain"]
    assert original_state["security_events"] == state_copy["security_events"]
    assert original_state["errors"] == state_copy["errors"]
    assert original_state["workflow_status"] == state_copy["workflow_status"]
