"""Tests for AgentGuard Runtime Tool Authorization Gateway (Step 5).

Covers:
1. ALLOW decision executes the callable exactly once and propagates return value and arguments.
2. BLOCK decision prevents callable execution and raises AuthorizationBlockedError.
3. REQUIRE_APPROVAL prevents callable execution and raises AuthorizationBlockedError.
4. Invalid tool names (empty, whitespace, None) fail closed before engine evaluation.
5. Security engine exceptions fail closed and wrap the cause in AuthorizationBlockedError.
6. Tool callable exceptions propagate unchanged to the caller.
7. Sequential request isolation across multiple allowed and blocked requests.
8. Request ID and agent ID sanitization for missing or whitespace values.
9. Non-callable input raises TypeError when authorized.
"""

from unittest.mock import Mock
import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.identity import AgentPermissionProfile, Permission, PermissionRegistry
from security.policy import PolicyRegistry, SecurityPolicy
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.gateway import ToolExecutionGateway


# ---------------------------------------------------------------------------
# Fixtures & Helpers
# ---------------------------------------------------------------------------

@pytest.fixture
def env():
    """Create fresh in-memory registries, policy engine, and gateway."""
    agent_reg = AgentRegistry()
    perm_reg = PermissionRegistry()
    policy_reg = PolicyRegistry()
    engine = SecurityPolicyEngine(
        agent_registry=agent_reg,
        permission_registry=perm_reg,
        policy_registry=policy_reg,
    )
    gateway = ToolExecutionGateway(engine=engine)
    return {
        "agent_registry": agent_reg,
        "permission_registry": perm_reg,
        "policy_registry": policy_reg,
        "engine": engine,
        "gateway": gateway,
    }


def register_agent(
    env: dict,
    agent_id: str,
    allowed_tools: list[str],
    active: bool = True,
    permissions: list[Permission] | None = None,
) -> None:
    agent = AgentDefinition(
        agent_id=agent_id,
        name=f"Agent {agent_id}",
        role="worker",
        capabilities=["execution"],
        allowed_tools=allowed_tools,
        status=AgentStatus.ACTIVE if active else AgentStatus.INACTIVE,
    )
    env["agent_registry"].register(agent)
    if permissions is not None:
        profile = AgentPermissionProfile(
            agent_id=agent_id,
            permissions=tuple(permissions),
        )
        env["permission_registry"].register(profile)


# ---------------------------------------------------------------------------
# Test Cases
# ---------------------------------------------------------------------------

def test_gateway_allow_executes_callable_exactly_once(env):
    """Test 1: An ALLOW decision executes the tool callable exactly once with arguments."""
    agent_id = "agent-1"
    tool_name = "calculate_total"

    # Setup agent with tool permission
    perm = Permission(
        permission_id="p-calc",
        scope=PermissionScope.TOOL_EXECUTE,
        resource=tool_name,
    )
    register_agent(env, agent_id, allowed_tools=[tool_name], permissions=[perm])

    # Setup policy allowing execution
    policy = SecurityPolicy(
        policy_id="allow-calc",
        name="Allow Calculator",
        priority=100,
        enabled=True,
        target_scopes=("tool:execute",),
        target_resources=(tool_name,),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    env["policy_registry"].register(policy)

    mock_tool = Mock(return_value={"total": 42})

    result = env["gateway"].execute_tool(
        "req-allow-1",
        agent_id,
        tool_name,
        {"mode": "standard"},
        mock_tool,
        10,
        20,
        multiplier=2,
    )

    # Verify execution exactly once and arguments forwarded
    mock_tool.assert_called_once_with(10, 20, multiplier=2)
    assert result == {"total": 42}


def test_gateway_block_prevents_callable_execution(env):
    """Test 2: A BLOCK decision prevents callable execution and raises AuthorizationBlockedError."""
    agent_id = "agent-2"
    tool_name = "delete_database"

    # Agent has the permission but organization policy BLOCKs it
    perm = Permission(
        permission_id="p-del",
        scope=PermissionScope.TOOL_EXECUTE,
        resource=tool_name,
    )
    register_agent(env, agent_id, allowed_tools=[tool_name], permissions=[perm])

    policy = SecurityPolicy(
        policy_id="block-del",
        name="Block Database Deletion",
        priority=200,
        enabled=True,
        target_scopes=("tool:execute",),
        target_resources=(tool_name,),
        conditions=(),
        decision=PolicyDecision.BLOCK,
    )
    env["policy_registry"].register(policy)

    mock_tool = Mock()

    with pytest.raises(AuthorizationBlockedError) as exc_info:
        env["gateway"].execute_tool(
            request_id="req-block-1",
            agent_id=agent_id,
            tool_name=tool_name,
            context={},
            tool_callable=mock_tool,
        )

    # Tool must NEVER be executed
    mock_tool.assert_not_called()
    assert exc_info.value.decision_output.decision == PolicyDecision.BLOCK
    assert exc_info.value.decision_output.resource == tool_name
    assert "Tool execution blocked" in str(exc_info.value)


def test_gateway_require_approval_prevents_callable_execution(env):
    """Test 3: A REQUIRE_APPROVAL decision prevents tool execution and raises AuthorizationBlockedError."""
    agent_id = "agent-3"
    tool_name = "wire_transfer"

    perm = Permission(
        permission_id="p-wire",
        scope=PermissionScope.TOOL_EXECUTE,
        resource=tool_name,
    )
    register_agent(env, agent_id, allowed_tools=[tool_name], permissions=[perm])

    policy = SecurityPolicy(
        policy_id="approval-wire",
        name="Require Approval for Wire Transfer",
        priority=150,
        enabled=True,
        target_scopes=("tool:execute",),
        target_resources=(tool_name,),
        conditions=(),
        decision=PolicyDecision.REQUIRE_APPROVAL,
    )
    env["policy_registry"].register(policy)

    mock_tool = Mock()

    with pytest.raises(AuthorizationBlockedError) as exc_info:
        env["gateway"].execute_tool(
            request_id="req-appr-1",
            agent_id=agent_id,
            tool_name=tool_name,
            context={"amount": 100000},
            tool_callable=mock_tool,
        )

    mock_tool.assert_not_called()
    assert exc_info.value.decision_output.decision == PolicyDecision.REQUIRE_APPROVAL
    assert exc_info.value.decision_output.resource == tool_name


def test_gateway_invalid_tool_name_rejected(env):
    """Test 4: Empty, whitespace, or invalid tool names are rejected before engine evaluation."""
    mock_tool = Mock()

    # Empty string
    with pytest.raises(AuthorizationBlockedError) as exc_info1:
        env["gateway"].execute_tool(
            request_id="req-inv-1",
            agent_id="agent-1",
            tool_name="",
            context={},
            tool_callable=mock_tool,
        )
    assert exc_info1.value.decision_output.decision == PolicyDecision.BLOCK
    assert exc_info1.value.decision_output.resource == "unknown"
    assert "invalid tool name" in str(exc_info1.value).lower()

    # Whitespace-only string
    with pytest.raises(AuthorizationBlockedError) as exc_info2:
        env["gateway"].execute_tool(
            request_id="req-inv-2",
            agent_id="agent-1",
            tool_name="   ",
            context={},
            tool_callable=mock_tool,
        )
    assert exc_info2.value.decision_output.decision == PolicyDecision.BLOCK
    assert exc_info2.value.decision_output.resource == "unknown"

    # None
    with pytest.raises(AuthorizationBlockedError) as exc_info3:
        env["gateway"].execute_tool(
            request_id="req-inv-3",
            agent_id="agent-1",
            tool_name=None,  # type: ignore
            context={},
            tool_callable=mock_tool,
        )
    assert exc_info3.value.decision_output.decision == PolicyDecision.BLOCK
    assert exc_info3.value.decision_output.resource == "unknown"

    mock_tool.assert_not_called()


def test_gateway_security_engine_error_fails_closed(env):
    """Test 5: An unexpected engine error fails closed and raises AuthorizationBlockedError."""
    # Mock engine to simulate unexpected runtime crash
    mock_engine = Mock(spec=SecurityPolicyEngine)
    mock_engine.evaluate.side_effect = RuntimeError("Policy database connection failed")
    gateway = ToolExecutionGateway(engine=mock_engine)

    mock_tool = Mock()

    with pytest.raises(AuthorizationBlockedError) as exc_info:
        gateway.execute_tool(
            request_id="req-err-1",
            agent_id="agent-1",
            tool_name="fetch_user_data",
            context={},
            tool_callable=mock_tool,
        )

    # Tool must NOT execute
    mock_tool.assert_not_called()
    decision_out = exc_info.value.decision_output
    assert decision_out.decision == PolicyDecision.BLOCK
    assert "Authorization engine error: RuntimeError" in decision_out.reason
    assert isinstance(exc_info.value.__cause__, RuntimeError)


def test_gateway_tool_callable_exception_propagates_unchanged(env):
    """Test 6: Exceptions raised by the tool callable itself propagate unchanged."""
    agent_id = "agent-1"
    tool_name = "failing_tool"

    perm = Permission(
        permission_id="p-fail",
        scope=PermissionScope.TOOL_EXECUTE,
        resource=tool_name,
    )
    register_agent(env, agent_id, allowed_tools=[tool_name], permissions=[perm])

    policy = SecurityPolicy(
        policy_id="allow-fail-tool",
        name="Allow Failing Tool",
        priority=100,
        enabled=True,
        target_scopes=("tool:execute",),
        target_resources=(tool_name,),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    env["policy_registry"].register(policy)

    class CustomToolError(Exception):
        pass

    def broken_tool():
        raise CustomToolError("Internal hardware connection reset")

    # The exception must NOT be swallowed or transformed into AuthorizationBlockedError
    with pytest.raises(CustomToolError, match="Internal hardware connection reset"):
        env["gateway"].execute_tool(
            request_id="req-tool-exc",
            agent_id=agent_id,
            tool_name=tool_name,
            context={},
            tool_callable=broken_tool,
        )


def test_gateway_sequential_request_isolation(env):
    """Test 7: Consecutive requests with alternating allow/block outcomes remain completely isolated."""
    agent_id = "agent-1"
    allowed_tool = "tool_allowed"
    blocked_tool = "tool_blocked"

    perms = [
        Permission(permission_id="p-ok", scope=PermissionScope.TOOL_EXECUTE, resource=allowed_tool),
        Permission(permission_id="p-no", scope=PermissionScope.TOOL_EXECUTE, resource=blocked_tool),
    ]
    register_agent(env, agent_id, allowed_tools=[allowed_tool, blocked_tool], permissions=perms)

    allow_policy = SecurityPolicy(
        policy_id="allow-pol",
        name="Allow Policy",
        priority=100,
        enabled=True,
        target_scopes=("tool:execute",),
        target_resources=(allowed_tool,),
        conditions=(),
        decision=PolicyDecision.ALLOW,
    )
    block_policy = SecurityPolicy(
        policy_id="block-pol",
        name="Block Policy",
        priority=100,
        enabled=True,
        target_scopes=("tool:execute",),
        target_resources=(blocked_tool,),
        conditions=(),
        decision=PolicyDecision.BLOCK,
    )
    env["policy_registry"].register(allow_policy)
    env["policy_registry"].register(block_policy)

    mock_tool_allowed = Mock(return_value="allowed_result")
    mock_tool_blocked = Mock(return_value="blocked_result")

    # 1. Allowed request succeeds
    res1 = env["gateway"].execute_tool(
        request_id="req-seq-1",
        agent_id=agent_id,
        tool_name=allowed_tool,
        context={},
        tool_callable=mock_tool_allowed,
    )
    assert res1 == "allowed_result"
    assert mock_tool_allowed.call_count == 1

    # 2. Blocked request is rejected
    with pytest.raises(AuthorizationBlockedError):
        env["gateway"].execute_tool(
            request_id="req-seq-2",
            agent_id=agent_id,
            tool_name=blocked_tool,
            context={},
            tool_callable=mock_tool_blocked,
        )
    assert mock_tool_blocked.call_count == 0

    # 3. Subsequent allowed request still succeeds
    res3 = env["gateway"].execute_tool(
        request_id="req-seq-3",
        agent_id=agent_id,
        tool_name=allowed_tool,
        context={},
        tool_callable=mock_tool_allowed,
    )
    assert res3 == "allowed_result"
    assert mock_tool_allowed.call_count == 2


def test_gateway_sanitizes_missing_request_and_agent_identifiers(env):
    """Test 8: Empty or whitespace request_id and agent_id are sanitized to safe fallbacks."""
    mock_engine = Mock(spec=SecurityPolicyEngine)
    decision = SecurityDecisionOutput(
        request_id="unknown-request",
        agent_id="unknown-agent",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="status_tool",
        decision=PolicyDecision.ALLOW,
        reason="Allowed by test mock",
    )
    mock_engine.evaluate.return_value = decision
    gateway = ToolExecutionGateway(engine=mock_engine)

    mock_tool = Mock(return_value="ok")

    res = gateway.execute_tool(
        request_id="   ",
        agent_id="",
        tool_name="status_tool",
        context=None,
        tool_callable=mock_tool,
    )

    assert res == "ok"
    mock_engine.evaluate.assert_called_once_with(
        request_id="unknown-request",
        agent_id="unknown-agent",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="status_tool",
        context=None,
    )


def test_gateway_non_callable_tool_raises_type_error_when_allowed(env):
    """Test 9: Passing non-callable raises TypeError when authorization succeeds."""
    mock_engine = Mock(spec=SecurityPolicyEngine)
    decision = SecurityDecisionOutput(
        request_id="req-noncall",
        agent_id="agent-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="ping",
        decision=PolicyDecision.ALLOW,
        reason="Allowed",
    )
    mock_engine.evaluate.return_value = decision
    gateway = ToolExecutionGateway(engine=mock_engine)

    with pytest.raises(TypeError):
        gateway.execute_tool(
            request_id="req-noncall",
            agent_id="agent-1",
            tool_name="ping",
            context={},
            tool_callable=None,  # type: ignore
        )
