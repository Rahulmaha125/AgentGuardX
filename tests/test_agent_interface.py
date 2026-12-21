"""Tests for agent_interface - Normalized Agent Execution Interface."""

from datetime import timezone

import pytest

from agent_interface import NormalizedAgentExecutionInterface
from security.authorization_service import AuthorizationService
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    PermissionScope,
    PolicyDecision,
    SecurityPrincipal,
    SecurityRequest,
    create_authorization_result,
    create_security_context,
    create_security_request,
    new_request_id,
)
from security.engine import SecurityPolicyEngine
from security.identity import IdentityVerifier, PermissionRegistry
from security.identity_provider import AgentRegistryIdentityAdapter
from security.policy import PolicyRegistry, SecurityPolicy
from security.runtime import RuntimeEnforcer
from security.trust import TrustManager


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def engine():
    from agents.registry import AgentRegistry, AgentDefinition, AgentStatus

    reg = AgentRegistry()
    reg.register(
        AgentDefinition(
            agent_id="agent-1",
            name="Test Agent",
            role="tester",
            allowed_tools=["fetch_history"],
        )
    )
    id_provider = AgentRegistryIdentityAdapter(reg)

    perm_reg = PermissionRegistry()
    from security.identity import AgentPermissionProfile, Permission
    perm_reg.register(
        AgentPermissionProfile(
            agent_id="agent-1",
            permissions=(
                Permission(
                    permission_id="perm-1",
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource="fetch_history",
                ),
            ),
        )
    )

    pol_reg = PolicyRegistry()
    pol_reg.register(
        SecurityPolicy(
            policy_id="pol-allow",
            name="Allow fetch_history",
            target_agents=("agent-1",),
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("fetch_history",),
            decision=PolicyDecision.ALLOW,
            priority=200,
        )
    )
    pol_reg.register(
        SecurityPolicy(
            policy_id="pol-block",
            name="Block unknown",
            target_agents=("*",),
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("*",),
            decision=PolicyDecision.BLOCK,
            priority=100,
        )
    )

    return SecurityPolicyEngine(
        identity_provider=id_provider,
        permission_registry=perm_reg,
        policy_registry=pol_reg,
    )


@pytest.fixture
def id_verifier():
    from agents.registry import AgentRegistry, AgentDefinition

    reg = AgentRegistry()
    reg.register(
        AgentDefinition(
            agent_id="agent-1",
            name="Test Agent",
            role="tester",
            allowed_tools=["fetch_history"],
        )
    )
    id_provider = AgentRegistryIdentityAdapter(reg)
    perm_reg = PermissionRegistry()
    from security.identity import AgentPermissionProfile, Permission
    perm_reg.register(
        AgentPermissionProfile(
            agent_id="agent-1",
            permissions=(
                Permission(
                    permission_id="perm-1",
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource="fetch_history",
                ),
            ),
        )
    )
    return IdentityVerifier(id_provider, perm_reg)


@pytest.fixture
def trust_manager():
    return TrustManager()


@pytest.fixture
def authz_service(engine, id_verifier, trust_manager):
    return AuthorizationService(
        engine=engine,
        identity_verifier=id_verifier,
        trust_manager=trust_manager,
    )


@pytest.fixture
def enforcer(authz_service):
    return RuntimeEnforcer(authorization_service=authz_service)


@pytest.fixture
def interface(authz_service, enforcer):
    from agents.registry import AgentRegistry, AgentDefinition

    reg = AgentRegistry()
    reg.register(
        AgentDefinition(
            agent_id="agent-1",
            name="Test Agent",
            role="tester",
            allowed_tools=["fetch_history"],
        )
    )
    id_provider = AgentRegistryIdentityAdapter(reg)
    return NormalizedAgentExecutionInterface(
        authorization_service=authz_service,
        enforcer=enforcer,
        identity_provider=id_provider,
    )


@pytest.fixture
def principal():
    return SecurityPrincipal(
        agent_id="agent-1",
        organization_id="org-1",
        agent_name="Test Agent",
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id="cred-1",
    )


# ---------------------------------------------------------------------------
# NormalizedAgentExecutionInterface tests
# ---------------------------------------------------------------------------


def test_interface_authorize(interface, principal):
    request = create_security_request(
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )
    result = interface.authorize(principal=principal, request=request)
    assert isinstance(result, AuthorizationResult)
    assert result.is_allowed is True


def test_interface_authorize_block(interface, principal):
    request = create_security_request(
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="unknown_tool",
    )
    result = interface.authorize(principal=principal, request=request)
    assert result.is_blocked is True or result.requires_approval is True


def test_interface_enforce(interface, principal):
    result = interface.enforce(
        principal=principal,
        action="execute_tool",
        resource="fetch_history",
    )
    assert isinstance(result, AuthorizationResult)


def test_interface_enforce_and_execute(interface, principal):
    called = []

    def my_tool():
        called.append(True)
        return 42

    output = interface.enforce_and_execute(
        principal=principal,
        action="execute_tool",
        resource="fetch_history",
        tool_callable=my_tool,
    )
    assert output == 42
    assert len(called) == 1


def test_interface_is_authorized(interface, principal):
    assert interface.is_authorized(
        principal=principal,
        action="execute_tool",
        resource="fetch_history",
    ) is True


def test_interface_agent_exists(interface):
    assert interface.agent_exists("agent-1") is True
    assert interface.agent_exists("unknown-agent") is False


def test_interface_agent_is_active(interface):
    assert interface.agent_is_active("agent-1") is True
    assert interface.agent_is_active("unknown-agent") is False


def test_interface_get_agent_allowed_tools(interface):
    tools = interface.get_agent_allowed_tools("agent-1")
    assert "fetch_history" in tools


def test_interface_factory_create_request():
    req = NormalizedAgentExecutionInterface.create_request(
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.DATA_READ,
        resource="accounts",
    )
    assert isinstance(req, SecurityRequest)
    assert req.agent_id == "agent-1"
    assert req.scope == PermissionScope.DATA_READ


def test_interface_factory_create_context():
    ctx = NormalizedAgentExecutionInterface.create_context(
        agent_id="agent-1",
        organization_id="org-1",
        request_id="req-1",
    )
    assert isinstance(ctx, type(create_security_context(
        agent_id="a", organization_id="o", request_id="r"
    )))
    assert ctx.agent_id == "agent-1"


def test_interface_factory_create_result():
    result = NormalizedAgentExecutionInterface.create_result(
        request_id="req-1",
        decision=PolicyDecision.ALLOW,
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Allowed",
    )
    assert isinstance(result, AuthorizationResult)
    assert result.is_allowed is True


def test_new_request_id():
    id1 = new_request_id()
    id2 = new_request_id()
    assert id1 != id2
