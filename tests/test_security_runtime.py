"""Tests for security.runtime - Module 8: Runtime Enforcement Interface."""

from datetime import timezone

import pytest

from security.authorization_service import AuthorizationService
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    PermissionScope,
    PolicyDecision,
    SecurityPrincipal,
    SecurityRequest,
    create_security_context,
    create_security_request,
)
from security.engine import SecurityPolicyEngine
from security.identity import IdentityVerifier, PermissionRegistry
from security.identity_provider import AgentRegistryIdentityAdapter
from security.policy import PolicyRegistry, SecurityPolicy
from security.runtime import EnforcementError, RuntimeEnforcer, TimeoutEnforcer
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
def id_verifier(engine):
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
# RuntimeEnforcer tests
# ---------------------------------------------------------------------------


def test_enforce_allow(enforcer, principal):
    result = enforcer.enforce(
        principal=principal,
        action="execute_tool",
        resource="fetch_history",
        scope=PermissionScope.TOOL_EXECUTE,
    )
    assert isinstance(result, AuthorizationResult)
    assert result.is_allowed is True


def test_enforce_block(enforcer, principal):
    result = enforcer.enforce(
        principal=principal,
        action="execute_tool",
        resource="unknown_tool",
        scope=PermissionScope.TOOL_EXECUTE,
    )
    # Unknown tool - no permission profile match, and block policy at priority 100
    # vs allow at 200 for fetch_history only. unknown_tool doesn't match allow policy.
    assert result.is_blocked is True or result.requires_approval is True


def test_enforce_and_execute_allow(enforcer, principal):
    called = []

    def my_tool():
        called.append(True)
        return "result"

    output = enforcer.enforce_and_execute(
        principal=principal,
        action="execute_tool",
        resource="fetch_history",
        tool_callable=my_tool,
    )
    assert output == "result"
    assert len(called) == 1  # called exactly once


def test_enforce_and_execute_block(enforcer, principal):
    def my_tool():
        return "should-not-run"

    with pytest.raises(EnforcementError):
        enforcer.enforce_and_execute(
            principal=principal,
            action="execute_tool",
            resource="unknown_tool",
            tool_callable=my_tool,
        )


def test_is_authorized_true(enforcer, principal):
    assert enforcer.is_authorized(
        principal=principal,
        action="execute_tool",
        resource="fetch_history",
    ) is True


def test_is_authorized_false(enforcer, principal):
    assert enforcer.is_authorized(
        principal=principal,
        action="execute_tool",
        resource="unknown_tool",
    ) is False


# ---------------------------------------------------------------------------
# TimeoutEnforcer tests
# ---------------------------------------------------------------------------


def test_timeout_enforcer_no_timeout():
    te = TimeoutEnforcer()
    # Should not raise, just warn
    te.check_timeout()


def test_timeout_enforcer_with_timeout():
    te = TimeoutEnforcer(default_timeout_seconds=30)
    te.check_timeout(timeout_seconds=10)
