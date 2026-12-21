"""Tests for security.authorization_service - Module 7: Authorization Service."""

from datetime import datetime, timezone

import pytest

from agents.registry import AgentRegistry, AgentDefinition, AgentStatus
from security.authorization_service import AuthorizationService
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    PermissionScope,
    PolicyDecision,
    SecurityContext,
    SecurityPrincipal,
    SecurityRequest,
    create_security_context,
    create_security_request,
)
from security.engine import SecurityPolicyEngine, SecurityDecisionOutput
from security.identity import IdentityVerifier, PermissionRegistry
from security.identity_provider import AgentRegistryIdentityAdapter
from security.policy import PolicyRegistry, SecurityPolicy
from security.trust import TrustManager


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def agent_registry():
    reg = AgentRegistry()
    reg.register(
        AgentDefinition(
            agent_id="agent-1",
            name="Test Agent",
            role="tester",
            allowed_tools=["fetch_history"],
        )
    )
    reg.register(
        AgentDefinition(
            agent_id="agent-suspended",
            name="Suspended Agent",
            role="tester",
            allowed_tools=["fetch_history"],
            status=AgentStatus.SUSPENDED,
        )
    )
    return reg


@pytest.fixture
def identity_provider(agent_registry):
    return AgentRegistryIdentityAdapter(agent_registry)


@pytest.fixture
def permission_registry():
    reg = PermissionRegistry()
    reg.register_profile = None  # ensure clean
    from security.identity import AgentPermissionProfile, Permission

    reg.register(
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
    return reg


@pytest.fixture
def policy_registry():
    reg = PolicyRegistry()
    reg.register(
        SecurityPolicy(
            policy_id="policy-allow",
            name="Allow fetch_history",
            target_agents=("agent-1",),
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("fetch_history",),
            decision=PolicyDecision.ALLOW,
        )
    )
    reg.register(
        SecurityPolicy(
            policy_id="policy-block",
            name="Block everything",
            target_agents=("*",),
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("*",),
            decision=PolicyDecision.BLOCK,
            priority=200,
        )
    )
    return reg


@pytest.fixture
def engine(identity_provider, permission_registry, policy_registry):
    return SecurityPolicyEngine(
        identity_provider=identity_provider,
        permission_registry=permission_registry,
        policy_registry=policy_registry,
    )


@pytest.fixture
def trust_manager():
    return TrustManager()


@pytest.fixture
def identity_verifier(identity_provider, permission_registry):
    return IdentityVerifier(identity_provider, permission_registry)


@pytest.fixture
def authz_service(engine, identity_verifier, trust_manager):
    return AuthorizationService(
        engine=engine,
        identity_verifier=identity_verifier,
        trust_manager=trust_manager,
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


@pytest.fixture
def sec_request():
    return create_security_request(
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )


# ---------------------------------------------------------------------------
# AuthorizationService tests
# ---------------------------------------------------------------------------


def test_authorize_allow(authz_service, principal, sec_request):
    result = authz_service.authorize(principal=principal, request=sec_request)
    assert isinstance(result, AuthorizationResult)
    # With block policy at higher priority, this should be BLOCK
    assert result.decision == PolicyDecision.BLOCK


def test_authorize_block_with_higher_priority_policy(authz_service, principal):
    # Block policy has priority 200, allow policy has priority 100
    # So block wins
    sec_req = create_security_request(
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )
    result = authz_service.authorize(principal=principal, request=sec_req)
    assert result.is_blocked is True


def test_authorize_suspended_agent(authz_service, agent_registry, permission_registry, policy_registry, engine, trust_manager, identity_verifier):
    service = AuthorizationService(
        engine=engine,
        identity_verifier=identity_verifier,
        trust_manager=trust_manager,
    )
    suspended_principal = SecurityPrincipal(
        agent_id="agent-suspended",
        organization_id="org-1",
        agent_name="Suspended Agent",
        agent_role="tester",
        identity_status=AgentIdentityStatus.SUSPENDED,
        credential_id="cred-2",
    )
    sec_req = create_security_request(
        agent_id="agent-suspended",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )
    result = service.authorize(principal=suspended_principal, request=sec_req)
    assert result.is_blocked is True


def test_authorize_organization_mismatch(authz_service, principal):
    sec_req = create_security_request(
        agent_id="agent-1",
        organization_id="other-org",  # different from principal's org
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )
    result = authz_service.authorize(principal=principal, request=sec_req)
    assert result.is_blocked is True
    assert "Organization mismatch" in result.reason


def test_authorize_unknown_principal():
    # A principal not in the registry should be blocked
    reg = AgentRegistry()
    reg.register(
        AgentDefinition(
            agent_id="agent-1",
            name="Agent",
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
            policy_id="pol-1",
            name="Allow",
            target_agents=("agent-1",),
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("fetch_history",),
            decision=PolicyDecision.ALLOW,
        )
    )
    eng = SecurityPolicyEngine(
        identity_provider=id_provider,
        permission_registry=perm_reg,
        policy_registry=pol_reg,
    )
    iv = IdentityVerifier(id_provider, perm_reg)
    tm = TrustManager()
    svc = AuthorizationService(engine=eng, identity_verifier=iv, trust_manager=tm)

    unknown_principal = SecurityPrincipal(
        agent_id="unknown-agent",
        organization_id="org-1",
        agent_name="Unknown",
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id="cred-unknown",
    )
    sec_req = create_security_request(
        agent_id="unknown-agent",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )
    result = svc.authorize(principal=unknown_principal, request=sec_req)
    assert result.is_blocked is True


def test_authorize_result_is_frozen(authz_service, principal, sec_request):
    result = authz_service.authorize(principal=principal, request=sec_request)
    # Pydantic frozen models should prevent modification
    with pytest.raises(Exception):
        result.decision = PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# AuthorizationService with audit hook
# ---------------------------------------------------------------------------


def test_authorize_with_audit_hook(authz_service, principal, sec_request):
    audit_events = []

    def audit_hook(payload):
        audit_events.append(payload)

    authz_service._audit_hook = audit_hook
    result = authz_service.authorize(principal=principal, request=sec_request)
    assert len(audit_events) == 1
    assert audit_events[0]["request_id"] == result.request_id
    assert audit_events[0]["decision"] == result.decision.value
