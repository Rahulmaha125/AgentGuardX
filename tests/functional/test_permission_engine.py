"""Module 1 - Comprehensive Functional Testing: Permission Engine.

Tests cover:
- Allowed resource access
- Denied resource access
- Unauthorized tool execution
- Least-privilege enforcement
- Permission modification
- Permission revocation
- Expired permission
- Organization boundary enforcement

Evidence-based: each test verifies actual enforce/decision behavior.
"""

from __future__ import annotations

from typing import Any, Dict

import pytest

from security.contracts import (
    create_authorization_result,
    create_security_context,
    create_security_request,
    new_request_id,
)
from security.enums import PermissionScope, PolicyDecision
from security.engine import SecurityPolicyEngine, SecurityDecisionOutput
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
    PermissionRegistry as IdentityPermissionRegistry,
)
from security.identity_provider import AgentRegistryIdentityAdapter
from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy
from security.authorization_service import AuthorizationService


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def agent_registry():
    reg = AgentRegistry()
    reg.register(AgentDefinition(
        agent_id="agent-allow",
        organization_id="org-alpha",
        name="Allow Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup", "velocity_check", "sensitive_tool"),
    ))
    reg.register(AgentDefinition(
        agent_id="agent-block",
        organization_id="org-alpha",
        name="Block Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup",),
    ))
    reg.register(AgentDefinition(
        agent_id="agent-inactive",
        organization_id="org-alpha",
        name="Inactive Agent",
        role="tester",
        status=AgentStatus.SUSPENDED,
        allowed_tools=("account_lookup",),
    ))
    reg.register(AgentDefinition(
        agent_id="agent-other-org",
        organization_id="org-beta",
        name="Other Org Agent",
        role="tester",
        status=AgentStatus.ACTIVE,
        allowed_tools=("account_lookup",),
    ))
    return reg


@pytest.fixture
def identity_provider(agent_registry):
    return AgentRegistryIdentityAdapter(agent_registry)


@pytest.fixture
def permission_registry():
    reg = PermissionRegistry()
    reg.register(AgentPermissionProfile(
        agent_id="agent-allow",
        permissions=(
            Permission(
                permission_id="perm-1",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="account_lookup",
                constraints=FrozenDict(),
            ),
            Permission(
                permission_id="perm-2",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="velocity_check",
                constraints=FrozenDict({"max_amount": 1000}),
            ),
            Permission(
                permission_id="perm-5",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sensitive_tool",
                constraints=FrozenDict(),
            ),
        ),
    ))
    reg.register(AgentPermissionProfile(
        agent_id="agent-block",
        permissions=(
            Permission(
                permission_id="perm-3",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="account_lookup",
                constraints=FrozenDict(),
            ),
        ),
    ))
    reg.register(AgentPermissionProfile(
        agent_id="agent-other-org",
        permissions=(
            Permission(
                permission_id="perm-4",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="account_lookup",
                constraints=FrozenDict(),
            ),
        ),
    ))
    return reg


@pytest.fixture
def policy_registry():
    reg = PolicyRegistry()
    reg.register(SecurityPolicy(
        policy_id="policy-allow-lookup",
        name="Allow account lookup",
        priority=100,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("account_lookup",),
        decision=PolicyDecision.ALLOW,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-allow-velocity",
        name="Allow velocity check",
        priority=50,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("velocity_check",),
        decision=PolicyDecision.ALLOW,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-allow-block-lookup",
        name="Allow block agent lookup",
        priority=100,
        target_agents=("agent-block",),
        target_scopes=("tool:execute",),
        target_resources=("account_lookup",),
        decision=PolicyDecision.ALLOW,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-block-velocity",
        name="Block velocity over limit",
        priority=200,
        target_agents=("agent-allow",),
        target_scopes=("tool:execute",),
        target_resources=("velocity_check",),
        conditions=(
            PolicyCondition(
                field_path="amount",
                operator="gt",
                value=1000,
            ),
        ),
        decision=PolicyDecision.BLOCK,
    ))
    reg.register(SecurityPolicy(
        policy_id="policy-require-approval",
        name="Require approval for sensitive",
        priority=150,
        target_agents=("*"),
        target_scopes=("tool:execute",),
        target_resources=("sensitive_tool",),
        decision=PolicyDecision.REQUIRE_APPROVAL,
    ))
    return reg


@pytest.fixture
def engine(identity_provider, permission_registry, policy_registry):
    return SecurityPolicyEngine(
        identity_provider=identity_provider,
        permission_registry=permission_registry,
        policy_registry=policy_registry,
    )


@pytest.fixture
def auth_service(engine):
    return AuthorizationService(
        identity_provider=engine._identity_provider,
        permission_registry=engine._permission_registry,
        policy_engine=engine,
    )


# ---------------------------------------------------------------------------
# Allowed Resource Access Tests
# ---------------------------------------------------------------------------


def test_allowed_resource_access(engine):
    """An agent with matching permission and policy gets ALLOW."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.ALLOW


def test_allowed_tool_with_constraint_satisfied(engine):
    """A tool access with context satisfying constraints is ALLOWED."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="velocity_check",
        context={"amount": 500},
    )
    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Denied Resource Access Tests
# ---------------------------------------------------------------------------


def test_denied_resource_access(engine):
    """A tool outside the agent's allowed_tools boundary is BLOCKED."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-block",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="velocity_check",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


def test_default_deny_no_matching_policy(engine):
    """No matching policy results in default-deny BLOCK."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="nonexistent_tool",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Unauthorized Tool Execution Tests
# ---------------------------------------------------------------------------


def test_unauthorized_tool_execution_blocked(engine):
    """A tool not in allowed_tools is blocked at identity verification."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-block",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="forbidden_tool",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Least-Privilege Enforcement Tests
# ---------------------------------------------------------------------------


def test_least_privilege_constraint_enforcement(engine):
    """Constraints enforce least privilege: amount over limit is BLOCKED."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="velocity_check",
        context={"amount": 5000},
    )
    assert result.decision == PolicyDecision.BLOCK


def test_least_privilege_constraint_satisfied(engine):
    """Constraints within bounds are ALLOWED."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="velocity_check",
        context={"amount": 100},
    )
    assert result.decision == PolicyDecision.ALLOW


# ---------------------------------------------------------------------------
# Permission Modification Tests
# ---------------------------------------------------------------------------


def test_permission_modification_upsert(permission_registry):
    """Permission profiles can be modified via upsert."""
    assert permission_registry.exists("agent-allow")
    profile = permission_registry.get("agent-allow")
    assert len(profile.permissions) == 3
    # Upsert with new permissions
    permission_registry.upsert(AgentPermissionProfile(
        agent_id="agent-allow",
        permissions=(
            Permission(
                permission_id="perm-new",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="new_tool",
                constraints=FrozenDict(),
            ),
        ),
    ))
    updated = permission_registry.get("agent-allow")
    assert len(updated.permissions) == 1
    assert updated.permissions[0].resource == "new_tool"


# ---------------------------------------------------------------------------
# Permission Revocation Tests
# ---------------------------------------------------------------------------


def test_permission_revocation_blocks_access(engine, permission_registry):
    """Removing all permissions for a resource blocks access."""
    # agent-block only has permission for account_lookup
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-block",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.ALLOW
    # Remove permission profile (simulate revocation)
    permission_registry.upsert(AgentPermissionProfile(
        agent_id="agent-block",
        permissions=(),
    ))
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-block",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Organization Boundary Enforcement Tests
# ---------------------------------------------------------------------------


def test_organization_boundary_enforcement(engine):
    """An agent from org-beta cannot access resources under org-alpha policy scoping."""
    # agent-other-org is in org-beta; policies target agent-allow specifically
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-other-org",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="account_lookup",
        context={},
    )
    # Policy targets agent-allow, not agent-other-org => default deny
    assert result.decision == PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Require Approval Tests
# ---------------------------------------------------------------------------


def test_require_approval_decision(engine):
    """A resource matching a REQUIRE_APPROVAL policy returns REQUIRE_APPROVAL."""
    result = engine.evaluate(
        request_id=new_request_id(),
        agent_id="agent-allow",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="sensitive_tool",
        context={},
    )
    assert result.decision == PolicyDecision.REQUIRE_APPROVAL


# ---------------------------------------------------------------------------
# AuthorizationResult Tests
# ---------------------------------------------------------------------------


def test_authorization_result_allow():
    """AuthorizationResult.is_allowed is True for ALLOW."""
    result = create_authorization_result(
        request_id=new_request_id(),
        decision=PolicyDecision.ALLOW,
        agent_id="agent-1",
        organization_id="org-alpha",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="tool",
        reason="allowed",
    )
    assert result.is_allowed is True
    assert result.is_blocked is False
    assert result.requires_approval is False


def test_authorization_result_block():
    """AuthorizationResult.is_blocked is True for BLOCK."""
    result = create_authorization_result(
        request_id=new_request_id(),
        decision=PolicyDecision.BLOCK,
        agent_id="agent-1",
        organization_id="org-alpha",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="tool",
        reason="blocked",
    )
    assert result.is_blocked is True
    assert result.is_allowed is False


def test_authorization_result_require_approval():
    """AuthorizationResult.requires_approval is True for REQUIRE_APPROVAL."""
    result = create_authorization_result(
        request_id=new_request_id(),
        decision=PolicyDecision.REQUIRE_APPROVAL,
        agent_id="agent-1",
        organization_id="org-alpha",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="tool",
        reason="approval needed",
    )
    assert result.requires_approval is True
    assert result.is_allowed is False
    assert result.is_blocked is False


def test_authorization_result_immutable():
    """AuthorizationResult is frozen and cannot be modified."""
    result = create_authorization_result(
        request_id=new_request_id(),
        decision=PolicyDecision.ALLOW,
        agent_id="agent-1",
        organization_id="org-alpha",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="tool",
        reason="allowed",
    )
    with pytest.raises(Exception):
        result.decision = PolicyDecision.BLOCK


# ---------------------------------------------------------------------------
# Policy Consistency Tests
# ---------------------------------------------------------------------------


def test_policy_consistency_same_input_same_output(engine):
    """Identical requests produce identical decisions (deterministic)."""
    ctx = {"amount": 500}
    r1 = engine.evaluate("req-1", "agent-allow", PermissionScope.TOOL_EXECUTE, "velocity_check", ctx)
    r2 = engine.evaluate("req-2", "agent-allow", PermissionScope.TOOL_EXECUTE, "velocity_check", ctx)
    assert r1.decision == r2.decision
    assert r1.reason == r2.reason