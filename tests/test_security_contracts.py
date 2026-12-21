"""Tests for security.contracts - Module 1: Normalized Security Contracts."""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from security.contracts import (
    AgentCredential,
    AgentIdentity,
    AgentIdentityStatus,
    AuthorizationResult,
    CredentialStatus,
    OrganizationIdentity,
    PermissionScope,
    PolicyDecision,
    SecurityContext,
    SecurityPrincipal,
    SecurityRequest,
    SecurityAuditEvent,
    create_authorization_result,
    create_security_context,
    create_security_request,
    new_event_id,
    new_request_id,
)


# ---------------------------------------------------------------------------
# OrganizationIdentity
# ---------------------------------------------------------------------------


def test_organization_identity_creation():
    org = OrganizationIdentity(
        organization_id="org-1",
        name="Test Organization",
        active=True,
    )
    assert org.organization_id == "org-1"
    assert org.name == "Test Organization"
    assert org.active is True
    assert org.created_at.tzinfo is not None


def test_organization_identity_rejects_empty_id():
    with pytest.raises(ValidationError):
        OrganizationIdentity(organization_id="", name="Test")


# ---------------------------------------------------------------------------
# AgentIdentity
# ---------------------------------------------------------------------------


def test_agent_identity_creation():
    agent = AgentIdentity(
        agent_id="agent-1",
        organization_id="org-1",
        name="Test Agent",
        role="tester",
        status=AgentIdentityStatus.ACTIVE,
    )
    assert agent.agent_id == "agent-1"
    assert agent.organization_id == "org-1"
    assert agent.status == AgentIdentityStatus.ACTIVE


def test_agent_identity_statuses():
    assert AgentIdentityStatus.REGISTERED.value == "registered"
    assert AgentIdentityStatus.ACTIVE.value == "active"
    assert AgentIdentityStatus.SUSPENDED.value == "suspended"
    assert AgentIdentityStatus.REVOKED.value == "revoked"


# ---------------------------------------------------------------------------
# AgentCredential
# ---------------------------------------------------------------------------


def test_agent_credential_creation():
    cred = AgentCredential(
        credential_id="cred-1",
        agent_id="agent-1",
        organization_id="org-1",
        credential_hash="a1b2c3d4",
        status=CredentialStatus.ACTIVE,
    )
    assert cred.credential_id == "cred-1"
    assert cred.status == CredentialStatus.ACTIVE


# ---------------------------------------------------------------------------
# SecurityPrincipal
# ---------------------------------------------------------------------------


def test_security_principal_creation():
    principal = SecurityPrincipal(
        agent_id="agent-1",
        organization_id="org-1",
        agent_name="Test Agent",
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id="cred-1",
    )
    assert principal.agent_id == "agent-1"
    assert principal.is_active is True
    assert principal.is_authenticated is True


def test_security_principal_not_active():
    principal = SecurityPrincipal(
        agent_id="agent-1",
        organization_id="org-1",
        agent_name="Test Agent",
        agent_role="tester",
        identity_status=AgentIdentityStatus.SUSPENDED,
        credential_id="cred-1",
    )
    assert principal.is_active is False


# ---------------------------------------------------------------------------
# SecurityContext
# ---------------------------------------------------------------------------


def test_security_context_creation():
    ctx = SecurityContext(
        request_id="req-1",
        agent_id="agent-1",
        organization_id="org-1",
    )
    assert ctx.request_id == "req-1"
    assert ctx.metadata == {}


# ---------------------------------------------------------------------------
# SecurityRequest
# ---------------------------------------------------------------------------


def test_security_request_creation():
    req = SecurityRequest(
        request_id="req-1",
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
    )
    assert req.scope == PermissionScope.TOOL_EXECUTE
    assert req.resource == "fetch_history"
    assert req.context == {}


def test_security_request_rejects_empty_resource():
    with pytest.raises(ValidationError):
        SecurityRequest(
            request_id="req-1",
            agent_id="agent-1",
            organization_id="org-1",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="",
        )


# ---------------------------------------------------------------------------
# AuthorizationResult
# ---------------------------------------------------------------------------


def test_authorization_result_allow():
    result = AuthorizationResult(
        request_id="req-1",
        decision=PolicyDecision.ALLOW,
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Allowed by policy",
    )
    assert result.is_allowed is True
    assert result.is_blocked is False
    assert result.requires_approval is False


def test_authorization_result_block():
    result = AuthorizationResult(
        request_id="req-1",
        decision=PolicyDecision.BLOCK,
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Blocked by policy",
    )
    assert result.is_blocked is True
    assert result.is_allowed is False


def test_authorization_result_require_approval():
    result = AuthorizationResult(
        request_id="req-1",
        decision=PolicyDecision.REQUIRE_APPROVAL,
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Approval required",
    )
    assert result.requires_approval is True
    assert result.is_allowed is False


# ---------------------------------------------------------------------------
# SecurityAuditEvent
# ---------------------------------------------------------------------------


def test_security_audit_event_creation():
    event = SecurityAuditEvent(
        request_id="req-1",
        agent_id="agent-1",
        organization_id="org-1",
        event_type="authentication_success",
        status="allowed",
    )
    assert event.event_id is not None
    assert event.event_type == "authentication_success"


# ---------------------------------------------------------------------------
# Factory functions
# ---------------------------------------------------------------------------


def test_new_request_id():
    id1 = new_request_id()
    id2 = new_request_id()
    assert id1 != id2
    assert len(id1) > 0


def test_new_event_id():
    id1 = new_event_id()
    id2 = new_event_id()
    assert id1 != id2


def test_create_security_request():
    req = create_security_request(
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.DATA_READ,
        resource="accounts",
    )
    assert req.agent_id == "agent-1"
    assert req.scope == PermissionScope.DATA_READ
    assert req.resource == "accounts"


def test_create_security_context():
    ctx = create_security_context(
        agent_id="agent-1",
        organization_id="org-1",
        request_id="req-1",
    )
    assert ctx.agent_id == "agent-1"
    assert ctx.request_id == "req-1"


def test_create_authorization_result():
    result = create_authorization_result(
        request_id="req-1",
        decision=PolicyDecision.ALLOW,
        agent_id="agent-1",
        organization_id="org-1",
        scope=PermissionScope.TOOL_EXECUTE,
        resource="fetch_history",
        reason="Allowed",
    )
    assert result.is_allowed is True
