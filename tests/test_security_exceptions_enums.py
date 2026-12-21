"""Tests for AgentGuard security exceptions and base enums."""

import pytest

import security
from security.enums import ApprovalStatus, PermissionScope, PolicyDecision
from security.exceptions import (
    AuthorizationBlockedError,
    IdentityVerificationError,
    InactiveAgentError,
    InvalidPolicyDefinitionError,
    PermissionDeniedError,
    PolicyConflictError,
    PolicyError,
    PolicyEvaluationError,
    SecurityError,
    ToolBoundaryExceededError,
    UnknownAgentError,
)


def test_exception_inheritance_hierarchy():
    """Verify that all security exceptions cleanly inherit from SecurityError."""
    assert issubclass(IdentityVerificationError, SecurityError)
    assert issubclass(UnknownAgentError, IdentityVerificationError)
    assert issubclass(InactiveAgentError, IdentityVerificationError)

    assert issubclass(PermissionDeniedError, SecurityError)
    assert issubclass(ToolBoundaryExceededError, PermissionDeniedError)

    assert issubclass(PolicyError, SecurityError)
    assert issubclass(InvalidPolicyDefinitionError, PolicyError)
    assert issubclass(PolicyConflictError, PolicyError)
    assert issubclass(PolicyEvaluationError, PolicyError)

    assert issubclass(AuthorizationBlockedError, SecurityError)


def test_authorization_blocked_error_attributes():
    """Verify AuthorizationBlockedError preserves message and decision_output."""
    dummy_decision = {"decision": "BLOCK", "reason": "Test block"}
    err = AuthorizationBlockedError("Action not permitted", decision_output=dummy_decision)

    assert str(err) == "Action not permitted"
    assert err.decision_output == dummy_decision

    # Without optional decision_output
    err_simple = AuthorizationBlockedError("Simple block")
    assert str(err_simple) == "Simple block"
    assert err_simple.decision_output is None


def test_policy_decision_enum():
    """Verify PolicyDecision enum members, string conversion, and string equality."""
    assert PolicyDecision.ALLOW == "ALLOW"
    assert PolicyDecision.BLOCK == "BLOCK"
    assert PolicyDecision.REQUIRE_APPROVAL == "REQUIRE_APPROVAL"

    assert PolicyDecision("ALLOW") is PolicyDecision.ALLOW
    assert PolicyDecision("BLOCK") is PolicyDecision.BLOCK
    assert PolicyDecision("REQUIRE_APPROVAL") is PolicyDecision.REQUIRE_APPROVAL

    with pytest.raises(ValueError):
        PolicyDecision("INVALID")


def test_permission_scope_enum():
    """Verify PermissionScope enum members."""
    assert PermissionScope.TOOL_EXECUTE == "tool:execute"
    assert PermissionScope.AGENT_DELEGATE == "agent:delegate"
    assert PermissionScope.DATA_READ == "data:read"
    assert PermissionScope.DATA_WRITE == "data:write"


def test_approval_status_enum():
    """Verify ApprovalStatus enum members."""
    assert ApprovalStatus.PENDING == "PENDING"
    assert ApprovalStatus.APPROVED == "APPROVED"
    assert ApprovalStatus.REJECTED == "REJECTED"
    assert ApprovalStatus.EXPIRED == "EXPIRED"


def test_package_exports():
    """Verify that security package exports all enums and exceptions."""
    expected_exports = [
        "ApprovalStatus",
        "AuthorizationBlockedError",
        "IdentityVerificationError",
        "InactiveAgentError",
        "InvalidPolicyDefinitionError",
        "PermissionDeniedError",
        "PermissionScope",
        "PolicyConflictError",
        "PolicyDecision",
        "PolicyError",
        "PolicyEvaluationError",
        "SecurityError",
        "ToolBoundaryExceededError",
        "UnknownAgentError",
    ]
    for item in expected_exports:
        assert hasattr(security, item)
