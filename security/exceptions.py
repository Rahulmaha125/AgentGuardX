"""AgentGuard security exception hierarchy.

All security-related exceptions inherit from ``SecurityError`` to provide
deterministic, traceable exception handling across the platform.
"""

from typing import Any, Optional


class SecurityError(Exception):
    """Base exception for all security-related errors in AgentGuard."""


# ---------------------------------------------------------------------------
# Identity & Verification Exceptions
# ---------------------------------------------------------------------------

class IdentityVerificationError(SecurityError):
    """Base exception for agent identity verification failures."""


class UnknownAgentError(IdentityVerificationError):
    """Raised when an agent identifier is not found in the AgentRegistry."""


class InactiveAgentError(IdentityVerificationError):
    """Raised when an agent is found in the registry but has an inactive status."""


# ---------------------------------------------------------------------------
# Permission & Boundary Exceptions
# ---------------------------------------------------------------------------

class PermissionDeniedError(SecurityError):
    """Raised when an agent lacks the explicit permission to perform an action."""


class ToolBoundaryExceededError(PermissionDeniedError):
    """Raised when a requested tool is not within the agent's registered allowed_tools."""


# ---------------------------------------------------------------------------
# Policy & Evaluation Exceptions
# ---------------------------------------------------------------------------

class PolicyError(SecurityError):
    """Base exception for policy configuration and evaluation errors."""


class InvalidPolicyDefinitionError(PolicyError):
    """Raised when a policy definition is structurally invalid or malformed."""


class PolicyConflictError(PolicyError, ValueError):
    """Raised when conflicting policies cannot be resolved deterministically or on duplicate registration."""


class PolicyNotFoundError(PolicyError, KeyError):
    """Raised when a policy identifier is not found in the PolicyRegistry."""


class PolicyEvaluationError(PolicyError):
    """Raised when an unexpected internal error occurs during policy evaluation."""


# ---------------------------------------------------------------------------
# Gateway & Authorization Exceptions
# ---------------------------------------------------------------------------

class AuthorizationBlockedError(SecurityError):
    """Raised at the execution gateway when a tool/action execution is blocked.

    Attributes
    ----------
    decision_output: Optional[Any]
        Structured SecurityDecisionOutput or audit record associated with
        the blocked decision.
    """

    def __init__(self, message: str, decision_output: Optional[Any] = None) -> None:
        super().__init__(message)
        self.decision_output = decision_output
