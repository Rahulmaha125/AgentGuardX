"""AgentGuard Python SDK exception hierarchy.

All SDK exceptions inherit from ``AgentGuardError`` for deterministic
exception handling across the platform.
"""

from typing import Any, Optional


class AgentGuardError(Exception):
    """Base exception for all AgentGuard SDK errors."""


class AgentGuardConfigurationError(AgentGuardError):
    """Raised when SDK configuration is invalid or incomplete."""


class AgentGuardAuthenticationError(AgentGuardError):
    """Raised when caller authentication fails."""

    def __init__(self, message: str, reason_code: str = "authentication_failed"):
        super().__init__(message)
        self.reason_code = reason_code


class AgentGuardAuthorizationError(AgentGuardError):
    """Raised when authorization evaluation fails (not a policy decision)."""

    def __init__(self, message: str, reason_code: str = "authorization_failed"):
        super().__init__(message)
        self.reason_code = reason_code


class AgentGuardBlockedError(AgentGuardError):
    """Raised when authorization decision is BLOCK.

    The protected action must not be executed.
    """

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        reason: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.reason = reason


class AgentGuardApprovalRequiredError(AgentGuardError):
    """Raised when authorization decision is REQUIRE_APPROVAL.

    The protected action must not proceed until human approval is verified.
    """

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        reason: Optional[str] = None,
        required_role: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.reason = reason
        self.required_role = required_role


class AgentGuardConnectionError(AgentGuardError):
    """Raised when the SDK cannot connect to a remote AgentGuard endpoint."""


class AgentGuardTimeoutError(AgentGuardError):
    """Raised when an operation exceeds its configured timeout."""


class AgentGuardIntegrationError(AgentGuardError):
    """Raised when a framework adapter integration fails."""


class AgentGuardInvalidRequestError(AgentGuardError):
    """Raised when an SDK request is malformed or invalid."""
