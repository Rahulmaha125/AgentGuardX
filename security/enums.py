"""Base enums for the AgentGuard security system."""

from enum import Enum


class PolicyDecision(str, Enum):
    """Supported decision outcomes emitted by the Security Policy Engine."""

    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class PermissionScope(str, Enum):
    """Standardized scopes for permissions and policy targeting."""

    TOOL_EXECUTE = "tool:execute"
    AGENT_DELEGATE = "agent:delegate"
    DATA_READ = "data:read"
    DATA_WRITE = "data:write"


class ApprovalStatus(str, Enum):
    """Lifecycle status for human-in-the-loop approval tickets."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
