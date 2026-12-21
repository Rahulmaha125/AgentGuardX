"""AgentGuard Security Package.

Provides a deterministic security runtime:
- Exceptions: Structured security error hierarchy.
- Enums: PolicyDecision, PermissionScope, ApprovalStatus.
- Identity & Permissions: Permission, AgentPermissionProfile, PermissionRegistry, IdentityVerifier.
- Policies: PolicyCondition, SecurityPolicy, PolicyRegistry.
- Policy Engine: SecurityPolicyEngine, SecurityDecisionOutput, ApprovalRequirement.
"""

from security.engine import (
    ApprovalRequirement,
    SecurityDecisionOutput,
    SecurityPolicyEngine,
    evaluate_condition,
    resolve_field_path,
    sanitize_context,
)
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
    PolicyNotFoundError,
    SecurityError,
    ToolBoundaryExceededError,
    UnknownAgentError,
)
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerificationResult,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
    freeze_data,
)
from security.policy import (
    PolicyCondition,
    PolicyRegistry,
    SecurityPolicy,
    SUPPORTED_OPERATORS,
)

__all__ = [
    "AgentPermissionProfile",
    "ApprovalRequirement",
    "ApprovalStatus",
    "AuthorizationBlockedError",
    "FrozenDict",
    "IdentityVerificationResult",
    "IdentityVerifier",
    "InactiveAgentError",
    "InvalidPolicyDefinitionError",
    "Permission",
    "PermissionDeniedError",
    "PermissionRegistry",
    "PermissionScope",
    "PolicyCondition",
    "PolicyConflictError",
    "PolicyDecision",
    "PolicyError",
    "PolicyEvaluationError",
    "PolicyNotFoundError",
    "PolicyRegistry",
    "SUPPORTED_OPERATORS",
    "SecurityDecisionOutput",
    "SecurityError",
    "SecurityPolicy",
    "SecurityPolicyEngine",
    "ToolBoundaryExceededError",
    "UnknownAgentError",
    "evaluate_condition",
    "freeze_data",
    "resolve_field_path",
    "sanitize_context",
]
