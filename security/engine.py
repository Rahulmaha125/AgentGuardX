"""Deterministic Security Policy Engine for AgentGuard.

This module provides the central evaluation runtime coordinating:
1. Agent identity verification, active status, allowed_tools boundaries, and explicit permissions.
2. Declarative administrative security policies with deterministic priority ordering and conflict resolution.
3. Fail-closed default-deny authorization decisions.

SECURITY ARCHITECTURE NOTE:
---------------------------
The SecurityPolicyEngine is purely deterministic. An LLM NEVER decides whether
an action or tool execution is authorized. Evaluation relies strictly on registered
agent boundaries, explicit permission grants, and administrative policy definitions.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from pydantic import BaseModel, Field, field_validator

from core.logging import get_logger
from security.enums import PermissionScope, PolicyDecision
from security.identity import (
    FrozenDict,
    IdentityVerificationResult,
    IdentityVerifier,
    PermissionRegistry,
    freeze_data,
)
from security.identity_provider import AgentIdentityProvider
from security.policy import PolicyCondition, PolicyRegistry, SecurityPolicy

logger = get_logger("security.engine")


# ---------------------------------------------------------------------------
# Sensitive Keys for Context Sanitization
# ---------------------------------------------------------------------------

SENSITIVE_KEY_PATTERNS = {
    "api_key",
    "secret",
    "password",
    "token",
    "credential",
    "private_key",
    "auth",
    "authorization",
}


def _sanitize_value(val: Any) -> Any:
    """Helper to recursively sanitize nested mappings and sequence structures."""
    if isinstance(val, Mapping):
        return sanitize_context(val)
    elif isinstance(val, (list, tuple, set)):
        items = [_sanitize_value(item) for item in val]
        if isinstance(val, tuple):
            return tuple(items)
        elif isinstance(val, set):
            try:
                return set(items)
            except TypeError:
                return tuple(items)
        return items
    return val


def sanitize_context(context: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Recursively redact sensitive credential keys from context before snapshotting."""
    if not context or not isinstance(context, Mapping):
        return {}
    sanitized: Dict[str, Any] = {}
    for k, v in context.items():
        k_str = str(k).lower()
        if any(pat in k_str for pat in SENSITIVE_KEY_PATTERNS):
            sanitized[str(k)] = "[REDACTED]"
        else:
            sanitized[str(k)] = _sanitize_value(v)
    return sanitized


# ---------------------------------------------------------------------------
# ApprovalRequirement Model
# ---------------------------------------------------------------------------

class ApprovalRequirement(BaseModel):
    """Details generated when an action triggers a REQUIRE_APPROVAL decision.

    Attributes
    ----------
    ticket_id: Optional[str]
        Optional approval ticket identifier (must be non-empty if provided).
    required_role: str
        Role authorized to grant human approval (e.g., 'security_admin').
    reason: str
        Grounded explanation of why approval is required.
    """

    model_config = {"frozen": True}

    ticket_id: Optional[str] = Field(default=None, description="Optional approval ticket identifier")
    required_role: str = Field(..., description="Role required to authorize approval")
    reason: str = Field(..., description="Traceable rationale for requiring approval")

    @field_validator("required_role", "reason")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("ticket_id")
    @classmethod
    def _validate_ticket_id(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            if not v or not v.strip():
                raise ValueError("ticket_id, if provided, must be a non-empty string")
            return v.strip()
        return None


# ---------------------------------------------------------------------------
# SecurityDecisionOutput Model
# ---------------------------------------------------------------------------

class SecurityDecisionOutput(BaseModel):
    """Structured, immutable audit record emitted for every authorization evaluation.

    Attributes
    ----------
    request_id: str
        Identifier linking the decision to the originating workflow request.
    decision: PolicyDecision
        Final deterministic outcome: ALLOW, BLOCK, or REQUIRE_APPROVAL.
    agent_id: str
        Identifier of the agent requesting authorization.
    scope: PermissionScope
        Requested action scope.
    resource: str
        Requested target tool or resource.
    policy_id: Optional[str]
        Identifier of the matching policy dictating the decision, if applicable.
    reason: str
        Traceable, human-readable rationale for the decision.
    timestamp: datetime
        UTC timezone-aware timestamp when the decision was resolved.
    approval_requirement: Optional[ApprovalRequirement]
        Populated if decision is REQUIRE_APPROVAL; otherwise None.
    context_snapshot: FrozenDict
        Sanitized, recursively frozen snapshot of context parameters.
    """

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    request_id: str = Field(..., description="Unique request identifier")
    decision: PolicyDecision = Field(..., description="Evaluation outcome: ALLOW, BLOCK, REQUIRE_APPROVAL")
    agent_id: str = Field(..., description="Agent identifier evaluated")
    scope: PermissionScope = Field(..., description="Requested scope")
    resource: str = Field(..., description="Target tool or resource")
    policy_id: Optional[str] = Field(None, description="Triggering policy ID, if any")
    reason: str = Field(..., description="Grounded explanation of decision")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the decision",
    )
    approval_requirement: Optional[ApprovalRequirement] = Field(
        None, description="Approval details if decision is REQUIRE_APPROVAL"
    )
    context_snapshot: FrozenDict = Field(
        default_factory=FrozenDict,
        description="Sanitized, recursively frozen snapshot of context parameters",
    )

    @field_validator("request_id", "agent_id", "resource", "reason")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("scope", mode="before")
    @classmethod
    def _validate_scope(cls, v: Any) -> PermissionScope:
        if isinstance(v, str):
            try:
                return PermissionScope(v)
            except ValueError as exc:
                raise ValueError(f"Invalid scope '{v}'") from exc
        elif isinstance(v, PermissionScope):
            return v
        raise ValueError(f"Invalid scope type: {type(v).__name__}")

    @field_validator("decision", mode="before")
    @classmethod
    def _validate_decision(cls, v: Any) -> PolicyDecision:
        if isinstance(v, str):
            try:
                return PolicyDecision(v)
            except ValueError as exc:
                raise ValueError(f"Invalid policy decision '{v}'") from exc
        elif isinstance(v, PolicyDecision):
            return v
        raise ValueError(f"Invalid decision type: {type(v).__name__}")

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc_timestamp(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("context_snapshot", mode="before")
    @classmethod
    def _freeze_context_snapshot(cls, v: Any) -> FrozenDict:
        if v is None:
            return FrozenDict()
        if not isinstance(v, (dict, Mapping)):
            raise ValueError("context_snapshot must be a mapping/dict")
        return freeze_data(sanitize_context(v))


# ---------------------------------------------------------------------------
# Policy Condition Evaluator
# ---------------------------------------------------------------------------

def resolve_field_path(context: Mapping[str, Any], field_path: str) -> Tuple[bool, Any]:
    """Safely traverse a dotted path in a nested context dictionary.

    Returns (True, value) if path exists, or (False, None) if missing.
    Never raises KeyError or AttributeError.
    """
    if not isinstance(context, Mapping):
        return False, None

    parts = field_path.split(".")
    current: Any = context
    for part in parts:
        if isinstance(current, Mapping):
            if part in current:
                current = current[part]
            else:
                return False, None
        elif hasattr(current, part):
            current = getattr(current, part)
        else:
            return False, None
    return True, current


def evaluate_condition(condition: PolicyCondition, context: Optional[Mapping[str, Any]]) -> bool:
    """Deterministically evaluate a single PolicyCondition against context.

    Safety rules:
    - Missing paths fail closed (return False).
    - Boolean values are strictly rejected as numeric operands for gt/gte/lt/lte.
    - Equality comparisons between bool and numbers (e.g. True == 1) strictly return False.
    - Any type mismatch or comparison error returns False (fail closed).
    """
    if context is None or not isinstance(context, Mapping):
        return False

    path_found, actual_val = resolve_field_path(context, condition.field_path)
    if not path_found:
        return False

    op = condition.operator
    expected = condition.value

    try:
        if op == "eq":
            # Guard against Python's True == 1 and False == 0 equivalence
            if isinstance(actual_val, bool) != isinstance(expected, bool):
                return False
            return bool(actual_val == expected)

        elif op == "neq":
            if isinstance(actual_val, bool) != isinstance(expected, bool):
                return True
            return bool(actual_val != expected)

        elif op in {"gt", "gte", "lt", "lte"}:
            # Strictly reject bools as numeric operands
            if isinstance(actual_val, bool) or isinstance(expected, bool):
                return False
            if not isinstance(actual_val, (int, float)) or not isinstance(expected, (int, float)):
                return False

            if op == "gt":
                return bool(actual_val > expected)
            elif op == "gte":
                return bool(actual_val >= expected)
            elif op == "lt":
                return bool(actual_val < expected)
            elif op == "lte":
                return bool(actual_val <= expected)

        elif op == "in":
            if not isinstance(expected, (tuple, list, set, frozenset, FrozenDict, Mapping)):
                return False
            # Prevent bool from matching 1/0 inside collections unless bool is explicitly in expected
            if isinstance(actual_val, bool):
                return any(item is actual_val for item in expected)
            return bool(actual_val in expected)

        elif op == "not_in":
            if not isinstance(expected, (tuple, list, set, frozenset, FrozenDict, Mapping)):
                return False
            if isinstance(actual_val, bool):
                return not any(item is actual_val for item in expected)
            return bool(actual_val not in expected)

        return False

    except Exception:
        # Absolute fail-closed safety for any unexpected comparison failure
        return False


def matches_target(target_collection: Sequence[str], candidate: str) -> bool:
    """Check if a candidate matches an explicit collection of targets or '*' wildcard."""
    for item in target_collection:
        if item == "*" or item == candidate:
            return True
    return False


# ---------------------------------------------------------------------------
# SecurityPolicyEngine
# ---------------------------------------------------------------------------

class SecurityPolicyEngine:
    """Deterministic Security Policy Engine for AgentGuard.

    Coordinates identity and permission pre-checks, declarative policy matching,
    deterministic priority precedence, and fail-closed resolution.
    """

    def __init__(
        self,
        identity_provider: Optional[AgentIdentityProvider] = None,
        permission_registry: Optional[PermissionRegistry] = None,
        policy_registry: Optional[PolicyRegistry] = None,
        identity_verifier: Optional[IdentityVerifier] = None,
        *,
        agent_registry: Optional[Any] = None,
    ) -> None:
        # Backward compatibility: accept agent_registry as a deprecated alias
        # for identity_provider. AgentRegistry structurally satisfies the
        # AgentIdentityProvider protocol.
        if identity_provider is None and agent_registry is not None:
            from security.identity_provider import AgentRegistryIdentityAdapter

            identity_provider = AgentRegistryIdentityAdapter(agent_registry)
        elif identity_provider is not None and agent_registry is not None:
            raise ValueError(
                "Provide either identity_provider or agent_registry, not both"
            )

        if identity_provider is None:
            raise ValueError(
                "identity_provider (or deprecated agent_registry) is required"
            )
        if permission_registry is None:
            raise ValueError("permission_registry is required")
        if policy_registry is None:
            raise ValueError("policy_registry is required")

        self._identity_provider = identity_provider
        self._permission_registry = permission_registry
        self._policy_registry = policy_registry
        self._identity_verifier = identity_verifier or IdentityVerifier(
            identity_provider, permission_registry
        )

    def evaluate(
        self,
        request_id: str,
        agent_id: str,
        scope: Union[PermissionScope, str],
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> SecurityDecisionOutput:
        """Evaluate an authorization request and return a structured SecurityDecisionOutput.

        Resolution Sequence:
        1. Input validation.
        2. Identity and permission verification via IdentityVerifier.
           If verification fails, returns BLOCK immediately.
        3. Policy matching: filters enabled policies matching agent, scope, and resource,
           evaluating all conditions.
        4. Default-deny: If no matching policy allows the action, returns BLOCK.
        5. Precedence: Group by highest numerical priority.
        6. Restrictive tie-breaking at equal priority: BLOCK > REQUIRE_APPROVAL > ALLOW.
        7. Fail-closed: Unexpected internal errors return BLOCK. Never returns ALLOW on error.
        """
        # Validate request parameters safely
        clean_request_id = (
            str(request_id).strip()
            if isinstance(request_id, str) and request_id.strip()
            else "unknown-request"
        )
        clean_agent_id = str(agent_id).strip() if isinstance(agent_id, str) else ""
        clean_resource = str(resource).strip() if isinstance(resource, str) else ""

        # Safe fallback representations for SecurityDecisionOutput schema validation
        output_agent_id = clean_agent_id or "unknown"
        output_resource = clean_resource or "unknown"

        frozen_context = freeze_data(sanitize_context(context))

        # Validate scope: reject unknown scope strings or unsupported types without coercion
        scope_enum: PermissionScope
        if isinstance(scope, PermissionScope):
            scope_enum = scope
        elif isinstance(scope, str):
            clean_scope_str = scope.strip()
            try:
                scope_enum = PermissionScope(clean_scope_str)
            except ValueError:
                return SecurityDecisionOutput(
                    request_id=clean_request_id,
                    decision=PolicyDecision.BLOCK,
                    agent_id=output_agent_id,
                    # Safe metadata placeholder only for the rejected BLOCK schema; never used for authorization
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource=output_resource,
                    policy_id=None,
                    reason=f"Invalid scope '{scope}': unrecognized PermissionScope",
                    context_snapshot=frozen_context,
                )
        else:
            return SecurityDecisionOutput(
                request_id=clean_request_id,
                decision=PolicyDecision.BLOCK,
                agent_id=output_agent_id,
                # Safe metadata placeholder only for the rejected BLOCK schema; never used for authorization
                scope=PermissionScope.TOOL_EXECUTE,
                resource=output_resource,
                policy_id=None,
                reason=f"Unsupported scope type: {type(scope).__name__}",
                context_snapshot=frozen_context,
            )

        try:
            # 1. Identity Pre-checks (Existence, Active status, allowed_tools, Permissions)
            identity_result: IdentityVerificationResult = self._identity_verifier.verify(
                agent_id=clean_agent_id,
                scope=scope_enum,
                resource=clean_resource,
                context=context,
            )

            if not identity_result.is_valid:
                return SecurityDecisionOutput(
                    request_id=clean_request_id,
                    decision=PolicyDecision.BLOCK,
                    agent_id=output_agent_id,
                    scope=scope_enum,
                    resource=output_resource,
                    policy_id=None,
                    reason=f"Identity/Permission verification failed: {identity_result.reason}",
                    context_snapshot=frozen_context,
                )

            # 2. Retrieve enabled policies (already sorted by priority DESC, policy_id ASC)
            enabled_policies = self._policy_registry.list_policies(enabled_only=True)

            # 3. Match policies against targets and evaluate all conditions
            matching_policies: List[SecurityPolicy] = []
            for policy in enabled_policies:
                # Match agent target
                if not matches_target(policy.target_agents, clean_agent_id):
                    continue

                # Match scope target
                if not matches_target(policy.target_scopes, scope_enum.value):
                    continue

                # Match resource target
                if not matches_target(policy.target_resources, clean_resource):
                    continue

                # Evaluate all conditions (AND logic)
                all_conditions_met = True
                for condition in policy.conditions:
                    if not evaluate_condition(condition, context):
                        all_conditions_met = False
                        break

                if all_conditions_met:
                    matching_policies.append(policy)

            # 4. Default-Deny: If no policy matched, deny by default
            if not matching_policies:
                return SecurityDecisionOutput(
                    request_id=clean_request_id,
                    decision=PolicyDecision.BLOCK,
                    agent_id=output_agent_id,
                    scope=scope_enum,
                    resource=output_resource,
                    policy_id=None,
                    reason="Default deny: No matching enabled security policy allowed the request",
                    context_snapshot=frozen_context,
                )

            # 5. Precedence by Highest Numeric Priority
            # Because enabled_policies is sorted by priority DESC, the first matching policy
            # has the maximum priority among all matching policies.
            highest_priority = matching_policies[0].priority
            top_tier_policies = [p for p in matching_policies if p.priority == highest_priority]

            # 6. Restrictive Tie-Breaking at Equal Priority: BLOCK > REQUIRE_APPROVAL > ALLOW
            # Check for BLOCK in top tier
            block_policies = [p for p in top_tier_policies if p.decision == PolicyDecision.BLOCK]
            if block_policies:
                winning = block_policies[0]
                reason_msg = f"Blocked by policy '{winning.name}'"
                if winning.description:
                    reason_msg += f": {winning.description}"
                return SecurityDecisionOutput(
                    request_id=clean_request_id,
                    decision=PolicyDecision.BLOCK,
                    agent_id=output_agent_id,
                    scope=scope_enum,
                    resource=output_resource,
                    policy_id=winning.policy_id,
                    reason=reason_msg,
                    context_snapshot=frozen_context,
                )

            # Check for REQUIRE_APPROVAL in top tier
            approval_policies = [
                p for p in top_tier_policies if p.decision == PolicyDecision.REQUIRE_APPROVAL
            ]
            if approval_policies:
                winning = approval_policies[0]
                reason_msg = f"Approval required by policy '{winning.name}'"
                if winning.description:
                    reason_msg += f": {winning.description}"
                requirement = ApprovalRequirement(
                    required_role="security_admin",
                    reason=reason_msg,
                )
                return SecurityDecisionOutput(
                    request_id=clean_request_id,
                    decision=PolicyDecision.REQUIRE_APPROVAL,
                    agent_id=output_agent_id,
                    scope=scope_enum,
                    resource=output_resource,
                    policy_id=winning.policy_id,
                    reason=reason_msg,
                    approval_requirement=requirement,
                    context_snapshot=frozen_context,
                )

            # Top tier consists only of ALLOW policies
            winning = top_tier_policies[0]
            reason_msg = f"Allowed by policy '{winning.name}'"
            if winning.description:
                reason_msg += f": {winning.description}"
            return SecurityDecisionOutput(
                request_id=clean_request_id,
                decision=PolicyDecision.ALLOW,
                agent_id=output_agent_id,
                scope=scope_enum,
                resource=output_resource,
                policy_id=winning.policy_id,
                reason=reason_msg,
                context_snapshot=frozen_context,
            )

        except Exception as exc:
            # Absolute fail-closed: Log and return BLOCK on unexpected evaluation failure
            logger.error("Unexpected security policy engine evaluation failure: %s", exc, exc_info=True)
            return SecurityDecisionOutput(
                request_id=clean_request_id,
                decision=PolicyDecision.BLOCK,
                agent_id=output_agent_id,
                scope=scope_enum if "scope_enum" in locals() and scope_enum is not None else PermissionScope.TOOL_EXECUTE,
                resource=output_resource,
                policy_id=None,
                reason=f"Fail-closed: Unexpected security evaluation error ({type(exc).__name__})",
                context_snapshot=frozen_context,
            )
