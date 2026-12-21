"""AgentGuard Identity & Permission Foundation.

This module provides deterministic agent identity verification and granular
permission evaluation.

SECURITY ARCHITECTURE NOTE:
---------------------------
Local ``agent_id`` registry verification validates that an identifier corresponds
to an active, registered AgentDefinition with verified tool boundaries and explicit
permission grants. It guarantees in-memory data integrity and prevents unverified
or inactive agents from proceeding.

HOWEVER, it does NOT provide cryptographic caller authentication or proof of origin.
Any in-process code that passes a valid ``agent_id`` string can reference that
agent's identity. Cryptographic caller authentication (via signed kernel execution
tokens) will be introduced in a future production gateway phase.
"""

from __future__ import annotations

import copy
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from pydantic import BaseModel, Field, field_validator

from agents.registry import AgentDefinition, AgentStatus
from security.contracts import AgentIdentityStatus, SecurityPrincipal
from security.enums import PermissionScope
from security.exceptions import (
    IdentityVerificationError,
    InactiveAgentError,
    PermissionDeniedError,
    SecurityError,
    ToolBoundaryExceededError,
    UnknownAgentError,
)
from security.identity_provider import AgentIdentityProvider


# ---------------------------------------------------------------------------
# Deep Immutability Support: FrozenDict and recursive freezing
# ---------------------------------------------------------------------------

class FrozenDict(dict):
    """An immutable dictionary rejecting all mutation methods.

    Guarantees that nested dictionaries within Permission constraints or context
    snapshots cannot be modified in-place post-creation.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)

    def __setitem__(self, key: Any, value: Any) -> None:
        raise TypeError("FrozenDict is immutable; modification is forbidden")

    def __delitem__(self, key: Any) -> None:
        raise TypeError("FrozenDict is immutable; deletion is forbidden")

    def pop(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("FrozenDict is immutable; item removal is forbidden")

    def popitem(self) -> Any:
        raise TypeError("FrozenDict is immutable; item removal is forbidden")

    def clear(self) -> None:
        raise TypeError("FrozenDict is immutable; clear is forbidden")

    def update(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("FrozenDict is immutable; update is forbidden")

    def setdefault(self, *args: Any, **kwargs: Any) -> Any:
        raise TypeError("FrozenDict is immutable; setdefault is forbidden")

    def __ior__(self, other: Any) -> "FrozenDict":
        raise TypeError("FrozenDict is immutable; in-place update is forbidden")

    def __copy__(self) -> "FrozenDict":
        return self

    def __deepcopy__(self, memo: Any) -> "FrozenDict":
        return FrozenDict({k: copy.deepcopy(v, memo) for k, v in self.items()})


def freeze_data(val: Any) -> Any:
    """Recursively freeze data structures into immutable types.

    - Mappings become ``FrozenDict``.
    - Sequences (lists, sets, tuples) become immutable ``tuple``.
    - Primitives (int, float, str, bool, None) remain unchanged.
    - Unsupported or mutable custom objects are rejected.
    """
    if isinstance(val, (dict, Mapping)):
        return FrozenDict({str(k): freeze_data(v) for k, v in val.items()})
    elif isinstance(val, (list, tuple, set, frozenset)):
        return tuple(freeze_data(item) for item in val)
    elif isinstance(val, (int, float, str, bool)) or val is None:
        return val
    else:
        raise ValueError(
            f"Unsupported constraint value type: {type(val).__name__}. "
            "Only primitives, sequences, and mappings are permitted."
        )


# ---------------------------------------------------------------------------
# Permission Model
# ---------------------------------------------------------------------------

class Permission(BaseModel):
    """Granular permission grant attached to an agent.

    A permission defines an explicit authorization rule for an action scope
    and target resource, subject to deterministic parameter constraints.
    """

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    permission_id: str = Field(..., description="Unique, non-empty permission identifier")
    scope: PermissionScope = Field(..., description="Action scope (e.g., 'tool:execute')")
    resource: str = Field(..., description="Target tool or resource name (or '*' for wildcard)")
    constraints: FrozenDict = Field(
        default_factory=FrozenDict,
        description="Recursively frozen parameter constraints",
    )

    @field_validator("permission_id", "resource")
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
                raise ValueError(f"Invalid permission scope '{v}'") from exc
        elif isinstance(v, PermissionScope):
            return v
        raise ValueError(f"Invalid scope type: {type(v).__name__}")

    @field_validator("constraints", mode="before")
    @classmethod
    def _freeze_constraints(cls, v: Any) -> FrozenDict:
        if v is None:
            return FrozenDict()
        if not isinstance(v, (dict, Mapping)):
            raise ValueError("constraints must be a mapping/dictionary")
        return freeze_data(v)


# ---------------------------------------------------------------------------
# AgentPermissionProfile
# ---------------------------------------------------------------------------

class AgentPermissionProfile(BaseModel):
    """Collection of permissions assigned to a specific agent."""

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Unique non-empty agent identifier")
    permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Immutable sequence of granted permissions",
    )

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("agent_id must be a non-empty string")
        return v.strip()

    @field_validator("permissions", mode="before")
    @classmethod
    def _freeze_permissions(cls, v: Any) -> Tuple[Permission, ...]:
        if v is None:
            return ()
        if not isinstance(v, (list, tuple, set)):
            raise ValueError("permissions must be a sequence of Permission objects")
        validated: List[Permission] = []
        for item in v:
            if isinstance(item, Permission):
                validated.append(item)
            elif isinstance(item, dict):
                validated.append(Permission(**item))
            else:
                raise ValueError(f"Expected Permission object or dict, got {type(item).__name__}")
        return tuple(validated)


# ---------------------------------------------------------------------------
# PermissionRegistry (In-Memory)
# ---------------------------------------------------------------------------

class PermissionRegistry:
    """In-memory registry storing AgentPermissionProfile records.

    Provides deep-copy isolation on registration, retrieval, and listing to
    prevent external tampering.
    """

    def __init__(self) -> None:
        self._profiles: Dict[str, AgentPermissionProfile] = {}

    def register(self, profile: AgentPermissionProfile) -> None:
        """Register a new agent permission profile.

        Raises
        ------
        ValueError
            If a profile for the agent_id already exists, or if profile is invalid.
        """
        if not isinstance(profile, AgentPermissionProfile):
            raise ValueError(f"Expected AgentPermissionProfile, got {type(profile).__name__}")
        if profile.agent_id in self._profiles:
            raise ValueError(f"Permission profile for agent '{profile.agent_id}' already registered")
        self._profiles[profile.agent_id] = profile.model_copy(deep=True)

    def upsert(self, profile: AgentPermissionProfile) -> None:
        """Register a new agent permission profile or replace an existing one.

        Validates the profile, preserves deep-copy isolation, and ensures
        atomic registry updates.

        Parameters
        ----------
        profile : AgentPermissionProfile
            The permission profile to register or update.

        Raises
        ------
        ValueError
            If profile is not an instance of AgentPermissionProfile, or if agent_id is invalid.
        """
        if not isinstance(profile, AgentPermissionProfile):
            raise ValueError(f"Expected AgentPermissionProfile, got {type(profile).__name__}")
        if not profile.agent_id or not profile.agent_id.strip():
            raise ValueError("agent_id must be a non-empty string")
        self._profiles[profile.agent_id] = profile.model_copy(deep=True)

    def get(self, agent_id: str) -> AgentPermissionProfile:
        """Retrieve the permission profile for an agent.

        Raises
        ------
        UnknownAgentError
            If no profile exists for the given agent_id.
        """
        if agent_id not in self._profiles:
            raise UnknownAgentError(f"Permission profile for agent '{agent_id}' not found")
        return self._profiles[agent_id].model_copy(deep=True)

    def list_profiles(self) -> List[AgentPermissionProfile]:
        """Return all registered profiles as independent deep copies."""
        return [profile.model_copy(deep=True) for profile in self._profiles.values()]

    def exists(self, agent_id: str) -> bool:
        """Check whether a permission profile exists for the given agent_id."""
        return agent_id in self._profiles


# ---------------------------------------------------------------------------
# Identity Verification Result & IdentityVerifier
# ---------------------------------------------------------------------------

class IdentityVerificationResult(BaseModel):
    """Structured outcome of identity and permission verification."""

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Agent identifier evaluated")
    scope: PermissionScope = Field(..., description="Requested action scope")
    resource: str = Field(..., description="Requested resource or tool")
    is_valid: bool = Field(..., description="True if identity, boundary, and permissions are valid")
    reason: str = Field(..., description="Deterministic explanation of verification outcome")
    matched_permission_id: Optional[str] = Field(
        None, description="Identifier of the matching permission granting access, if any"
    )


class IdentityVerifier:
    """Deterministic verifier for agent identity, boundaries, and permissions.

    Coordinates between a framework-neutral :class:`AgentIdentityProvider`
    (lifecycle & allowed_tools ceiling) and the :class:`PermissionRegistry`
    (explicit granular permissions).
    """

    def __init__(
        self,
        identity_provider: AgentIdentityProvider,
        permission_registry: PermissionRegistry,
    ) -> None:
        self._identity_provider = identity_provider
        self._permission_registry = permission_registry

    def is_agent_active(self, agent_id: str) -> bool:
        """Return True if the agent exists and has ACTIVE identity status.

        SUSPENDED and REVOKED agents return False.
        """
        try:
            return self._identity_provider.is_active(agent_id)
        except Exception:
            return False

    def verify(
        self,
        agent_id: str,
        scope: Union[PermissionScope, str],
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> IdentityVerificationResult:
        """Verify agent identity, active status, tool boundary, and explicit permission.

        Never raises exceptions for authorization rejections; returns an immutable
        IdentityVerificationResult describing the outcome. Fails closed on any
        unexpected internal error.
        """
        try:
            # 1. Validate inputs
            if not isinstance(agent_id, str) or not agent_id.strip():
                return IdentityVerificationResult(
                    agent_id=str(agent_id),
                    scope=PermissionScope.TOOL_EXECUTE if not isinstance(scope, PermissionScope) else scope,
                    resource=str(resource),
                    is_valid=False,
                    reason="Invalid or empty agent_id",
                )

            clean_agent_id = agent_id.strip()

            if isinstance(scope, str):
                try:
                    scope_enum = PermissionScope(scope)
                except ValueError:
                    return IdentityVerificationResult(
                        agent_id=clean_agent_id,
                        scope=PermissionScope.TOOL_EXECUTE,
                        resource=str(resource),
                        is_valid=False,
                        reason=f"Invalid scope '{scope}'",
                    )
            elif isinstance(scope, PermissionScope):
                scope_enum = scope
            else:
                return IdentityVerificationResult(
                    agent_id=clean_agent_id,
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource=str(resource),
                    is_valid=False,
                    reason=f"Unsupported scope type: {type(scope).__name__}",
                )

            if not isinstance(resource, str) or not resource.strip():
                return IdentityVerificationResult(
                    agent_id=clean_agent_id,
                    scope=scope_enum,
                    resource=str(resource),
                    is_valid=False,
                    reason="Invalid or empty resource",
                )

            clean_resource = resource.strip()

            # 2. Verify agent existence in identity provider
            if not self._identity_provider.exists(clean_agent_id):
                return IdentityVerificationResult(
                    agent_id=clean_agent_id,
                    scope=scope_enum,
                    resource=clean_resource,
                    is_valid=False,
                    reason=f"Agent '{clean_agent_id}' is not registered in AgentRegistry",
                )

            agent = self._identity_provider.get(clean_agent_id)

            # 3. Verify AgentStatus.ACTIVE (SUSPENDED/REVOKED fail)
            if not self._identity_provider.is_active(clean_agent_id):
                return IdentityVerificationResult(
                    agent_id=clean_agent_id,
                    scope=scope_enum,
                    resource=clean_resource,
                    is_valid=False,
                    reason=f"Agent '{clean_agent_id}' is inactive (status: {agent.status.value})",
                )

            # 4. Enforce structural allowed_tools boundary for tool execution
            if scope_enum == PermissionScope.TOOL_EXECUTE:
                allowed_tools = self._identity_provider.get_allowed_tools(clean_agent_id)
                if clean_resource not in allowed_tools:
                    return IdentityVerificationResult(
                        agent_id=clean_agent_id,
                        scope=scope_enum,
                        resource=clean_resource,
                        is_valid=False,
                        reason=(
                            f"Tool '{clean_resource}' is not within agent '{clean_agent_id}' "
                            f"registered allowed_tools boundary"
                        ),
                    )

            # 5. Verify explicit permission profile existence
            if not self._permission_registry.exists(clean_agent_id):
                return IdentityVerificationResult(
                    agent_id=clean_agent_id,
                    scope=scope_enum,
                    resource=clean_resource,
                    is_valid=False,
                    reason=f"No permission profile registered for agent '{clean_agent_id}'",
                )

            profile = self._permission_registry.get(clean_agent_id)

            # 6. Evaluate matching permissions in profile
            mismatch_reasons: List[str] = []
            for perm in profile.permissions:
                if perm.scope != scope_enum:
                    continue

                # Resource matching: exact match or global wildcard '*'
                if perm.resource != clean_resource and perm.resource != "*":
                    continue

                # Evaluate constraints
                constraints_passed, constraint_reason = self._evaluate_constraints(
                    perm.constraints, context
                )
                if constraints_passed:
                    return IdentityVerificationResult(
                        agent_id=clean_agent_id,
                        scope=scope_enum,
                        resource=clean_resource,
                        is_valid=True,
                        reason="Identity, boundary, and permissions verified successfully",
                        matched_permission_id=perm.permission_id,
                    )
                else:
                    mismatch_reasons.append(
                        f"Permission '{perm.permission_id}': {constraint_reason}"
                    )

            # If matching permissions were found but constraints failed
            if mismatch_reasons:
                detailed_reason = "; ".join(mismatch_reasons)
                return IdentityVerificationResult(
                    agent_id=clean_agent_id,
                    scope=scope_enum,
                    resource=clean_resource,
                    is_valid=False,
                    reason=f"Permission constraint evaluation failed: {detailed_reason}",
                )

            # Default Deny: No permission grant matched scope and resource
            return IdentityVerificationResult(
                agent_id=clean_agent_id,
                scope=scope_enum,
                resource=clean_resource,
                is_valid=False,
                reason=(
                    f"No matching permission found for agent '{clean_agent_id}' "
                    f"on scope '{scope_enum.value}' and resource '{clean_resource}'"
                ),
            )

        except Exception as exc:
            # Absolute fail-closed safety net
            return IdentityVerificationResult(
                agent_id=str(agent_id),
                scope=scope if isinstance(scope, PermissionScope) else PermissionScope.TOOL_EXECUTE,
                resource=str(resource),
                is_valid=False,
                reason=f"Fail-closed due to unexpected error: {type(exc).__name__}: {str(exc)}",
            )

    def verify_or_raise(
        self,
        agent_id: str,
        scope: Union[PermissionScope, str],
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> IdentityVerificationResult:
        """Verify identity and permissions, raising specific exceptions on failure."""
        result = self.verify(agent_id, scope, resource, context)
        if not result.is_valid:
            if "not registered in AgentRegistry" in result.reason or "No permission profile registered" in result.reason:
                raise UnknownAgentError(result.reason)
            elif "is inactive" in result.reason:
                raise InactiveAgentError(result.reason)
            elif "allowed_tools boundary" in result.reason:
                raise ToolBoundaryExceededError(result.reason)
            else:
                raise PermissionDeniedError(result.reason)
        return result

    def has_permission(
        self,
        agent_id: str,
        scope: Union[PermissionScope, str],
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Convenience method returning True if verification succeeds."""
        return self.verify(agent_id, scope, resource, context).is_valid

    def verify_principal(
        self,
        principal: SecurityPrincipal,
        scope: Union[PermissionScope, str],
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> IdentityVerificationResult:
        """Verify an authenticated SecurityPrincipal against identity and permissions.

        This method is called after cryptographic authentication has succeeded.
        It verifies that the principal's agent is still active, not suspended or
        revoked, and has the required permissions for the requested scope and
        resource.

        Returns an IdentityVerificationResult describing the outcome.
        Never raises exceptions for authorization rejections.
        """
        try:
            # 1. Validate principal
            if not isinstance(principal, SecurityPrincipal):
                return IdentityVerificationResult(
                    agent_id="unknown",
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource=str(resource),
                    is_valid=False,
                    reason="Invalid principal: not a SecurityPrincipal instance",
                )

            agent_id = principal.agent_id

            # 2. Verify agent is active (not SUSPENDED/REVOKED)
            if principal.identity_status != AgentIdentityStatus.ACTIVE:
                return IdentityVerificationResult(
                    agent_id=agent_id,
                    scope=PermissionScope.TOOL_EXECUTE if not isinstance(scope, PermissionScope) else scope,
                    resource=str(resource),
                    is_valid=False,
                    reason=(
                        f"Agent '{agent_id}' is not active (status: {principal.identity_status.value})"
                    ),
                )

            # 3. Verify agent exists in identity provider
            if not self._identity_provider.exists(agent_id):
                return IdentityVerificationResult(
                    agent_id=agent_id,
                    scope=PermissionScope.TOOL_EXECUTE if not isinstance(scope, PermissionScope) else scope,
                    resource=str(resource),
                    is_valid=False,
                    reason=f"Agent '{agent_id}' is not registered in AgentRegistry",
                )

            # 4. Verify agent is active via provider
            if not self._identity_provider.is_active(agent_id):
                return IdentityVerificationResult(
                    agent_id=agent_id,
                    scope=PermissionScope.TOOL_EXECUTE if not isinstance(scope, PermissionScope) else scope,
                    resource=str(resource),
                    is_valid=False,
                    reason=f"Agent '{agent_id}' is inactive",
                )

            # 5. Enforce allowed_tools boundary for tool execution
            scope_enum: PermissionScope
            if isinstance(scope, str):
                try:
                    scope_enum = PermissionScope(scope)
                except ValueError:
                    return IdentityVerificationResult(
                        agent_id=agent_id,
                        scope=PermissionScope.TOOL_EXECUTE,
                        resource=str(resource),
                        is_valid=False,
                        reason=f"Invalid scope '{scope}'",
                    )
            elif isinstance(scope, PermissionScope):
                scope_enum = scope
            else:
                return IdentityVerificationResult(
                    agent_id=agent_id,
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource=str(resource),
                    is_valid=False,
                    reason=f"Unsupported scope type: {type(scope).__name__}",
                )

            if scope_enum == PermissionScope.TOOL_EXECUTE:
                clean_resource = str(resource).strip()
                if not clean_resource:
                    return IdentityVerificationResult(
                        agent_id=agent_id,
                        scope=scope_enum,
                        resource=str(resource),
                        is_valid=False,
                        reason="Invalid or empty resource",
                    )
                allowed_tools = self._identity_provider.get_allowed_tools(agent_id)
                if clean_resource not in allowed_tools:
                    return IdentityVerificationResult(
                        agent_id=agent_id,
                        scope=scope_enum,
                        resource=clean_resource,
                        is_valid=False,
                        reason=(
                            f"Tool '{clean_resource}' is not within agent '{agent_id}' "
                            f"registered allowed_tools boundary"
                        ),
                    )

            # 6. Verify explicit permission profile
            if not self._permission_registry.exists(agent_id):
                return IdentityVerificationResult(
                    agent_id=agent_id,
                    scope=scope_enum,
                    resource=str(resource),
                    is_valid=False,
                    reason=f"No permission profile registered for agent '{agent_id}'",
                )

            profile = self._permission_registry.get(agent_id)

            # 7. Evaluate matching permissions
            mismatch_reasons: List[str] = []
            clean_resource = str(resource).strip()
            for perm in profile.permissions:
                if perm.scope != scope_enum:
                    continue

                if perm.resource != clean_resource and perm.resource != "*":
                    continue

                constraints_passed, constraint_reason = self._evaluate_constraints(
                    perm.constraints, context
                )
                if constraints_passed:
                    return IdentityVerificationResult(
                        agent_id=agent_id,
                        scope=scope_enum,
                        resource=clean_resource,
                        is_valid=True,
                        reason="Principal verified: identity, boundary, and permissions confirmed",
                        matched_permission_id=perm.permission_id,
                    )
                else:
                    mismatch_reasons.append(
                        f"Permission '{perm.permission_id}': {constraint_reason}"
                    )

            if mismatch_reasons:
                detailed_reason = "; ".join(mismatch_reasons)
                return IdentityVerificationResult(
                    agent_id=agent_id,
                    scope=scope_enum,
                    resource=clean_resource,
                    is_valid=False,
                    reason=f"Permission constraint evaluation failed: {detailed_reason}",
                )

            return IdentityVerificationResult(
                agent_id=agent_id,
                scope=scope_enum,
                resource=clean_resource,
                is_valid=False,
                reason=(
                    f"No matching permission found for agent '{agent_id}' "
                    f"on scope '{scope_enum.value}' and resource '{clean_resource}'"
                ),
            )

        except Exception as exc:
            return IdentityVerificationResult(
                agent_id=str(getattr(principal, "agent_id", "unknown")),
                scope=scope if isinstance(scope, PermissionScope) else PermissionScope.TOOL_EXECUTE,
                resource=str(resource),
                is_valid=False,
                reason=f"Fail-closed due to unexpected error: {type(exc).__name__}: {str(exc)}",
            )

    @staticmethod
    def _evaluate_constraints(
        constraints: FrozenDict,
        context: Optional[Dict[str, Any]],
    ) -> Tuple[bool, str]:
        """Deterministically evaluate parameter constraints against request context."""
        if not constraints:
            return True, ""

        if context is None:
            return False, "Context required but none was provided"

        if not isinstance(context, (dict, Mapping)):
            return False, f"Invalid context type: {type(context).__name__}"

        for param, expected in constraints.items():
            # Resolve candidate value from context
            val: Any = None
            found = False

            if param in context:
                val = context[param]
                found = True
            elif param.startswith("max_") and param[4:] in context:
                val = context[param[4:]]
                found = True
            elif param.startswith("min_") and param[4:] in context:
                val = context[param[4:]]
                found = True

            if not found:
                return False, f"Required parameter '{param}' missing from context"

            # Comparator evaluation
            if param.startswith("max_"):
                if not isinstance(val, (int, float)) or not isinstance(expected, (int, float)):
                    return False, f"Comparison for '{param}' requires numeric values"
                if val > expected:
                    return False, f"Value {val} exceeds maximum allowed {expected} for '{param}'"

            elif param.startswith("min_"):
                if not isinstance(val, (int, float)) or not isinstance(expected, (int, float)):
                    return False, f"Comparison for '{param}' requires numeric values"
                if val < expected:
                    return False, f"Value {val} is below minimum allowed {expected} for '{param}'"

            elif isinstance(expected, (tuple, list, set, frozenset)):
                if val not in expected:
                    return False, f"Value '{val}' not in allowed options {expected} for '{param}'"

            else:
                if val != expected:
                    return False, f"Value '{val}' does not match expected '{expected}' for '{param}'"

        return True, ""
