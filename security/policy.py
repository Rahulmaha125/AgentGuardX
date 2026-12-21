"""Security policy models and policy registry for AgentGuard.

This module defines the declarative security policy models:
* ``PolicyCondition`` – deterministic attribute-based predicates.
* ``SecurityPolicy`` – administrative authorization policies.
* ``PolicyRegistry`` – in-memory, deterministic priority-ordered policy storage.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from pydantic import BaseModel, Field, field_validator

from security.enums import PolicyDecision
from security.exceptions import PolicyConflictError, PolicyNotFoundError
from security.identity import FrozenDict, freeze_data


# ---------------------------------------------------------------------------
# Supported Policy Operators
# ---------------------------------------------------------------------------

SUPPORTED_OPERATORS: Set[str] = {
    "eq",
    "neq",
    "gt",
    "gte",
    "lt",
    "lte",
    "in",
    "not_in",
}


# ---------------------------------------------------------------------------
# PolicyCondition Model
# ---------------------------------------------------------------------------

class PolicyCondition(BaseModel):
    """Deterministic predicate evaluated against request context attributes.

    Attributes
    ----------
    field_path: str
        Dot-delimited path into the context (e.g., 'amount', 'transaction.amount',
        'risk_assessment.risk_score').
    operator: str
        One of 'eq', 'neq', 'gt', 'gte', 'lt', 'lte', 'in', 'not_in'.
    value: Any
        Expected value or collection, recursively frozen to guarantee immutability.
    """

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    field_path: str = Field(..., description="Dot-delimited field path in request context")
    operator: str = Field(..., description="Comparison operator")
    value: Any = Field(..., description="Recursively frozen comparison value")

    @field_validator("field_path")
    @classmethod
    def _validate_field_path(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("field_path must be a non-empty string")
        clean_path = v.strip()
        parts = clean_path.split(".")
        for part in parts:
            if not part or not part.isidentifier():
                raise ValueError(
                    f"Invalid field_path '{clean_path}': segment '{part}' must be a valid identifier"
                )
        return clean_path

    @field_validator("operator")
    @classmethod
    def _validate_operator(cls, v: str) -> str:
        if not v or not isinstance(v, str) or not v.strip():
            raise ValueError(
                f"Unsupported operator '{v}'. Supported operators are: {sorted(SUPPORTED_OPERATORS)}"
            )
        clean_op = v.strip().lower()
        if clean_op not in SUPPORTED_OPERATORS:
            raise ValueError(
                f"Unsupported operator '{v}'. Supported operators are: {sorted(SUPPORTED_OPERATORS)}"
            )
        return clean_op

    @field_validator("value", mode="before")
    @classmethod
    def _freeze_value(cls, v: Any) -> Any:
        return freeze_data(v)

    @field_validator("value")
    @classmethod
    def _validate_operator_value_compatibility(cls, v: Any, info: Any) -> Any:
        operator = info.data.get("operator")
        if not operator:
            return v

        # 'in' and 'not_in' require a sequence or mapping collection
        if operator in {"in", "not_in"}:
            if not isinstance(v, (tuple, FrozenDict)):
                raise ValueError(
                    f"Operator '{operator}' requires a collection value (sequence or mapping), got {type(v).__name__}"
                )

        # 'gt', 'gte', 'lt', 'lte' require numeric primitives (strictly excluding bool)
        if operator in {"gt", "gte", "lt", "lte"}:
            if not isinstance(v, (int, float)) or isinstance(v, bool):
                raise ValueError(
                    f"Operator '{operator}' requires a numeric value (int or float, excluding bool), got {type(v).__name__}"
                )

        return v


# ---------------------------------------------------------------------------
# SecurityPolicy Model
# ---------------------------------------------------------------------------

class SecurityPolicy(BaseModel):
    """Administrative security policy definition.

    Policies are evaluated by the Security Policy Engine using deterministic
    priority ordering and conflict resolution.
    """

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    policy_id: str = Field(..., description="Unique, non-empty policy identifier")
    name: str = Field(..., description="Descriptive policy name")
    description: Optional[str] = Field(None, description="Optional detailed explanation")
    priority: int = Field(default=100, ge=0, le=1000, description="Evaluation priority (0–1000)")
    enabled: bool = Field(default=True, description="Whether policy is active")
    target_agents: Tuple[str, ...] = Field(
        default_factory=lambda: ("*",),
        description="Target agent IDs or ('*',) for all agents",
    )
    target_scopes: Tuple[str, ...] = Field(
        default_factory=lambda: ("*",),
        description="Target scopes or ('*',) for all scopes",
    )
    target_resources: Tuple[str, ...] = Field(
        default_factory=lambda: ("*",),
        description="Target resources/tools or ('*',) for all resources",
    )
    conditions: Tuple[PolicyCondition, ...] = Field(
        default_factory=tuple,
        description="Immutable sequence of policy conditions (AND logic)",
    )
    decision: PolicyDecision = Field(..., description="Policy decision outcome: ALLOW, BLOCK, REQUIRE_APPROVAL")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the policy was created",
    )

    @field_validator("policy_id", "name")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("target_agents", "target_scopes", "target_resources", mode="before")
    @classmethod
    def _validate_targets(cls, v: Any) -> Tuple[str, ...]:
        if v is None:
            return ("*",)
        if isinstance(v, str):
            clean = v.strip()
            if not clean:
                raise ValueError("Target entry cannot be empty")
            return (clean,)
        if isinstance(v, (list, tuple, set)):
            cleaned: List[str] = []
            for item in v:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("Target items must be non-empty strings")
                cleaned.append(item.strip())
            if not cleaned:
                raise ValueError("Target collection cannot be empty")
            return tuple(cleaned)
        raise ValueError(f"Invalid target collection type: {type(v).__name__}")

    @field_validator("conditions", mode="before")
    @classmethod
    def _validate_conditions(cls, v: Any) -> Tuple[PolicyCondition, ...]:
        if v is None:
            return ()
        if isinstance(v, (list, tuple, set)):
            validated: List[PolicyCondition] = []
            for item in v:
                if isinstance(item, PolicyCondition):
                    validated.append(item)
                elif isinstance(item, dict):
                    validated.append(PolicyCondition(**item))
                else:
                    raise ValueError(f"Expected PolicyCondition or dict, got {type(item).__name__}")
            return tuple(validated)
        raise ValueError(f"conditions must be a sequence, got {type(v).__name__}")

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

    @field_validator("created_at")
    @classmethod
    def _ensure_utc_created_at(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("created_at must be timezone-aware")
        return v.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# PolicyRegistry (In-Memory)
# ---------------------------------------------------------------------------

class PolicyRegistry:
    """In-memory registry for SecurityPolicy definitions.

    Storage invariants:
    - Unique policy IDs: Duplicate registration raises ``PolicyConflictError``.
    - Deep-copy isolation: Registration, retrieval, and listing return deep copies.
    - Deterministic ordering: Policies are listed sorted by ``priority`` descending
      (higher numerical priority first), with a secondary tie-breaker of ``policy_id``
      ascending.
    """

    def __init__(self) -> None:
        self._policies: Dict[str, SecurityPolicy] = {}

    def register(self, policy: SecurityPolicy) -> None:
        """Register a security policy.

        Raises
        ------
        PolicyConflictError
            If a policy with the same policy_id already exists.
        ValueError
            If the supplied object is not a SecurityPolicy instance.
        """
        if not isinstance(policy, SecurityPolicy):
            raise ValueError(f"Expected SecurityPolicy instance, got {type(policy).__name__}")
        if policy.policy_id in self._policies:
            raise PolicyConflictError(f"Policy with id '{policy.policy_id}' already registered")
        self._policies[policy.policy_id] = policy.model_copy(deep=True)

    def get(self, policy_id: str) -> SecurityPolicy:
        """Retrieve a policy by identifier.

        Raises
        ------
        PolicyNotFoundError
            If the policy_id is not registered.
        """
        if policy_id not in self._policies:
            raise PolicyNotFoundError(f"Policy with id '{policy_id}' not found")
        return self._policies[policy_id].model_copy(deep=True)

    def list_policies(self, enabled_only: bool = False) -> List[SecurityPolicy]:
        """Return all registered policies in deterministic priority order.

        Ordering Rules
        --------------
        1. ``priority`` descending (e.g., 1000 before 500, 500 before 0).
        2. ``policy_id`` ascending for deterministic tie-breaking.

        Parameters
        ----------
        enabled_only: bool
            If True, only returns policies where ``enabled is True``.
        """
        candidates = self._policies.values()
        if enabled_only:
            candidates = [p for p in candidates if p.enabled]

        # Deterministic sort: priority DESC, policy_id ASC
        sorted_policies = sorted(
            candidates,
            key=lambda p: (-p.priority, p.policy_id),
        )
        return [p.model_copy(deep=True) for p in sorted_policies]

    def exists(self, policy_id: str) -> bool:
        """Check whether a policy with the given ID is registered."""
        return policy_id in self._policies
