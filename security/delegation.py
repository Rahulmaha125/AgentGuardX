"""AgentGuard Secure Delegation Foundation.

This module implements deterministic, fail-closed Agent-to-Agent Delegation Control
for AgentGuard.

Core Security Invariant:
------------------------
    Child Effective Permissions ⊆ Parent Effective Permissions ⊆ Original User-Authorized Scope

A child agent must never receive permissions beyond the permissions effectively
authorized for its parent agent and the original user scope.

All authorization decisions are deterministic Python logic—no LLM-based decisions,
no dynamic code execution (eval/exec), no external network calls, and no database persistence.
"""

from __future__ import annotations

import copy
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from pydantic import BaseModel, Field, field_validator

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from core.logging import get_logger
from security.enums import PermissionScope, PolicyDecision
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.exceptions import AuthorizationBlockedError
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
    freeze_data,
)


MAX_GLOBAL_DELEGATION_DEPTH = 5
logger = get_logger("security.delegation")


# ---------------------------------------------------------------------------
# 1. Pydantic v2 Delegation Models
# ---------------------------------------------------------------------------

class DelegatedPermissionProfile(BaseModel):
    """Immutable snapshot of a child agent's effective permissions after attenuation."""

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    agent_id: str = Field(..., description="Unique non-empty child agent identifier")
    permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Immutable sequence of granted effective permissions",
    )
    delegation_id: Optional[str] = Field(
        None, description="Identifier of the granting delegation record"
    )
    parent_agent_id: Optional[str] = Field(
        None, description="Identifier of the delegating parent agent"
    )
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of profile creation",
    )

    @field_validator("agent_id")
    @classmethod
    def _validate_agent_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("agent_id must be a non-empty string")
        return v.strip()

    @field_validator("permissions", mode="before")
    @classmethod
    def _validate_permissions(cls, v: Any) -> Tuple[Permission, ...]:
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
                raise ValueError(f"Expected Permission or dict, got {type(item).__name__}")
        return tuple(validated)

    @field_validator("created_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("created_at must be timezone-aware")
        return v.astimezone(timezone.utc)

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("DelegatedPermissionProfile is immutable; modification is forbidden")

    def to_agent_permission_profile(self) -> AgentPermissionProfile:
        """Convert to standard AgentPermissionProfile for registry compatibility."""
        return AgentPermissionProfile(agent_id=self.agent_id, permissions=self.permissions)


class DelegationRequest(BaseModel):
    """Incoming request from a parent agent to delegate permissions to a child agent."""

    model_config = {
        "frozen": True,
        "arbitrary_types_allowed": True,
        "populate_by_name": True,
    }

    delegation_id: str = Field(..., description="Unique non-empty delegation identifier")
    parent_agent_id: str = Field(..., description="Identifier of delegating parent agent")
    child_agent_id: str = Field(..., description="Identifier of target child agent")
    requested_permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Requested permissions to be delegated to the child",
    )
    original_user_scope: Optional[Tuple[Permission, ...]] = Field(
        default=None,
        description="Original user-authorized permission scope (root authority boundary)",
    )
    max_subdelegation_depth: int = Field(
        default=0,
        ge=0,
        description="Maximum depth child agent may further delegate (0 = cannot subdelegate)",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the delegation request",
    )
    metadata: FrozenDict = Field(
        default_factory=FrozenDict,
        description="Additional request metadata",
    )

    def __init__(self, **data: Any) -> None:
        if "request_id" in data and "delegation_id" not in data:
            data["delegation_id"] = data["request_id"]
        super().__init__(**data)

    @property
    def request_id(self) -> str:
        """Alias for delegation_id for compatibility."""
        return self.delegation_id

    @field_validator("delegation_id", "parent_agent_id", "child_agent_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("requested_permissions", "original_user_scope", mode="before")
    @classmethod
    def _validate_permissions_seq(cls, v: Any) -> Optional[Tuple[Permission, ...]]:
        if v is None:
            return None
        if not isinstance(v, (list, tuple, set)):
            raise ValueError("must be a sequence of Permission objects")
        validated: List[Permission] = []
        for item in v:
            if isinstance(item, Permission):
                validated.append(item)
            elif isinstance(item, dict):
                validated.append(Permission(**item))
            else:
                raise ValueError(f"Expected Permission or dict, got {type(item).__name__}")
        return tuple(validated)

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, v: Any) -> FrozenDict:
        if v is None:
            return FrozenDict()
        if not isinstance(v, (dict, Mapping)):
            raise ValueError("metadata must be a mapping")
        return freeze_data(v)

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("DelegationRequest is immutable; modification is forbidden")


class DelegationRecord(BaseModel):
    """Immutable audit record created when a delegation is successfully authorized and registered."""

    model_config = {
        "frozen": True,
        "arbitrary_types_allowed": True,
        "populate_by_name": True,
    }

    delegation_id: str = Field(..., description="Unique delegation identifier")
    parent_agent_id: str = Field(..., description="Identifier of the delegating parent agent")
    child_agent_id: str = Field(..., description="Identifier of the child agent receiving permissions")
    requested_permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Permissions originally requested in the DelegationRequest",
    )
    effective_permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Effective permissions granted after deterministic attenuation",
    )
    child_permission_profile: DelegatedPermissionProfile = Field(
        ...,
        description="DelegatedPermissionProfile snapshot for the child agent",
    )
    original_user_scope: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Original user-authorized permission scope at this point in the chain",
    )
    depth: int = Field(..., ge=0, description="Depth of this delegation (root = 0, first child = 1)")
    max_subdelegation_depth: int = Field(
        default=0, ge=0, description="Max depth child may further subdelegate"
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of grant",
    )
    decision_output: Optional[SecurityDecisionOutput] = Field(
        None,
        description="SecurityDecisionOutput from SecurityPolicyEngine evaluation",
    )
    metadata: FrozenDict = Field(
        default_factory=FrozenDict,
        description="Audit metadata",
    )

    def __init__(self, **data: Any) -> None:
        if "record_id" in data and "delegation_id" not in data:
            data["delegation_id"] = data["record_id"]
        if "granted_at" in data and "timestamp" not in data:
            data["timestamp"] = data["granted_at"]
        super().__init__(**data)

    @property
    def record_id(self) -> str:
        """Alias for delegation_id for compatibility."""
        return self.delegation_id

    @property
    def granted_at(self) -> datetime:
        """Alias for timestamp for compatibility."""
        return self.timestamp

    @field_validator("delegation_id", "parent_agent_id", "child_agent_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator(
        "requested_permissions", "effective_permissions", "original_user_scope", mode="before"
    )
    @classmethod
    def _validate_permissions_seq(cls, v: Any) -> Tuple[Permission, ...]:
        if v is None:
            return ()
        if not isinstance(v, (list, tuple, set)):
            raise ValueError("must be a sequence of Permission objects")
        validated: List[Permission] = []
        for item in v:
            if isinstance(item, Permission):
                validated.append(item)
            elif isinstance(item, dict):
                validated.append(Permission(**item))
            else:
                raise ValueError(f"Expected Permission or dict, got {type(item).__name__}")
        return tuple(validated)

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, v: Any) -> FrozenDict:
        if v is None:
            return FrozenDict()
        if not isinstance(v, (dict, Mapping)):
            raise ValueError("metadata must be a mapping")
        return freeze_data(v)

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("DelegationRecord is immutable; modification is forbidden")


class DelegationChain(BaseModel):
    """Immutable sequence of DelegationRecord objects tracing delegation from root to leaf."""

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    records: Tuple[DelegationRecord, ...] = Field(
        default_factory=tuple,
        description="Chronological sequence of delegation records in the chain",
    )

    def __init__(self, **data: Any) -> None:
        if "chain" in data and "records" not in data:
            data["records"] = data["chain"]
        super().__init__(**data)

    @property
    def chain(self) -> Tuple[DelegationRecord, ...]:
        """Alias for records."""
        return self.records

    @property
    def depth(self) -> int:
        return len(self.records)

    @property
    def root_agent_id(self) -> Optional[str]:
        return self.records[0].parent_agent_id if self.records else None

    @property
    def leaf_agent_id(self) -> Optional[str]:
        return self.records[-1].child_agent_id if self.records else None

    @field_validator("records", mode="before")
    @classmethod
    def _validate_records(cls, v: Any) -> Tuple[DelegationRecord, ...]:
        if v is None:
            return ()
        if not isinstance(v, (list, tuple, set)):
            raise ValueError("records must be a sequence of DelegationRecord objects")
        validated: List[DelegationRecord] = []
        for item in v:
            if isinstance(item, DelegationRecord):
                validated.append(item)
            elif isinstance(item, dict):
                validated.append(DelegationRecord(**item))
            else:
                raise ValueError(f"Expected DelegationRecord or dict, got {type(item).__name__}")
        return tuple(validated)

    def __len__(self) -> int:
        return len(self.records)

    def __iter__(self):
        return iter(self.records)

    def __getitem__(self, index: int) -> DelegationRecord:
        return self.records[index]

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("DelegationChain is immutable; modification is forbidden")


class DelegationDecision(BaseModel):
    """Deterministic outcome of a delegation request evaluation with audit evidence."""

    model_config = {"frozen": True, "arbitrary_types_allowed": True}

    allowed: bool = Field(..., description="True if delegation is authorized and granted")
    decision: PolicyDecision = Field(..., description="Deterministic decision: ALLOW or BLOCK")
    reason: str = Field(..., description="Structured grounded explanation of decision")
    parent_agent_id: str = Field(..., description="Identifier of the parent agent")
    child_agent_id: str = Field(..., description="Identifier of the child agent")
    requested_permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Permissions requested during delegation",
    )
    original_user_scope: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Original user-authorized permission scope preserved for audit",
    )
    record: Optional[DelegationRecord] = Field(
        None,
        description="Stored DelegationRecord if allowed; None if blocked",
    )
    engine_output: Optional[SecurityDecisionOutput] = Field(
        None,
        description="SecurityDecisionOutput from policy engine evaluation or synthetic block",
    )
    delegation_id: Optional[str] = Field(
        None,
        description="Identifier of the evaluated delegation request",
    )
    metadata: FrozenDict = Field(
        default_factory=FrozenDict,
        description="Immutable metadata copied from the delegation request",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the decision",
    )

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

    @field_validator("reason", "parent_agent_id", "child_agent_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("requested_permissions", "original_user_scope", mode="before")
    @classmethod
    def _validate_permissions_seq(cls, v: Any) -> Tuple[Permission, ...]:
        if v is None:
            return ()
        if not isinstance(v, (list, tuple, set)):
            raise ValueError("must be a sequence of Permission objects")
        validated: List[Permission] = []
        for item in v:
            if isinstance(item, Permission):
                validated.append(item)
            elif isinstance(item, dict):
                validated.append(Permission(**item))
            else:
                raise ValueError(f"Expected Permission or dict, got {type(item).__name__}")
        return tuple(validated)

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _freeze_metadata(cls, v: Any) -> FrozenDict:
        if v is None:
            return FrozenDict()
        if not isinstance(v, (dict, Mapping)):
            raise ValueError("metadata must be a mapping")
        return freeze_data(v)

    def __setattr__(self, name: str, value: Any) -> None:
        raise TypeError("DelegationDecision is immutable; modification is forbidden")


# ---------------------------------------------------------------------------
# 2. In-Memory Delegation Registry
# ---------------------------------------------------------------------------

class DelegationRegistry:
    """In-memory registry storing DelegationRecord objects.

    Guarantees immutability of stored records and protects against external
    mutation by storing and returning deep copies.
    """

    def __init__(self) -> None:
        self._records: Dict[str, DelegationRecord] = {}
        self._by_parent: Dict[str, List[DelegationRecord]] = {}
        self._by_child: Dict[str, List[DelegationRecord]] = {}

    def register(self, record: DelegationRecord) -> None:
        """Register a new delegation record.

        Raises:
            ValueError: If a record with the same delegation_id already exists.
        """
        if record.delegation_id in self._records:
            raise ValueError(f"Duplicate delegation ID '{record.delegation_id}' already registered")
        stored = record.model_copy(deep=True)
        self._records[record.delegation_id] = stored
        self._by_parent.setdefault(record.parent_agent_id, []).append(stored)
        self._by_child.setdefault(record.child_agent_id, []).append(stored)

    def get(self, delegation_id: str) -> Optional[DelegationRecord]:
        """Retrieve delegation record by ID, returning a deep copy or None if not found."""
        return self.get_by_id(delegation_id)

    def get_by_id(self, delegation_id: str) -> Optional[DelegationRecord]:
        """Retrieve delegation record by ID, returning a deep copy or None if not found."""
        rec = self._records.get(delegation_id)
        if rec is None:
            return None
        return rec.model_copy(deep=True)

    def get_by_parent(self, parent_agent_id: str) -> List[DelegationRecord]:
        """Retrieve all delegation records granted by the specified parent agent."""
        return [rec.model_copy(deep=True) for rec in self._by_parent.get(parent_agent_id, [])]

    def get_by_child(self, child_agent_id: str) -> List[DelegationRecord]:
        """Retrieve all delegation records granted to the specified child agent."""
        return [rec.model_copy(deep=True) for rec in self._by_child.get(child_agent_id, [])]

    def exists(self, delegation_id: str) -> bool:
        """Check whether a delegation with the specified ID exists in the registry."""
        return delegation_id in self._records

    def chain_for(self, child_agent_id: str) -> List[DelegationRecord]:
        """Construct the ordered list of delegation records leading to child_agent_id.

        Ordered from root (depth 1) to leaf.
        """
        chain: List[DelegationRecord] = []
        visited_ids: Set[str] = set()
        curr_agent = child_agent_id

        while True:
            parent_records = self._by_child.get(curr_agent, [])
            if not parent_records:
                break
            # Use the most recent / deepest record for curr_agent
            record = max(parent_records, key=lambda r: r.depth)
            if record.delegation_id in visited_ids:
                # Cycle detected
                break
            visited_ids.add(record.delegation_id)
            chain.insert(0, record.model_copy(deep=True))
            curr_agent = record.parent_agent_id

        return chain

    def get_chain(self, child_agent_id: str) -> DelegationChain:
        """Retrieve the DelegationChain leading to child_agent_id."""
        return DelegationChain(records=self.chain_for(child_agent_id))

    def list_records(self) -> List[DelegationRecord]:
        """Return deep copies of all registered delegation records."""
        return [rec.model_copy(deep=True) for rec in self._records.values()]

    def clear(self) -> None:
        """Clear all stored delegation records."""
        self._records.clear()
        self._by_parent.clear()
        self._by_child.clear()


# ---------------------------------------------------------------------------
# 3. Deterministic Delegation Engine
# ---------------------------------------------------------------------------

class DelegationEngine:
    """Deterministic Security Delegation Engine for AgentGuard.

    Enforces the primary security invariant:
        Child Effective Permissions ⊆ Parent Effective Permissions ⊆ Original User-Authorized Scope

    Validates agent identities, AGENT_DELEGATE permission, attenuation boundaries,
    delegation depth limits, cycle prevention, and chain consistency.
    """

    def __init__(
        self,
        agent_registry: Optional[AgentRegistry] = None,
        permission_registry: Optional[PermissionRegistry] = None,
        policy_engine: Optional[SecurityPolicyEngine] = None,
        delegation_registry: Optional[DelegationRegistry] = None,
        identity_verifier: Optional[IdentityVerifier] = None,
        max_depth: int = MAX_GLOBAL_DELEGATION_DEPTH,
        audit_hook: Optional[Callable[[DelegationDecision], None]] = None,
    ) -> None:
        self._policy_engine = policy_engine
        self._delegation_registry = delegation_registry or DelegationRegistry()
        self._max_depth = max_depth
        self._audit_hook = audit_hook

        # Resolve agent_registry and permission_registry flexibly
        if agent_registry is not None:
            self._agent_registry = agent_registry
        elif identity_verifier is not None:
            self._agent_registry = identity_verifier._agents
        elif policy_engine is not None:
            self._agent_registry = policy_engine._agent_registry
        else:
            raise ValueError("An AgentRegistry or SecurityPolicyEngine must be provided")

        if permission_registry is not None:
            self._permission_registry = permission_registry
        elif policy_engine is not None:
            self._permission_registry = policy_engine._permission_registry
        else:
            raise ValueError("A PermissionRegistry or SecurityPolicyEngine must be provided")

        if identity_verifier is not None:
            self._verifier = identity_verifier
        elif policy_engine is not None:
            self._verifier = policy_engine._identity_verifier
        else:
            self._verifier = IdentityVerifier(self._agent_registry, self._permission_registry)

    def _emit_audit(self, decision: DelegationDecision) -> DelegationDecision:
        """Emit DelegationDecision to optional audit_hook without converting BLOCK to ALLOW."""
        if self._audit_hook is not None:
            try:
                self._audit_hook(decision)
            except Exception as exc:
                logger.error(
                    "Delegation audit hook failed for parent=%s child=%s allowed=%s (%s)",
                    decision.parent_agent_id,
                    decision.child_agent_id,
                    decision.allowed,
                    type(exc).__name__,
                )
                if decision.allowed:
                    raise
        return decision

    def delegate(self, request: DelegationRequest) -> DelegationDecision:
        """Evaluate a delegation request and return a deterministic DelegationDecision."""
        decision = self._evaluate_delegation(request)
        return self._emit_audit(decision)

    def _evaluate_delegation(self, request: DelegationRequest) -> DelegationDecision:
        """Core deterministic delegation evaluation without audit side-effect wrapping."""
        parent_id = request.parent_agent_id
        child_id = request.child_agent_id

        # -------------------------------------------------------------------
        # 1. Validate parent existence and active status
        # -------------------------------------------------------------------
        if not self._agent_registry.exists(parent_id):
            return self._create_block_decision(
                request,
                f"Unknown parent agent '{parent_id}' not found in AgentRegistry",
            )
        parent_def = self._agent_registry.get(parent_id)
        if parent_def.status != AgentStatus.ACTIVE:
            return self._create_block_decision(
                request,
                f"Parent agent '{parent_id}' is inactive (status: {parent_def.status.value})",
            )

        # -------------------------------------------------------------------
        # 2. Validate child existence and active status
        # -------------------------------------------------------------------
        if not self._agent_registry.exists(child_id):
            return self._create_block_decision(
                request,
                f"Unknown child agent '{child_id}' not found in AgentRegistry",
            )
        child_def = self._agent_registry.get(child_id)
        if child_def.status != AgentStatus.ACTIVE:
            return self._create_block_decision(
                request,
                f"Child agent '{child_id}' is inactive (status: {child_def.status.value})",
            )

        # Self-delegation check
        if parent_id == child_id:
            return self._create_block_decision(
                request,
                f"Circular delegation detected: agent '{parent_id}' cannot delegate to itself",
            )

        # -------------------------------------------------------------------
        # 3. Prevent duplicate delegation ID
        # -------------------------------------------------------------------
        if self._delegation_registry.exists(request.delegation_id):
            return self._create_block_decision(
                request,
                f"Duplicate delegation ID '{request.delegation_id}' already registered",
            )

        # -------------------------------------------------------------------
        # 4. Validate ancestor chain integrity, depth, and circularity
        # -------------------------------------------------------------------
        parent_chain = self._delegation_registry.chain_for(parent_id)

        # Check chain consistency / tampering
        for i, rec in enumerate(parent_chain):
            if not self._agent_registry.exists(rec.parent_agent_id):
                return self._create_block_decision(
                    request,
                    f"Tampered delegation chain: unknown parent '{rec.parent_agent_id}' in chain",
                )
            p_agent = self._agent_registry.get(rec.parent_agent_id)
            if p_agent.status != AgentStatus.ACTIVE:
                return self._create_block_decision(
                    request,
                    f"Tampered delegation chain: inactive parent '{rec.parent_agent_id}' in chain",
                )
            if i > 0:
                prev_rec = parent_chain[i - 1]
                if prev_rec.child_agent_id != rec.parent_agent_id or rec.depth != prev_rec.depth + 1:
                    return self._create_block_decision(
                        request,
                        "Inconsistent or tampered delegation chain detected",
                    )

        # Circular delegation check: child must not already appear in parent's ancestry
        for rec in parent_chain:
            if rec.parent_agent_id == child_id or rec.child_agent_id == child_id:
                return self._create_block_decision(
                    request,
                    f"Circular delegation detected: child '{child_id}' is an ancestor of parent '{parent_id}'",
                )

        # Depth check
        parent_depth = max((rec.depth for rec in parent_chain), default=0)
        new_depth = parent_depth + 1
        if new_depth > self._max_depth:
            return self._create_block_decision(
                request,
                f"Delegation depth {new_depth} exceeds maximum allowed limit {self._max_depth}",
            )

        # Check if parent was restricted from sub-delegating
        if parent_chain:
            last_parent_record = parent_chain[-1]
            if last_parent_record.max_subdelegation_depth == 0:
                return self._create_block_decision(
                    request,
                    f"Parent agent '{parent_id}' is not authorized to sub-delegate permissions",
                )

        # -------------------------------------------------------------------
        # 5. Check Parent explicit AGENT_DELEGATE permission
        # -------------------------------------------------------------------
        if not self._permission_registry.exists(parent_id):
            return self._create_block_decision(
                request,
                f"Missing permission profile for parent agent '{parent_id}'",
            )
        parent_profile = self._permission_registry.get(parent_id)
        parent_permissions = parent_profile.permissions

        has_delegate_permission = any(
            p.scope == PermissionScope.AGENT_DELEGATE for p in parent_permissions
        )
        if not has_delegate_permission:
            return self._create_block_decision(
                request,
                f"Parent agent '{parent_id}' lacks explicit AGENT_DELEGATE permission",
            )

        # -------------------------------------------------------------------
        # 6. Determine Effective Parent Authority & Original User Scope
        # -------------------------------------------------------------------
        # If parent was delegated permissions, its effective authority is limited
        # by its prior delegation record
        if parent_chain:
            parent_effective_perms = parent_chain[-1].effective_permissions
            root_user_scope = parent_chain[0].original_user_scope
        else:
            parent_effective_perms = parent_permissions
            root_user_scope = parent_permissions

        # If request explicitly specifies original_user_scope, it must be preserved
        if request.original_user_scope is not None:
            user_scope = request.original_user_scope
        else:
            user_scope = root_user_scope

        # -------------------------------------------------------------------
        # 7. Evaluate Organization Policies via SecurityPolicyEngine (if configured)
        # -------------------------------------------------------------------
        engine_output: Optional[SecurityDecisionOutput] = None
        if self._policy_engine is not None:
            # Check if organization policies exist
            registered_policies = self._policy_engine._policy_registry.list_policies()
            active_policies = [p for p in registered_policies if p.enabled]
            if active_policies:
                # Evaluate each requested permission against organization policies
                for req_perm in request.requested_permissions:
                    p_out = self._policy_engine.evaluate(
                        request_id=request.delegation_id,
                        agent_id=parent_id,
                        scope=req_perm.scope,
                        resource=req_perm.resource,
                        context=dict(req_perm.constraints),
                    )
                    if p_out.decision != PolicyDecision.ALLOW:
                        return self._create_block_decision(
                            request,
                            f"Delegation of permission '{req_perm.permission_id}' blocked by security policy: {p_out.reason}",
                            user_scope=user_scope,
                            engine_output=p_out,
                        )
                    engine_output = p_out

        # -------------------------------------------------------------------
        # 8. Deterministic Permission Attenuation
        # -------------------------------------------------------------------
        attenuation_result = self._attenuate_permissions(
            requested_permissions=request.requested_permissions,
            parent_permissions=parent_effective_perms,
            user_scope=user_scope,
            child_def=child_def,
        )

        if not attenuation_result["allowed"]:
            return self._create_block_decision(
                request,
                attenuation_result["reason"],
                user_scope=user_scope,
                engine_output=engine_output,
            )

        effective_permissions: Tuple[Permission, ...] = attenuation_result["effective_permissions"]

        # -------------------------------------------------------------------
        # 9. Create and Register Immutable DelegationRecord
        # -------------------------------------------------------------------
        child_profile = DelegatedPermissionProfile(
            agent_id=child_id,
            permissions=effective_permissions,
            delegation_id=request.delegation_id,
            parent_agent_id=parent_id,
            created_at=datetime.now(timezone.utc),
        )

        record = DelegationRecord(
            delegation_id=request.delegation_id,
            parent_agent_id=parent_id,
            child_agent_id=child_id,
            requested_permissions=request.requested_permissions,
            effective_permissions=effective_permissions,
            child_permission_profile=child_profile,
            original_user_scope=user_scope,
            depth=new_depth,
            max_subdelegation_depth=request.max_subdelegation_depth,
            timestamp=datetime.now(timezone.utc),
            decision_output=engine_output,
            metadata=request.metadata,
        )

        try:
            self._delegation_registry.register(record)
        except ValueError as exc:
            return self._create_block_decision(
                request,
                f"Failed to register delegation: {exc}",
                user_scope=user_scope,
                engine_output=engine_output,
            )

        return DelegationDecision(
            allowed=True,
            decision=PolicyDecision.ALLOW,
            reason="Delegation authorized and registered successfully",
            parent_agent_id=parent_id,
            child_agent_id=child_id,
            requested_permissions=request.requested_permissions,
            original_user_scope=user_scope,
            record=record,
            engine_output=engine_output,
            delegation_id=request.delegation_id,
            metadata=request.metadata,
            timestamp=datetime.now(timezone.utc),
        )

    # -----------------------------------------------------------------------
    # Helper: Permission Attenuation Engine
    # -----------------------------------------------------------------------
    def _attenuate_permissions(
        self,
        requested_permissions: Tuple[Permission, ...],
        parent_permissions: Tuple[Permission, ...],
        user_scope: Tuple[Permission, ...],
        child_def: AgentDefinition,
    ) -> Dict[str, Any]:
        """Verify that every requested permission is a strict subset of parent permissions and user scope."""
        if not requested_permissions:
            return {
                "allowed": True,
                "reason": "Empty permission set granted",
                "effective_permissions": (),
            }

        effective_perms: List[Permission] = []

        for req_perm in requested_permissions:
            # 1. Child tool boundary check against child's AgentDefinition
            if req_perm.scope == PermissionScope.TOOL_EXECUTE:
                if child_def.allowed_tools != ["*"] and req_perm.resource not in child_def.allowed_tools:
                    return {
                        "allowed": False,
                        "reason": f"Tool expansion attempt: tool '{req_perm.resource}' exceeds child's allowed_tools boundary",
                        "effective_permissions": (),
                    }

            # 2. Check against Parent Permissions (Rule 1, 3, 4, 5)
            match_parent = self._match_and_attenuate_single(req_perm, parent_permissions, role="parent")
            if not match_parent["allowed"]:
                return match_parent

            # 3. Check against Original User Scope (Rule 2)
            match_user = self._match_and_attenuate_single(req_perm, user_scope, role="original user scope")
            if not match_user["allowed"]:
                return match_user

            effective_perms.append(req_perm)

        return {
            "allowed": True,
            "reason": "Permissions successfully attenuated",
            "effective_permissions": tuple(effective_perms),
        }

    def _match_and_attenuate_single(
        self,
        req_perm: Permission,
        authority_perms: Tuple[Permission, ...],
        role: str,
    ) -> Dict[str, Any]:
        """Check if req_perm is covered by authority_perms without escalation or loosening."""
        # 1. Scope check (Rule 3)
        matching_scopes = [p for p in authority_perms if p.scope == req_perm.scope]
        if not matching_scopes:
            return {
                "allowed": False,
                "reason": f"Scope expansion attempt: requested scope '{req_perm.scope.value}' not present in {role}",
            }

        # 2. Resource check & Wildcard escalation check (Rule 3, 5)
        # Check if any authority permission has wildcard or exact resource match
        exact_match_perms = [p for p in matching_scopes if p.resource == req_perm.resource]
        wildcard_perms = [p for p in matching_scopes if p.resource == "*"]

        if req_perm.resource == "*":
            # Child requests wildcard resource
            if not wildcard_perms:
                return {
                    "allowed": False,
                    "reason": f"Wildcard escalation attempt: requested wildcard resource '*' but {role} has only concrete resources",
                }
            candidate_perms = wildcard_perms
        else:
            # Child requests concrete resource
            if exact_match_perms:
                candidate_perms = exact_match_perms
            elif wildcard_perms:
                candidate_perms = wildcard_perms
            else:
                return {
                    "allowed": False,
                    "reason": f"Resource expansion attempt: resource '{req_perm.resource}' not authorized in {role}",
                }

        # 3. Constraint checking (Rule 4: Constraints must remain equally restrictive or become stricter)
        constraint_satisfied = False
        last_constraint_error = ""

        for auth_p in candidate_perms:
            is_valid, err = self._verify_constraint_attenuation(
                req_constraints=req_perm.constraints,
                auth_constraints=auth_p.constraints,
            )
            if is_valid:
                constraint_satisfied = True
                break
            else:
                last_constraint_error = err

        if not constraint_satisfied:
            return {
                "allowed": False,
                "reason": f"Constraint weakening attempt: {last_constraint_error}",
            }

        return {"allowed": True, "reason": "Authorized"}

    @staticmethod
    def _verify_constraint_attenuation(
        req_constraints: Mapping[str, Any],
        auth_constraints: Mapping[str, Any],
    ) -> Tuple[bool, str]:
        """Verify that req_constraints is equally restrictive or stricter than auth_constraints."""
        # For every constraint in auth_constraints, req_constraints must satisfy it
        for key, auth_val in auth_constraints.items():
            if key not in req_constraints:
                # Omission of an authority constraint weakens security
                return False, f"missing required constraint '{key}' from authority"

            req_val = req_constraints[key]

            # Numeric max_* comparisons: req_val must be <= auth_val
            if key.startswith("max_"):
                if not isinstance(req_val, (int, float)) or not isinstance(auth_val, (int, float)):
                    return False, f"numeric constraint '{key}' requires int or float"
                if isinstance(req_val, bool) or isinstance(auth_val, bool):
                    return False, f"numeric constraint '{key}' cannot be boolean"
                if req_val > auth_val:
                    return False, f"constraint '{key}' ({req_val}) is looser than authority limit ({auth_val})"

            # Numeric min_* comparisons: req_val must be >= auth_val
            elif key.startswith("min_"):
                if not isinstance(req_val, (int, float)) or not isinstance(auth_val, (int, float)):
                    return False, f"numeric constraint '{key}' requires int or float"
                if isinstance(req_val, bool) or isinstance(auth_val, bool):
                    return False, f"numeric constraint '{key}' cannot be boolean"
                if req_val < auth_val:
                    return False, f"constraint '{key}' ({req_val}) is looser than authority minimum ({auth_val})"

            # Sequences / sets: req_val items must be a subset of auth_val items
            elif isinstance(auth_val, (list, tuple, set, frozenset)):
                if not isinstance(req_val, (list, tuple, set, frozenset)):
                    return False, f"collection constraint '{key}' mismatch"
                if not set(req_val).issubset(set(auth_val)):
                    return False, f"collection constraint '{key}' contains unauthorized elements"

            # Strict equality for exact/literal constraints
            else:
                if req_val != auth_val:
                    return False, f"constraint '{key}' value mismatch ({req_val} != {auth_val})"

        return True, ""

    # -----------------------------------------------------------------------
    # Helper: Construct BLOCK Decision with Full Audit Evidence
    # -----------------------------------------------------------------------
    def _create_block_decision(
        self,
        request: DelegationRequest,
        reason: str,
        user_scope: Optional[Tuple[Permission, ...]] = None,
        engine_output: Optional[SecurityDecisionOutput] = None,
    ) -> DelegationDecision:
        """Create a fail-closed DelegationDecision containing structured audit evidence."""
        if engine_output is None:
            engine_output = SecurityDecisionOutput(
                request_id=request.delegation_id,
                decision=PolicyDecision.BLOCK,
                agent_id=request.parent_agent_id,
                scope=PermissionScope.AGENT_DELEGATE,
                resource=request.child_agent_id,
                policy_id=None,
                reason=reason,
                timestamp=datetime.now(timezone.utc),
            )

        return DelegationDecision(
            allowed=False,
            decision=PolicyDecision.BLOCK,
            reason=reason,
            parent_agent_id=request.parent_agent_id,
            child_agent_id=request.child_agent_id,
            requested_permissions=request.requested_permissions,
            original_user_scope=user_scope or request.original_user_scope or (),
            record=None,
            engine_output=engine_output,
            delegation_id=request.delegation_id,
            metadata=request.metadata,
            timestamp=datetime.now(timezone.utc),
        )
