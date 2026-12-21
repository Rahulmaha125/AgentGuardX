"""Framework-independent security contracts for AgentGuard Phase 1.

This module defines normalized, framework-neutral data structures that form the
contract between external callers (future SDKs, framework adapters, REST clients)
and the AgentGuard Security Core.

No LangGraph, LangChain, CrewAI, AutoGen, or OpenAI Agents SDK types are imported
or referenced here. All models are pure Pydantic v2 with explicit validation.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field, field_validator

from security.enums import PermissionScope, PolicyDecision


# ---------------------------------------------------------------------------
# Identity Enums
# ---------------------------------------------------------------------------


class AgentIdentityStatus(str, Enum):
    """Agent identity lifecycle status.

    REGISTERED   - Identity created but not yet activated.
    ACTIVE       - Identity is active and may authenticate.
    SUSPENDED    - Identity temporarily disabled; no protected operations allowed.
    REVOKED      - Identity permanently disabled; cannot be re-activated.
    """

    REGISTERED = "registered"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class CredentialStatus(str, Enum):
    """Credential lifecycle status."""

    ACTIVE = "active"
    ROTATED = "rotated"
    REVOKED = "revoked"
    EXPIRED = "expired"


# ---------------------------------------------------------------------------
# Identity & Principal Models
# ---------------------------------------------------------------------------


class OrganizationIdentity(BaseModel):
    """Organization-scoped identity.

    Every agent belongs to exactly one organization. Organization isolation is
    enforced at every layer of the Security Core.
    """

    model_config = {"frozen": True}

    organization_id: str = Field(..., description="Unique, non-empty organization identifier")
    name: str = Field(..., description="Human-readable organization name")
    active: bool = Field(default=True, description="Whether the organization is active")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the organization was created",
    )

    @field_validator("organization_id", "name")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()


class AgentIdentity(BaseModel):
    """Framework-independent agent identity.

    Separated from organization identity to enforce organization-scoped access.
    An agent cannot access another organization's identity or resources.
    """

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Unique, non-empty agent identifier")
    organization_id: str = Field(..., description="Owning organization identifier")
    name: str = Field(..., description="Human-readable agent name")
    role: str = Field(..., description="Description of the agent's responsibility")
    status: AgentIdentityStatus = Field(
        default=AgentIdentityStatus.REGISTERED,
        description="Current lifecycle status",
    )
    registered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the agent identity was created",
    )
    updated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the agent identity was last updated",
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized, JSON-serializable supplementary metadata",
    )

    @field_validator("agent_id", "organization_id", "name", "role")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("registered_at", "updated_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _sanitize_metadata(cls, v: Any) -> Dict[str, Any]:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("metadata must be a dictionary")
        import json

        try:
            json.dumps(v, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be JSON-serializable") from exc
        return v


class AgentCredential(BaseModel):
    """Protected credential record for an agent.

    Only a protected representation (HMAC-SHA256 digest) is stored. Plaintext
    credentials are never persisted or returned in API responses.
    """

    model_config = {"frozen": True}

    credential_id: str = Field(..., description="Unique credential identifier (key ID)")
    agent_id: str = Field(..., description="Agent identifier this credential belongs to")
    organization_id: str = Field(..., description="Organization identifier")
    credential_hash: str = Field(
        ..., description="HMAC-SHA256 digest of the credential (never plaintext)"
    )
    status: CredentialStatus = Field(default=CredentialStatus.ACTIVE)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the credential was created",
    )
    expires_at: Optional[datetime] = Field(
        default=None, description="Optional UTC expiration timestamp"
    )
    rotated_at: Optional[datetime] = Field(
        default=None, description="UTC timestamp when the credential was last rotated"
    )
    revoked_at: Optional[datetime] = Field(
        default=None, description="UTC timestamp when the credential was revoked"
    )

    @field_validator("credential_id", "agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("created_at", "expires_at", "rotated_at", "revoked_at")
    @classmethod
    def _ensure_utc_or_none(cls, v: Optional[datetime]) -> Optional[datetime]:
        if v is None:
            return None
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)


class SecurityPrincipal(BaseModel):
    """Authenticated caller principal.

    Produced only after successful cryptographic authentication. Contains the
    verified identity and organization context for all downstream authorization
    decisions.
    """

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Verified agent identifier")
    organization_id: str = Field(..., description="Verified organization identifier")
    agent_name: str = Field(..., description="Verified agent name")
    agent_role: str = Field(..., description="Verified agent role")
    identity_status: AgentIdentityStatus = Field(..., description="Verified identity status")
    credential_id: str = Field(..., description="Credential used for authentication")
    authenticated_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of authentication",
    )
    auth_method: str = Field(
        default="hmac_sha256", description="Authentication method used"
    )

    @field_validator("agent_id", "organization_id", "agent_name", "agent_role", "credential_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("authenticated_at")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @property
    def is_active(self) -> bool:
        """True if the identity status is ACTIVE."""
        return self.identity_status == AgentIdentityStatus.ACTIVE

    @property
    def is_authenticated(self) -> bool:
        """True if the principal was successfully authenticated."""
        return True


# ---------------------------------------------------------------------------
# Request & Context Models
# ---------------------------------------------------------------------------


class SecurityContext(BaseModel):
    """Normalized security context for authorization evaluation.

    Carries request-scoped metadata that policies and permission constraints may
    reference. All values are sanitized before storage.
    """

    model_config = {"frozen": True}

    request_id: str = Field(..., description="Unique request correlation identifier")
    agent_id: str = Field(..., description="Agent making the request")
    organization_id: str = Field(..., description="Agent's organization")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the request",
    )
    source_ip: Optional[str] = Field(
        default=None, description="Optional source IP address"
    )
    user_agent: Optional[str] = Field(
        default=None, description="Optional caller user agent"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized, JSON-serializable request metadata",
    )

    @field_validator("request_id", "agent_id", "organization_id")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _sanitize_metadata(cls, v: Any) -> Dict[str, Any]:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("metadata must be a dictionary")
        import json

        try:
            json.dumps(v, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be JSON-serializable") from exc
        return v


class SecurityRequest(BaseModel):
    """Normalized authorization request submitted to the Security Core.

    Framework-agnostic: contains identity, action, resource, and context without
    any AI framework-specific types.
    """

    model_config = {"frozen": True}

    request_id: str = Field(..., description="Unique request correlation identifier")
    agent_id: str = Field(..., description="Agent requesting authorization")
    organization_id: str = Field(..., description="Agent's organization")
    scope: PermissionScope = Field(..., description="Requested action scope")
    resource: str = Field(..., description="Target tool or resource name")
    context: Optional[Dict[str, Any]] = Field(
        default_factory=dict,
        description="Optional request context for policy condition evaluation",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the request",
    )

    @field_validator("request_id", "agent_id", "organization_id", "resource")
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

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("context", mode="before")
    @classmethod
    def _sanitize_context(cls, v: Any) -> Optional[Dict[str, Any]]:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("context must be a dictionary")
        import json

        try:
            json.dumps(v, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("context must be JSON-serializable") from exc
        return v


# ---------------------------------------------------------------------------
# Authorization Result
# ---------------------------------------------------------------------------


class AuthorizationResult(BaseModel):
    """Immutable result of an authorization evaluation.

    The decision field is strictly one of ALLOW, BLOCK, or REQUIRE_APPROVAL.
    These values never silently convert to one another.
    """

    model_config = {"frozen": True}

    request_id: str = Field(..., description="Unique request correlation identifier")
    decision: PolicyDecision = Field(
        ..., description="Authorization decision: ALLOW, BLOCK, REQUIRE_APPROVAL"
    )
    agent_id: str = Field(..., description="Agent identifier evaluated")
    organization_id: str = Field(..., description="Agent's organization")
    scope: PermissionScope = Field(..., description="Requested action scope")
    resource: str = Field(..., description="Target tool or resource")
    policy_id: Optional[str] = Field(
        default=None, description="Matching policy identifier, if any"
    )
    reason: str = Field(..., description="Traceable rationale for the decision")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the decision",
    )
    context_snapshot: Dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized snapshot of request context",
    )

    @field_validator("request_id", "agent_id", "organization_id", "resource", "reason")
    @classmethod
    def _validate_non_empty_str(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("must be a non-empty string")
        return v.strip()

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @property
    def is_allowed(self) -> bool:
        """True only when decision is ALLOW."""
        return self.decision == PolicyDecision.ALLOW

    @property
    def is_blocked(self) -> bool:
        """True only when decision is BLOCK."""
        return self.decision == PolicyDecision.BLOCK

    @property
    def requires_approval(self) -> bool:
        """True only when decision is REQUIRE_APPROVAL."""
        return self.decision == PolicyDecision.REQUIRE_APPROVAL


# ---------------------------------------------------------------------------
# Audit Event Models
# ---------------------------------------------------------------------------


class SecurityAuditEvent(BaseModel):
    """Sanitized security audit event for persistence.

    No plaintext credentials, secrets, or sensitive request payloads are stored.
    """

    model_config = {"frozen": True}

    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique audit event identifier",
    )
    request_id: str = Field(..., description="Request correlation identifier")
    agent_id: str = Field(..., description="Agent identifier, if applicable")
    organization_id: str = Field(..., description="Organization identifier")
    event_type: str = Field(
        ..., description="Category: agent_registration, authentication, authorization, etc."
    )
    action: Optional[str] = Field(
        default=None, description="Operation performed"
    )
    tool_name: Optional[str] = Field(
        default=None, description="Target tool or resource, if applicable"
    )
    decision: Optional[str] = Field(
        default=None, description="ALLOW, BLOCK, REQUIRE_APPROVAL, or None"
    )
    status: str = Field(..., description="Outcome status")
    reason: Optional[str] = Field(default=None, description="Non-sensitive explanation")
    policy_id: Optional[str] = Field(default=None, description="Policy ID, if applicable")
    correlation_id: Optional[str] = Field(
        default=None, description="Correlation ID for related events"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized, JSON-serializable supplementary metadata",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of the event",
    )

    @field_validator("event_id", "request_id", "agent_id", "organization_id", "event_type", "status")
    @classmethod
    def _validate_required_non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @field_validator("metadata", mode="before")
    @classmethod
    def _sanitize_metadata(cls, v: Any) -> Dict[str, Any]:
        if v is None:
            return {}
        if not isinstance(v, dict):
            raise ValueError("metadata must be a dictionary")
        import json

        try:
            json.dumps(v, sort_keys=True)
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be JSON-serializable") from exc
        return v


# ---------------------------------------------------------------------------
# Convenience Constructors
# ---------------------------------------------------------------------------


def new_request_id() -> str:
    """Generate a new unique request correlation ID."""
    return str(uuid.uuid4())


def new_event_id() -> str:
    """Generate a new unique audit event ID."""
    return str(uuid.uuid4())


def create_security_request(
    *,
    agent_id: str,
    organization_id: str,
    scope: PermissionScope,
    resource: str,
    context: Optional[Dict[str, Any]] = None,
    request_id: Optional[str] = None,
) -> SecurityRequest:
    """Factory for creating a validated SecurityRequest."""
    return SecurityRequest(
        request_id=request_id or new_request_id(),
        agent_id=agent_id,
        organization_id=organization_id,
        scope=scope,
        resource=resource,
        context=context or {},
    )


def create_security_context(
    *,
    agent_id: str,
    organization_id: str,
    request_id: str,
    source_ip: Optional[str] = None,
    user_agent: Optional[str] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> SecurityContext:
    """Factory for creating a validated SecurityContext."""
    return SecurityContext(
        request_id=request_id,
        agent_id=agent_id,
        organization_id=organization_id,
        source_ip=source_ip,
        user_agent=user_agent,
        metadata=metadata or {},
    )


def create_authorization_result(
    *,
    request_id: str,
    decision: PolicyDecision,
    agent_id: str,
    organization_id: str,
    scope: PermissionScope,
    resource: str,
    reason: str,
    policy_id: Optional[str] = None,
    context_snapshot: Optional[Dict[str, Any]] = None,
) -> AuthorizationResult:
    """Factory for creating a validated AuthorizationResult."""
    return AuthorizationResult(
        request_id=request_id,
        decision=decision,
        agent_id=agent_id,
        organization_id=organization_id,
        scope=scope,
        resource=resource,
        policy_id=policy_id,
        reason=reason,
        context_snapshot=context_snapshot or {},
    )
