"""Pydantic models for external organizations, agent identities, and lifecycles."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, Optional, Tuple

from pydantic import BaseModel, Field, field_validator

from security.identity import Permission
from security.policy import SecurityPolicy


class ExternalConnectionStatus(str, Enum):
    """Explicit connection lifecycle statuses for external AI agents.

    - REGISTERED: Identity & server-side permissions registered, not yet connected.
    - AUTHENTICATED: Credential verified during handshake (transient state before ACTIVE).
    - ACTIVE: Authenticated and actively connected to the integration gateway.
    - REVOKED: Deactivated or disconnected; all subsequent executions fail closed.
    """

    REGISTERED = "registered"
    AUTHENTICATED = "authenticated"
    ACTIVE = "active"
    REVOKED = "revoked"


class ExternalOrganization(BaseModel):
    """Registered external organization isolated within its own boundary."""

    model_config = {"frozen": True}

    organization_id: str = Field(..., description="Unique non-empty organization identifier")
    name: str = Field(..., description="Display name of the external organization")
    active: bool = Field(default=True, description="Whether organization integration is enabled")
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp of organization registration",
    )

    @field_validator("organization_id", "name")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()

    @field_validator("created_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("created_at must be timezone-aware")
        return value.astimezone(timezone.utc)


class ExternalAgentRecord(BaseModel):
    """Server-side external agent identity and authorization binding.

    ``credential_hash`` stores only an HMAC-SHA256 digest and is excluded from
    public view models and API responses.
    """

    model_config = {"frozen": True}

    agent_id: str = Field(..., description="Agent identifier unique within its organization")
    organization_id: str = Field(..., description="Owning external organization ID")
    name: str = Field(..., description="Human-readable external agent name")
    role: str = Field(default="external_agent", description="External agent role")
    allowed_tools: Tuple[str, ...] = Field(
        default_factory=tuple,
        description="Server-side tool boundary for this external agent",
    )
    permissions: Tuple[Permission, ...] = Field(
        default_factory=tuple,
        description="Server-side explicit Permission grants (never client-supplied at runtime)",
    )
    policies: Tuple[SecurityPolicy, ...] = Field(
        default_factory=tuple,
        description="Organization/agent-specific server-side SecurityPolicy rules",
    )
    credential_hash: str = Field(..., description="HMAC-SHA256 digest of integration credential")
    connection_status: ExternalConnectionStatus = Field(
        default=ExternalConnectionStatus.REGISTERED,
        description="Current connection lifecycle status",
    )
    registered_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC registration timestamp",
    )
    last_authenticated_at: Optional[datetime] = Field(
        default=None,
        description="UTC timestamp of most recent successful authentication",
    )
    revoked_at: Optional[datetime] = Field(
        default=None,
        description="UTC timestamp when revoked/disconnected, if applicable",
    )
    credential_expires_at: Optional[datetime] = Field(
        default=None,
        description="UTC timestamp when the integration credential expires",
    )

    @field_validator("agent_id", "organization_id", "name", "role", "credential_hash")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()

    @field_validator("allowed_tools", mode="before")
    @classmethod
    def _dedup_tools(cls, value: object) -> Tuple[str, ...]:
        if value is None:
            return ()
        if not isinstance(value, (list, tuple, set)):
            raise ValueError("allowed_tools must be a sequence of strings")
        seen = set()
        cleaned = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("tool names must be non-empty strings")
            name = item.strip()
            if name not in seen:
                seen.add(name)
                cleaned.append(name)
        return tuple(cleaned)

    @field_validator("credential_expires_at")
    @classmethod
    def _ensure_expiry_utc(cls, value: Optional[datetime]) -> Optional[datetime]:
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("credential_expires_at must be timezone-aware")
        return value.astimezone(timezone.utc)

    def to_public_view(self) -> "ExternalAgentView":
        """Return safe non-credential public status view."""
        return ExternalAgentView(
            organization_id=self.organization_id,
            agent_id=self.agent_id,
            name=self.name,
            role=self.role,
            allowed_tools=list(self.allowed_tools),
            connection_status=self.connection_status,
            authenticated=self.last_authenticated_at is not None
            and self.connection_status == ExternalConnectionStatus.ACTIVE,
            connected=self.connection_status == ExternalConnectionStatus.ACTIVE,
            registered_at=self.registered_at,
            last_authenticated_at=self.last_authenticated_at,
            revoked_at=self.revoked_at,
            credential_expires_at=self.credential_expires_at,
        )


class ExternalAgentView(BaseModel):
    """Public external agent representation without secrets or credential hashes."""

    organization_id: str
    agent_id: str
    name: str
    role: str
    allowed_tools: list[str]
    connection_status: ExternalConnectionStatus
    authenticated: bool
    connected: bool
    registered_at: datetime
    last_authenticated_at: Optional[datetime] = None
    revoked_at: Optional[datetime] = None
    credential_expires_at: Optional[datetime] = None
