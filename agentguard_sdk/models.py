"""AgentGuard Python SDK data models.

Pure Python dataclasses used for SDK input/output. No AI framework types.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional


@dataclass
class AgentGuardPrincipal:
    """Authenticated caller principal produced by the SDK."""

    agent_id: str
    organization_id: str
    agent_name: str
    agent_role: str
    identity_status: str
    credential_id: str
    authenticated_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    auth_method: str = "hmac_sha256"

    @property
    def is_active(self) -> bool:
        return self.identity_status == "active"

    @property
    def is_authenticated(self) -> bool:
        return True


@dataclass
class AgentGuardRequest:
    """Normalized authorization request submitted through the SDK."""

    agent_id: str
    organization_id: str
    scope: str
    resource: str
    context: Dict[str, Any] = field(default_factory=dict)
    request_id: Optional[str] = None
    timestamp: Optional[datetime] = None

    def __post_init__(self) -> None:
        if self.request_id is None:
            import uuid

            self.request_id = str(uuid.uuid4())
        if self.timestamp is None:
            self.timestamp = datetime.now(timezone.utc)


@dataclass
class AgentGuardDecision:
    """Authorization decision returned by the SDK."""

    request_id: str
    decision: str  # "ALLOW", "BLOCK", or "REQUIRE_APPROVAL"
    agent_id: str
    organization_id: str
    scope: str
    resource: str
    reason: str
    timestamp: datetime
    policy_id: Optional[str] = None
    context_snapshot: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_allowed(self) -> bool:
        return self.decision == "ALLOW"

    @property
    def is_blocked(self) -> bool:
        return self.decision == "BLOCK"

    @property
    def requires_approval(self) -> bool:
        return self.decision == "REQUIRE_APPROVAL"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "decision": self.decision,
            "agent_id": self.agent_id,
            "organization_id": self.organization_id,
            "scope": self.scope,
            "resource": self.resource,
            "reason": self.reason,
            "timestamp": self.timestamp.isoformat(),
            "policy_id": self.policy_id,
            "context_snapshot": self.context_snapshot,
        }
