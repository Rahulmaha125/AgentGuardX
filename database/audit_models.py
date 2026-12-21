"""Pydantic v2 audit event models and sanitization helpers for AgentGuard."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from pydantic import BaseModel, Field, field_validator

from security.engine import SecurityDecisionOutput, sanitize_context
from security.enums import PolicyDecision

AUDIT_SCHEMA_VERSION = 1
ALLOWED_AUDIT_DECISIONS = {
    PolicyDecision.ALLOW.value,
    PolicyDecision.BLOCK.value,
    PolicyDecision.REQUIRE_APPROVAL.value,
}


class AuditStorageError(Exception):
    """Raised when persistent security audit storage fails.

    Messages are intentionally generic/sanitized to avoid leaking SQLite paths,
    raw SQL, or sensitive runtime values.
    """


class AuditEvent(BaseModel):
    """Versioned, sanitized security audit event for SQLite persistence."""

    model_config = {"frozen": True}

    schema_version: int = Field(default=AUDIT_SCHEMA_VERSION, ge=1)
    event_id: str = Field(
        default_factory=lambda: str(uuid.uuid4()),
        description="Unique identifier for this audit event",
    )
    request_id: str = Field(..., description="Workflow or API request identifier")
    agent_id: str = Field(..., description="Acting agent identifier")
    event_type: str = Field(
        ...,
        description="Category: tool_execution, delegation, identity_check, or workflow_error",
    )
    action: Optional[str] = Field(
        default=None, description="Operation performed (e.g. execute_tool, delegate)"
    )
    tool_name: Optional[str] = Field(
        default=None, description="Attempted or executed tool/resource name, if applicable"
    )
    decision: Optional[str] = Field(
        default=None, description="ALLOW, BLOCK, REQUIRE_APPROVAL, or None for errors"
    )
    status: str = Field(
        ..., description="Outcome status (allowed, blocked, approval_required, error)"
    )
    reason: Optional[str] = Field(
        default=None, description="Grounded non-sensitive explanation for the decision"
    )
    policy_id: Optional[str] = Field(
        default=None, description="Policy ID responsible for decision, if any"
    )
    delegation_id: Optional[str] = Field(
        default=None, description="Delegation record identifier, if applicable"
    )
    parent_agent_id: Optional[str] = Field(
        default=None, description="Parent agent ID for delegation events"
    )
    child_agent_id: Optional[str] = Field(
        default=None, description="Child agent ID for delegation events"
    )
    error_message: Optional[str] = Field(
        default=None, description="Safe error description, if applicable"
    )
    metadata: Dict[str, Any] = Field(
        default_factory=dict,
        description="Sanitized JSON-serializable supplementary metadata",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="Timezone-aware UTC timestamp",
    )

    @field_validator("event_id", "request_id", "agent_id", "event_type", "status")
    @classmethod
    def _validate_required_non_empty(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()

    @field_validator(
        "action",
        "tool_name",
        "reason",
        "policy_id",
        "delegation_id",
        "parent_agent_id",
        "child_agent_id",
        "error_message",
    )
    @classmethod
    def _strip_optional_strings(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("optional string field must be str or None")
        clean = value.strip()
        return clean if clean else None

    @field_validator("decision", mode="before")
    @classmethod
    def _validate_decision(cls, value: Any) -> Optional[str]:
        if value is None:
            return None
        if isinstance(value, PolicyDecision):
            return value.value
        if isinstance(value, str):
            clean = value.strip().upper()
            if clean not in ALLOWED_AUDIT_DECISIONS:
                raise ValueError(
                    f"decision must be one of {sorted(ALLOWED_AUDIT_DECISIONS)}"
                )
            return clean
        raise ValueError(f"Invalid decision type: {type(value).__name__}")

    @field_validator("metadata", mode="before")
    @classmethod
    def _sanitize_and_validate_metadata(cls, value: Any) -> Dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, Mapping):
            raise ValueError("metadata must be a mapping/dictionary")
        sanitized = sanitize_context(value)
        try:
            # Verify JSON serializability deterministically
            json.dumps(sanitized)
        except (TypeError, ValueError) as exc:
            raise ValueError("metadata must be JSON-serializable") from exc
        return sanitized

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(timezone.utc)

    @classmethod
    def from_decision_output(
        cls,
        decision_output: SecurityDecisionOutput,
        *,
        event_type: str = "tool_execution",
    ) -> "AuditEvent":
        """Build a sanitized AuditEvent from a SecurityDecisionOutput."""
        if decision_output.decision == PolicyDecision.ALLOW:
            status = "allowed"
        elif decision_output.decision == PolicyDecision.REQUIRE_APPROVAL:
            status = "approval_required"
        else:
            status = "blocked"

        meta: Dict[str, Any] = {
            "scope": decision_output.scope.value,
            "context_snapshot": dict(decision_output.context_snapshot),
        }
        if decision_output.approval_requirement is not None:
            meta["required_role"] = decision_output.approval_requirement.required_role

        return cls(
            request_id=decision_output.request_id,
            agent_id=decision_output.agent_id,
            event_type=event_type,
            action="execute_tool",
            tool_name=decision_output.resource,
            decision=decision_output.decision.value,
            status=status,
            reason=decision_output.reason,
            policy_id=decision_output.policy_id,
            metadata=meta,
            timestamp=decision_output.timestamp,
        )

    @classmethod
    def from_delegation_decision(
        cls,
        delegation_decision: Any,
        *,
        request_id: Optional[str] = None,
    ) -> "AuditEvent":
        """Build a sanitized AuditEvent from a DelegationDecision."""
        record = getattr(delegation_decision, "record", None)
        engine_output = getattr(delegation_decision, "engine_output", None)
        decision_meta = getattr(delegation_decision, "metadata", None)

        delegation_id: Optional[str] = getattr(delegation_decision, "delegation_id", None)
        resolved_request_id = request_id
        meta: Dict[str, Any] = {}

        if not resolved_request_id and isinstance(decision_meta, Mapping):
            req_from_dec_meta = decision_meta.get("request_id")
            if isinstance(req_from_dec_meta, str) and req_from_dec_meta.strip():
                resolved_request_id = req_from_dec_meta.strip()

        if record is not None:
            delegation_id = record.delegation_id
            if not resolved_request_id and isinstance(record.metadata, Mapping):
                req_from_meta = record.metadata.get("request_id")
                if isinstance(req_from_meta, str) and req_from_meta.strip():
                    resolved_request_id = req_from_meta.strip()
            meta["depth"] = record.depth
            meta["effective_resources"] = [
                perm.resource for perm in record.effective_permissions
            ]
        elif engine_output is not None and not delegation_id:
            delegation_id = engine_output.request_id

        if not resolved_request_id:
            if delegation_id:
                resolved_request_id = delegation_id
            else:
                resolved_request_id = "unknown-request"

        return cls(
            request_id=resolved_request_id,
            agent_id=delegation_decision.parent_agent_id,
            event_type="delegation",
            action="delegate",
            tool_name=None,
            decision=delegation_decision.decision.value,
            status="allowed" if delegation_decision.allowed else "blocked",
            reason=delegation_decision.reason,
            policy_id=engine_output.policy_id if engine_output is not None else None,
            delegation_id=delegation_id,
            parent_agent_id=delegation_decision.parent_agent_id,
            child_agent_id=delegation_decision.child_agent_id,
            metadata=meta,
            timestamp=delegation_decision.timestamp,
        )
