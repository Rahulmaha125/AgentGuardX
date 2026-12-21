"""External AI Agent Integration Gateway Service (Step 11).

Connects external organizations' agents to AgentGuard's existing deterministic
SecurityPolicyEngine, DelegationEngine, ToolExecutionGateway, and SQLiteAuditRepository
using per-request isolated security state and server-side tool adapters.
"""

from __future__ import annotations

import uuid
import os
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Sequence

from pydantic import ValidationError

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from core.logging import get_logger
from database.audit_models import AuditEvent, AuditStorageError
from database.audit_repository import SQLiteAuditRepository
from external_integration.adapters import ExternalToolAdapterRegistry
from external_integration.models import ExternalConnectionStatus
from external_integration.registry import ExternalIdentityRegistry
from security.delegation import (
    DelegationDecision,
    DelegationEngine,
    DelegationRegistry,
    DelegationRequest,
)
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.gateway import ToolExecutionGateway
from security.identity import AgentPermissionProfile, PermissionRegistry
from security.policy import PolicyRegistry

logger = get_logger("external_integration.service")

_RESERVED_CONTEXT_KEYS = {
    "permissions",
    "permission_profile",
    "allowed_tools",
    "policies",
    "role",
    "is_admin",
    "admin",
    "credential",
    "token",
    "api_key",
    "secret",
    "password",
    "authorization",
}


class ExternalAuthError(PermissionError):
    """Raised when external agent authentication fails (HTTP 401)."""

    def __init__(self, message: str, *, request_id: str) -> None:
        super().__init__(message)
        self.request_id = request_id


class ExternalLifecycleError(PermissionError):
    """Raised when org/agent lifecycle blocks execution (HTTP 403)."""

    def __init__(self, message: str, *, request_id: str) -> None:
        super().__init__(message)
        self.request_id = request_id


class ExternalToolValidationError(ValueError):
    """Raised on unknown external tool or invalid parameters (HTTP 400/404/422)."""

    def __init__(
        self,
        message: str,
        *,
        request_id: str,
        status_code: int = 400,
    ) -> None:
        super().__init__(message)
        self.request_id = request_id
        self.status_code = status_code


class ExternalAdapterExecutionError(RuntimeError):
    """Raised when an authorized server-side adapter raises an internal error (HTTP 500)."""

    def __init__(self, message: str, *, request_id: str) -> None:
        super().__init__(message)
        self.request_id = request_id


@dataclass(frozen=True)
class ExternalAuthorizationResult:
    """Structured result returned on authorized external tool execution."""

    request_id: str
    organization_id: str
    agent_id: str
    tool_name: str
    decision: str
    status: str
    result: Dict[str, Any]
    delegation_id: Optional[str] = None


def _sanitize_caller_context(
    raw_context: Optional[Mapping[str, Any]],
    validated_params: Dict[str, Any],
) -> Dict[str, Any]:
    """Merge validated tool parameters with caller context while stripping reserved keys."""
    merged: Dict[str, Any] = {}
    if isinstance(raw_context, Mapping):
        for k, v in raw_context.items():
            key_str = str(k).strip()
            if not key_str or key_str.lower() in _RESERVED_CONTEXT_KEYS:
                continue
            merged[key_str] = v
    # Validated adapter parameters always take precedence over caller-supplied context
    merged.update(validated_params)
    return merged


class ExternalIntegrationService:
    """Orchestrates external identity verification, authorization, execution, and audit."""

    def __init__(
        self,
        identity_registry: ExternalIdentityRegistry,
        adapter_registry: ExternalToolAdapterRegistry,
    ) -> None:
        self._identities = identity_registry
        self._adapters = adapter_registry

    @property
    def identity_registry(self) -> ExternalIdentityRegistry:
        return self._identities

    @property
    def adapter_registry(self) -> ExternalToolAdapterRegistry:
        return self._adapters

    @staticmethod
    def _record_non_fatal_block_audit(
        audit_repo: Optional[SQLiteAuditRepository],
        event: AuditEvent,
    ) -> None:
        """Persist denial/auth audit events without masking security rejections."""
        if audit_repo is None:
            return
        try:
            audit_repo.record_event(event)
        except Exception as exc:
            logger.error(
                "Audit logging failed during external rejection request_id=%s (%s)",
                event.request_id,
                type(exc).__name__,
            )

    def connect_agent(
        self,
        *,
        organization_id: str,
        agent_id: str,
        credential: str,
        audit_repository: Optional[SQLiteAuditRepository] = None,
    ):
        """Authenticate an external agent and record connection lifecycle audit."""
        request_id = str(uuid.uuid4())
        clean_org = organization_id.strip() if isinstance(organization_id, str) else "unknown-org"
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else "unknown-agent"

        try:
            updated = self._identities.connect_agent(clean_org, clean_agent, credential)
        except PermissionError as exc:
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent or "unknown-agent",
                    event_type="external_auth",
                    action="connect",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason=str(exc),
                    metadata={
                        "organization_id": clean_org or "unknown-org",
                        "ecosystem": "external",
                    },
                ),
            )
            raise ExternalAuthError(str(exc), request_id=request_id) from exc

        if audit_repository is not None:
            audit_repository.record_event(
                AuditEvent(
                    request_id=request_id,
                    agent_id=updated.agent_id,
                    event_type="external_auth",
                    action="connect",
                    decision=PolicyDecision.ALLOW.value,
                    status="allowed",
                    reason="External agent authenticated and connected",
                    metadata={
                        "organization_id": updated.organization_id,
                        "ecosystem": "external",
                        "connection_status": updated.connection_status.value,
                    },
                )
            )
        return updated

    def revoke_agent(
        self,
        *,
        organization_id: str,
        agent_id: str,
        audit_repository: Optional[SQLiteAuditRepository] = None,
    ):
        """Revoke an external agent connection and persist lifecycle audit."""
        request_id = str(uuid.uuid4())
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else ""
        updated = self._identities.revoke_agent(clean_org, clean_agent)
        if audit_repository is not None:
            audit_repository.record_event(
                AuditEvent(
                    request_id=request_id,
                    agent_id=updated.agent_id,
                    event_type="external_lifecycle",
                    action="revoke",
                    decision=PolicyDecision.BLOCK.value,
                    status="revoked",
                    reason="External agent connection revoked",
                    metadata={
                        "organization_id": updated.organization_id,
                        "ecosystem": "external",
                        "connection_status": updated.connection_status.value,
                    },
                )
            )
        return updated

    def rotate_agent_credential(
        self,
        *,
        organization_id: str,
        agent_id: str,
        credential: str,
        audit_repository: Optional[SQLiteAuditRepository] = None,
    ):
        """Replace an external agent credential and require a fresh connection."""
        request_id = str(uuid.uuid4())
        updated = self._identities.rotate_agent_credential(
            organization_id,
            agent_id,
            credential,
        )
        if audit_repository is not None:
            audit_repository.record_event(
                AuditEvent(
                    request_id=request_id,
                    agent_id=updated.agent_id,
                    event_type="external_lifecycle",
                    action="credential_rotate",
                    decision=PolicyDecision.ALLOW.value,
                    status=updated.connection_status.value,
                    reason="External agent credential rotated",
                    metadata={
                        "organization_id": updated.organization_id,
                        "ecosystem": "external",
                        "connection_status": updated.connection_status.value,
                    },
                )
            )
        return updated

    def execute_external_tool(
        self,
        *,
        organization_id: str,
        agent_id: str,
        credential: str,
        tool_name: str,
        parameters: Mapping[str, Any],
        context: Optional[Mapping[str, Any]] = None,
        delegated_from_agent_id: Optional[str] = None,
        audit_repository: Optional[SQLiteAuditRepository] = None,
        request_id: Optional[str] = None,
        timestamp: Optional[datetime] = None,
        nonce: Optional[str] = None,
    ) -> ExternalAuthorizationResult:
        """Validate, authorize via SecurityPolicyEngine + Gateway, execute adapter, and audit."""
        request_id = (
            request_id.strip()
            if isinstance(request_id, str) and request_id.strip()
            else str(uuid.uuid4())
        )
        clean_org = organization_id.strip() if isinstance(organization_id, str) else ""
        clean_agent = agent_id.strip() if isinstance(agent_id, str) else ""
        clean_tool = tool_name.strip() if isinstance(tool_name, str) else ""

        base_meta = {
            "organization_id": clean_org or "unknown-org",
            "ecosystem": "external",
        }

        # 1. Organization existence & active check
        org = self._identities.get_organization(clean_org)
        if org is None or not org.active:
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent or "unknown-agent",
                    event_type="external_auth",
                    action="execute_tool",
                    tool_name=clean_tool or "unknown",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="Unknown or inactive external organization",
                    metadata=base_meta,
                ),
            )
            raise ExternalLifecycleError(
                "External organization is unknown or inactive",
                request_id=request_id,
            )

        # 2. External agent existence within organization boundary
        agent = self._identities.get_agent(clean_org, clean_agent)
        if agent is None:
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent or "unknown-agent",
                    event_type="external_auth",
                    action="execute_tool",
                    tool_name=clean_tool or "unknown",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="External agent not registered in organization",
                    metadata=base_meta,
                ),
            )
            raise ExternalAuthError(
                "External agent authentication failed",
                request_id=request_id,
            )

        # 3. Verify credential before trusting caller identity
        if not self._identities.verify_credential(clean_org, clean_agent, credential):
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent,
                    event_type="external_auth",
                    action="execute_tool",
                    tool_name=clean_tool or "unknown",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="Invalid external integration credential",
                    metadata=base_meta,
                ),
            )
            raise ExternalAuthError(
                "External agent authentication failed",
                request_id=request_id,
            )

        # 4. Lifecycle enforcement: must be ACTIVE (connected) and not REVOKED/REGISTERED
        if agent.connection_status == ExternalConnectionStatus.REVOKED:
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent,
                    event_type="external_lifecycle",
                    action="execute_tool",
                    tool_name=clean_tool or "unknown",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="External agent connection has been revoked",
                    metadata=base_meta,
                ),
            )
            raise ExternalLifecycleError(
                "External agent connection has been revoked",
                request_id=request_id,
            )

        if agent.connection_status != ExternalConnectionStatus.ACTIVE:
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent,
                    event_type="external_lifecycle",
                    action="execute_tool",
                    tool_name=clean_tool or "unknown",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason=(
                        f"External agent is '{agent.connection_status.value}' and must be connected before execution"
                    ),
                    metadata=base_meta,
                ),
            )
            raise ExternalLifecycleError(
                "External agent is not actively connected",
                request_id=request_id,
            )

        environment = os.getenv("AGENTGUARD_ENVIRONMENT", "development").strip().lower()
        clean_nonce = nonce.strip() if isinstance(nonce, str) else ""
        clean_request_id = request_id.strip() if isinstance(request_id, str) else ""
        request_timestamp = timestamp

        if environment == "production":
            missing_replay_fields = [
                name
                for name, value in (
                    ("request_id", clean_request_id),
                    ("timestamp", request_timestamp),
                    ("nonce", clean_nonce),
                )
                if not value
            ]
            if missing_replay_fields:
                self._record_non_fatal_block_audit(
                    audit_repository,
                    AuditEvent(
                        request_id=clean_request_id or str(uuid.uuid4()),
                        agent_id=clean_agent,
                        event_type="external_auth",
                        action="execute_tool",
                        tool_name=clean_tool or "unknown",
                        decision=PolicyDecision.BLOCK.value,
                        status="blocked",
                        reason="Production external execution replay fields missing",
                        metadata=base_meta,
                    ),
                )
                raise ExternalToolValidationError(
                    "Production external execution requires request_id, timestamp, and nonce",
                    request_id=clean_request_id or str(uuid.uuid4()),
                    status_code=400,
                )

        if request_timestamp is not None:
            if request_timestamp.tzinfo is None:
                raise ExternalToolValidationError(
                    "External execution timestamp must include timezone information",
                    request_id=request_id,
                    status_code=400,
                )
            request_timestamp = request_timestamp.astimezone(timezone.utc)
            now = datetime.now(timezone.utc)
            if abs((now - request_timestamp).total_seconds()) > 300:
                raise ExternalToolValidationError(
                    "External execution timestamp is outside the allowed replay window",
                    request_id=request_id,
                    status_code=409,
                )
        else:
            request_timestamp = datetime.now(timezone.utc)

        marker_type = "nonce"
        marker_value = clean_nonce or clean_request_id
        if marker_value:
            if not self._identities.consume_replay_marker(
                organization_id=clean_org,
                agent_id=clean_agent,
                marker_type=marker_type,
                marker_value=marker_value,
                request_timestamp=request_timestamp,
            ):
                self._record_non_fatal_block_audit(
                    audit_repository,
                    AuditEvent(
                        request_id=request_id,
                        agent_id=clean_agent,
                        event_type="external_auth",
                        action="execute_tool",
                        tool_name=clean_tool or "unknown",
                        decision=PolicyDecision.BLOCK.value,
                        status="blocked",
                        reason="Replay or duplicate external execution request",
                        metadata=base_meta,
                    ),
                )
                raise ExternalToolValidationError(
                    "Replay or duplicate external execution request",
                    request_id=request_id,
                    status_code=409,
                )

        # 5. Server-side adapter lookup & strict parameter validation (no arbitrary code)
        adapter = self._adapters.get(clean_tool)
        if adapter is None:
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent,
                    event_type="external_tool_validation",
                    action="execute_tool",
                    tool_name=clean_tool or "unknown",
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="Requested tool adapter is not registered",
                    metadata=base_meta,
                ),
            )
            raise ExternalToolValidationError(
                "Requested external tool is not registered",
                request_id=request_id,
                status_code=404,
            )

        if (
            adapter.allowed_organizations is not None
            and clean_org not in adapter.allowed_organizations
        ):
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent,
                    event_type="external_tool_execution",
                    action="execute_tool",
                    tool_name=clean_tool,
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="Tool adapter is restricted from this organization",
                    metadata=base_meta,
                ),
            )
            raise ExternalLifecycleError(
                "External organization is not authorized for the requested adapter",
                request_id=request_id,
            )

        try:
            validated_params_model = self._adapters.validate_parameters(clean_tool, parameters)
        except (ValidationError, ValueError, KeyError):
            self._record_non_fatal_block_audit(
                audit_repository,
                AuditEvent(
                    request_id=request_id,
                    agent_id=clean_agent,
                    event_type="external_tool_validation",
                    action="execute_tool",
                    tool_name=clean_tool,
                    decision=PolicyDecision.BLOCK.value,
                    status="blocked",
                    reason="Tool parameter schema validation failed",
                    metadata=base_meta,
                ),
            )
            raise ExternalToolValidationError(
                "Invalid parameters for external tool",
                request_id=request_id,
                status_code=422,
            )

        # 6. Build isolated per-request AgentGuard Security Engine & ToolExecutionGateway
        req_agent_reg = AgentRegistry()
        req_perm_reg = PermissionRegistry()
        req_policy_reg = PolicyRegistry()
        req_delegation_reg = DelegationRegistry()

        req_agent_reg.register(
            AgentDefinition(
                agent_id=agent.agent_id,
                name=agent.name,
                role=agent.role,
                capabilities=["external_integration"],
                allowed_tools=list(agent.allowed_tools),
                status=AgentStatus.ACTIVE,
            )
        )

        # Populate server-side policies (org-level + agent-level)
        seen_policy_ids = set()
        for pol in list(self._identities.get_organization_policies(clean_org)) + list(
            agent.policies
        ):
            if pol.policy_id not in seen_policy_ids:
                req_policy_reg.register(pol)
                seen_policy_ids.add(pol.policy_id)

        delegation_id_used: Optional[str] = None
        if delegated_from_agent_id is not None and delegated_from_agent_id.strip():
            parent_id = delegated_from_agent_id.strip()
            if parent_id == clean_agent:
                # Self-delegation: populate agent's profile so DelegationEngine rejects
                # deterministically via its self-delegation guard and emits BLOCK audit.
                req_perm_reg.register(
                    AgentPermissionProfile(
                        agent_id=agent.agent_id,
                        permissions=agent.permissions,
                    )
                )
            else:
                parent_agent = self._identities.get_agent(clean_org, parent_id)
                if (
                    parent_agent is None
                    or parent_agent.connection_status != ExternalConnectionStatus.ACTIVE
                ):
                    self._record_non_fatal_block_audit(
                        audit_repository,
                        AuditEvent(
                            request_id=request_id,
                            agent_id=clean_agent,
                            event_type="delegation",
                            action="delegate",
                            tool_name=clean_tool,
                            decision=PolicyDecision.BLOCK.value,
                            status="blocked",
                            reason="Parent delegating external agent is unknown or inactive in organization",
                            parent_agent_id=parent_id,
                            child_agent_id=clean_agent,
                            metadata=base_meta,
                        ),
                    )
                    raise ExternalLifecycleError(
                        "Parent delegating agent is not active in this organization",
                        request_id=request_id,
                    )

                req_agent_reg.register(
                    AgentDefinition(
                        agent_id=parent_agent.agent_id,
                        name=parent_agent.name,
                        role=parent_agent.role,
                        capabilities=["external_integration"],
                        allowed_tools=list(parent_agent.allowed_tools),
                        status=AgentStatus.ACTIVE,
                    )
                )
                req_perm_reg.register(
                    AgentPermissionProfile(
                        agent_id=parent_agent.agent_id,
                        permissions=parent_agent.permissions,
                    )
                )
                req_perm_reg.register(
                    AgentPermissionProfile(agent_id=agent.agent_id, permissions=())
                )
        else:
            req_perm_reg.register(
                AgentPermissionProfile(
                    agent_id=agent.agent_id,
                    permissions=agent.permissions,
                )
            )

        req_policy_engine = SecurityPolicyEngine(
            agent_registry=req_agent_reg,
            permission_registry=req_perm_reg,
            policy_registry=req_policy_reg,
        )

        def _gateway_audit_hook(dec_out: SecurityDecisionOutput) -> None:
            if audit_repository is None:
                return
            ev = AuditEvent.from_decision_output(
                dec_out,
                event_type="external_tool_execution",
            )
            enriched_meta = {**ev.metadata, **base_meta}
            enriched_event = ev.model_copy(update={"metadata": enriched_meta})
            audit_repository.record_event(enriched_event)

        def _delegation_audit_hook(del_dec: DelegationDecision) -> None:
            if audit_repository is None:
                return
            ev = AuditEvent.from_delegation_decision(del_dec, request_id=request_id)
            enriched_meta = {**ev.metadata, **base_meta}
            enriched_event = ev.model_copy(update={"metadata": enriched_meta})
            audit_repository.record_event(enriched_event)

        if delegated_from_agent_id is not None and delegated_from_agent_id.strip():
            parent_id = delegated_from_agent_id.strip()
            del_engine = DelegationEngine(
                agent_registry=req_agent_reg,
                permission_registry=req_perm_reg,
                policy_engine=req_policy_engine,
                delegation_registry=req_delegation_reg,
                audit_hook=_delegation_audit_hook,
            )
            del_req = DelegationRequest(
                delegation_id=f"ext-del-{request_id}-{clean_agent}",
                parent_agent_id=parent_id,
                child_agent_id=clean_agent,
                requested_permissions=tuple(
                    p for p in agent.permissions if p.scope == PermissionScope.TOOL_EXECUTE
                ),
                metadata={"request_id": request_id, "organization_id": clean_org},
            )
            del_dec = del_engine.delegate(del_req)
            if not del_dec.allowed:
                raise AuthorizationBlockedError(
                    f"External delegation blocked: {del_dec.reason}",
                    del_dec.engine_output,
                )
            delegation_id_used = del_req.delegation_id
            req_perm_reg.upsert(
                del_dec.record.child_permission_profile.to_agent_permission_profile()
            )

        req_gateway = ToolExecutionGateway(
            engine=req_policy_engine,
            audit_hook=_gateway_audit_hook,
        )

        eval_context = _sanitize_caller_context(
            context,
            validated_params_model.model_dump(),
        )

        # Wrap adapter invocation so runtime exceptions inside an authorized adapter
        # are mapped safely without exposing internal stack traces or secrets.
        def _safe_adapter_call(params_model):
            try:
                return adapter.handler(params_model)
            except Exception as exc:
                logger.exception(
                    "External tool adapter error request_id=%s tool=%s",
                    request_id,
                    clean_tool,
                )
                self._record_non_fatal_block_audit(
                    audit_repository,
                    AuditEvent(
                        request_id=request_id,
                        agent_id=clean_agent,
                        event_type="external_adapter_error",
                        action="execute_tool",
                        tool_name=clean_tool,
                        status="error",
                        error_message="External tool adapter execution failed",
                        metadata=base_meta,
                    ),
                )
                raise ExternalAdapterExecutionError(
                    "Tool adapter failed during execution",
                    request_id=request_id,
                ) from exc

        result_payload = req_gateway.execute_tool(
            request_id,
            clean_agent,
            clean_tool,
            eval_context,
            _safe_adapter_call,
            validated_params_model,
        )

        return ExternalAuthorizationResult(
            request_id=request_id,
            organization_id=clean_org,
            agent_id=clean_agent,
            tool_name=clean_tool,
            decision=PolicyDecision.ALLOW.value,
            status="executed",
            result=result_payload,
            delegation_id=delegation_id_used,
        )
