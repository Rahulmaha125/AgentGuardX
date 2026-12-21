"""SDK authorization wrapping Phase 1 AuthorizationService.

Provides the authorize() entry point that returns AgentGuardDecision.
Fail-closed: any authentication or authorization error results in denial.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from security.authorization_service import AuthorizationService
from security.contracts import (
    PermissionScope,
    PolicyDecision,
    SecurityPrincipal,
    SecurityRequest,
    create_security_context,
    create_security_request,
)
from security.identity_provider import AgentIdentityProvider

from .config import AgentGuardConfig
from .exceptions import (
    AgentGuardApprovalRequiredError,
    AgentGuardAuthorizationError,
    AgentGuardBlockedError,
)
from .models import AgentGuardDecision, AgentGuardPrincipal, AgentGuardRequest


class SDKAuthorization:
    """SDK-facing authorization client.

    Wraps Phase 1 AuthorizationService to evaluate authorization requests
    and return AgentGuardDecision objects.
    """

    def __init__(
        self,
        *,
        config: AgentGuardConfig,
        authorization_service: AuthorizationService,
        identity_provider: AgentIdentityProvider,
    ) -> None:
        self._config = config
        self._authz_service = authorization_service
        self._identity_provider = identity_provider

    def authorize(
        self,
        *,
        principal: AgentGuardPrincipal,
        request: AgentGuardRequest,
    ) -> AgentGuardDecision:
        """Authorize a protected action.

        Returns AgentGuardDecision with decision ALLOW, BLOCK, or
        REQUIRE_APPROVAL.

        Raises:
            AgentGuardBlockedError: decision is BLOCK.
            AgentGuardApprovalRequiredError: decision is REQUIRE_APPROVAL.
            AgentGuardAuthorizationError: internal evaluation failure.
        """
        try:
            scope = PermissionScope(request.scope)
        except ValueError as exc:
            raise AgentGuardAuthorizationError(
                f"Invalid permission scope '{request.scope}'",
                reason_code="invalid_scope",
            ) from exc

        security_request = create_security_request(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            scope=scope,
            resource=request.resource,
            context=request.context,
            request_id=request.request_id,
        )

        security_context = create_security_context(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            request_id=request.request_id,
            metadata={"source": "agentguard_sdk"},
        )

        # Build SecurityPrincipal from AgentGuardPrincipal
        from security.contracts import AgentIdentityStatus

        try:
            identity_status = AgentIdentityStatus(principal.identity_status)
        except ValueError:
            identity_status = AgentIdentityStatus.REGISTERED

        security_principal = SecurityPrincipal(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            agent_name=principal.agent_name,
            agent_role=principal.agent_role,
            identity_status=identity_status,
            credential_id=principal.credential_id,
            authenticated_at=principal.authenticated_at,
            auth_method=principal.auth_method,
        )

        try:
            result = self._authz_service.authorize(
                principal=security_principal,
                request=security_request,
                context=security_context,
            )
        except Exception as exc:  # noqa: BLE001
            raise AgentGuardAuthorizationError(
                f"Authorization evaluation failed: {type(exc).__name__}",
                reason_code="authorization_error",
            ) from exc

        decision = AgentGuardDecision(
            request_id=result.request_id,
            decision=result.decision.value,
            agent_id=result.agent_id,
            organization_id=result.organization_id,
            scope=result.scope.value,
            resource=result.resource,
            reason=result.reason,
            timestamp=result.timestamp,
            policy_id=result.policy_id,
            context_snapshot=dict(result.context_snapshot)
            if result.context_snapshot
            else {},
        )

        if decision.is_blocked:
            raise AgentGuardBlockedError(
                message=decision.reason,
                request_id=decision.request_id,
                reason=decision.reason,
            )
        if decision.requires_approval:
            raise AgentGuardApprovalRequiredError(
                message=decision.reason,
                request_id=decision.request_id,
                reason=decision.reason,
            )

        return decision

    def is_authorized(
        self,
        *,
        principal: AgentGuardPrincipal,
        action: str,
        resource: str,
    ) -> bool:
        """Return True only if the action is explicitly ALLOWED.

        Fail-closed: BLOCK, REQUIRE_APPROVAL, and exceptions all return False.
        """
        try:
            req = AgentGuardRequest(
                agent_id=principal.agent_id,
                organization_id=principal.organization_id,
                scope="tool:execute",
                resource=resource,
                context={"action": action},
            )
            self.authorize(principal=principal, request=req)
            return True
        except (AgentGuardBlockedError, AgentGuardApprovalRequiredError):
            return False
        except AgentGuardAuthorizationError:
            return False
