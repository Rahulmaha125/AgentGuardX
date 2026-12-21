"""SDK protected execution wrapping Phase 1 RuntimeEnforcer.

Provides enforce_and_execute() - authorize then execute a callable only
when the decision is ALLOW. Fail-closed.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from security.runtime import EnforcementError, RuntimeEnforcer

from .config import AgentGuardConfig
from .exceptions import (
    AgentGuardApprovalRequiredError,
    AgentGuardBlockedError,
    AgentGuardAuthorizationError,
)
from .authorization import SDKAuthorization


class SDKExecutor:
    """SDK-facing protected execution client.

    Wraps Phase 1 RuntimeEnforcer to authorize and execute protected
    callables. Only ALLOW decisions proceed to execution.
    """

    def __init__(
        self,
        *,
        config: AgentGuardConfig,
        authorization: SDKAuthorization,
        enforcer: RuntimeEnforcer,
    ) -> None:
        self._config = config
        self._authorization = authorization
        self._enforcer = enforcer

    def enforce_and_execute(
        self,
        *,
        principal,
        action: str,
        resource: str,
        tool_callable: Callable[..., Any],
        scope: str = "tool:execute",
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
        **kwargs: Any,
    ) -> Any:
        """Authorize and, if ALLOWED, execute the provided callable.

        Returns tool_callable's return value on ALLOW.
        Raises AgentGuardBlockedError on BLOCK.
        Raises AgentGuardApprovalRequiredError on REQUIRE_APPROVAL.
        """
        from security.contracts import (
            AgentIdentityStatus,
            PermissionScope,
            SecurityContext,
            SecurityPrincipal,
            SecurityRequest,
            create_security_context,
            create_security_request,
        )

        try:
            scope_enum = PermissionScope(scope)
        except ValueError as exc:
            raise AgentGuardAuthorizationError(
                f"Invalid permission scope '{scope}'",
                reason_code="invalid_scope",
            ) from exc

        sec_principal = SecurityPrincipal(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            agent_name=principal.agent_name,
            agent_role=principal.agent_role,
            identity_status=AgentIdentityStatus(principal.identity_status),
            credential_id=principal.credential_id,
            authenticated_at=principal.authenticated_at,
            auth_method=principal.auth_method,
        )

        try:
            result = self._enforcer.enforce(
                principal=sec_principal,
                action=action,
                resource=resource,
                scope=scope_enum,
                context=context,
                request_id=request_id,
            )
        except EnforcementError as exc:
            # Fail-closed: any enforcement error results in denial
            raise AgentGuardAuthorizationError(
                f"Enforcement failed: {exc}",
                reason_code="enforcement_error",
            ) from exc

        if result.is_blocked:
            raise AgentGuardBlockedError(
                message=result.reason,
                request_id=result.request_id,
                reason=result.reason,
            )
        if result.requires_approval:
            raise AgentGuardApprovalRequiredError(
                message=result.reason,
                request_id=result.request_id,
                reason=result.reason,
            )

        # Execute exactly once
        return tool_callable(**kwargs)

    def is_authorized(
        self,
        *,
        principal,
        action: str,
        resource: str,
    ) -> bool:
        """Return True only if the action is explicitly ALLOWED."""
        try:
            self._authorization.is_authorized(
                principal=principal,
                action=action,
                resource=resource,
            )
            return True
        except Exception:  # noqa: BLE001
            return False
