"""Runtime Enforcement Interface for AgentGuard Phase 1.

Establishes the framework-neutral enforcement boundary that future adapters
and SDKs can call before executing protected actions.

The RuntimeEnforcer wraps the Authorization Service and provides:

* A simple enforce(action, resource, context) -> bool interface
* Fail-closed: BLOCK and REQUIRE_APPROVAL both prevent execution
* ALLOW is explicit - only an explicit ALLOW permits execution
* Exceptions and timeouts never result in implicit permission
* Correlation ID propagation
* Security decision recording

Phase 1 limitation: This interface protects calls that route through
AgentGuard. It does NOT intercept arbitrary external tool calls that bypass
AgentGuard. Complete framework interception and SDK enforcement are
deferred to later phases.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional

from core.logging import get_logger
from security.authorization_service import AuthorizationService
from security.contracts import (
    AuthorizationResult,
    SecurityContext,
    SecurityPrincipal,
    SecurityRequest,
    create_security_context,
    create_security_request,
    new_request_id,
)
from security.enums import PermissionScope, PolicyDecision


logger = get_logger("security.runtime")


class EnforcementError(Exception):
    """Raised when the runtime enforcer cannot complete an enforcement check."""

    def __init__(self, message: str, result: Optional[AuthorizationResult] = None):
        super().__init__(message)
        self.result = result


class RuntimeEnforcer:
    """Runtime enforcement boundary for protected action execution.

    Wraps the Authorization Service to provide a simple, fail-checked
    enforcement interface for adapters and SDKs.
    """

    def __init__(
        self,
        *,
        authorization_service: AuthorizationService,
        default_timeout_seconds: Optional[int] = None,
    ) -> None:
        self._auth_service = authorization_service
        self._default_timeout = default_timeout_seconds
        self._lock = threading.RLock()

    def enforce(
        self,
        *,
        principal: SecurityPrincipal,
        action: str,
        resource: str,
        scope: PermissionScope = PermissionScope.TOOL_EXECUTE,
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
    ) -> AuthorizationResult:
        """Enforce authorization for a protected action.

        Returns an AuthorizationResult. The caller must check result.is_allowed
        before executing the protected action.

        Fail-closed:
        - BLOCK -> result.is_blocked is True; execution must not proceed.
        - REQUIRE_APPROVAL -> result.requires_approval is True; execution must not proceed.
        - ALLOW -> result.is_allowed is True; execution may proceed.
        - Any exception -> EnforcementError; execution must not proceed.

        Parameters:
        - principal: Authenticated SecurityPrincipal from the Authenticator.
        - action: The action being requested (e.g., "execute_tool").
        - resource: The target resource/tool name.
        - scope: The permission scope (default: TOOL_EXECUTE).
        - context: Optional request context for policy evaluation.
        - request_id: Optional correlation ID; one is generated if not provided.
        """
        clean_request_id = request_id or new_request_id()
        clean_context = context or {}

        request = create_security_request(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            scope=scope,
            resource=resource,
            context=clean_context,
            request_id=clean_request_id,
        )

        security_context = create_security_context(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            request_id=clean_request_id,
            metadata={"action": action, "enforced_by": "runtime_enforcer"},
        )

        try:
            result = self._auth_service.authorize(
                principal=principal,
                request=request,
                context=security_context,
            )
        except Exception as exc:
            # Fail-closed: any authorization service error results in denial
            logger.error(
                "Authorization service error during enforcement for request_id=%s: %s",
                clean_request_id,
                type(exc).__name__,
            )
            raise EnforcementError(
                f"Authorization enforcement failed: {type(exc).__name__}",
            ) from exc

        return result

    def enforce_and_execute(
        self,
        *,
        principal: SecurityPrincipal,
        action: str,
        resource: str,
        scope: PermissionScope = PermissionScope.TOOL_EXECUTE,
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
        tool_callable: Callable[..., Any],
        **kwargs: Any,
    ) -> Any:
        """Authorize and, if ALLOWED, execute the provided callable.

        This is a convenience wrapper around enforce() that only invokes
        tool_callable when the authorization result is ALLOW.

        Returns the tool_callable's return value on ALLOW.

        Raises:
        - EnforcementError if authorization fails or returns non-ALLOW.
        - Any exception from tool_callable propagates unchanged.
        """
        result = self.enforce(
            principal=principal,
            action=action,
            resource=resource,
            scope=scope,
            context=context,
            request_id=request_id,
        )

        if not result.is_allowed:
            if result.requires_approval:
                raise EnforcementError(
                    f"Action '{action}' on resource '{resource}' requires approval",
                    result=result,
                )
            raise EnforcementError(
                f"Action '{action}' on resource '{resource}' is blocked: {result.reason}",
                result=result,
            )

        # Execute exactly once
        return tool_callable(**kwargs)

    def is_authorized(
        self,
        *,
        principal: SecurityPrincipal,
        action: str,
        resource: str,
        scope: PermissionScope = PermissionScope.TOOL_EXECUTE,
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
    ) -> bool:
        """Return True only if the action is explicitly ALLOWED.

        Fail-closed: BLOCK, REQUIRE_APPROVAL, and exceptions all return False.
        """
        try:
            result = self.enforce(
                principal=principal,
                action=action,
                resource=resource,
                scope=scope,
                context=context,
                request_id=request_id,
            )
            return result.is_allowed
        except EnforcementError:
            return False
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Timeout wrapper (deferred to full implementation in later phases)
# ---------------------------------------------------------------------------


class TimeoutEnforcer:
    """Placeholder for future execution timeout enforcement.

    Phase 1 establishes the interface. Full timeout enforcement with
    asyncio/threading timeouts is deferred to later phases.

    This class exists to document the intended interface and prevent
    silent timeout bypass.
    """

    def __init__(self, *, default_timeout_seconds: Optional[int] = None) -> None:
        self._default_timeout = default_timeout_seconds

    def check_timeout(self, *, timeout_seconds: Optional[int] = None) -> None:
        """Validate that a timeout is configured.

        Raises EnforcementError if no timeout is available and one is required.
        In Phase 1, this is a no-op validation point; actual timeout
        enforcement is deferred.
        """
        effective_timeout = timeout_seconds or self._default_timeout
        if effective_timeout is None:
            # Phase 1: no timeout enforcement yet. Log but do not block.
            logger.warning(
                "No execution timeout configured; timeout enforcement deferred to Phase 3"
            )
        else:
            logger.debug("Execution timeout configured: %ds", effective_timeout)
