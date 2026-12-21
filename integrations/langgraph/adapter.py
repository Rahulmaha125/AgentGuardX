"""LangGraph adapter for AgentGuard Phase 2.

Wraps LangGraph tool execution with AgentGuard Phase 1 Security Core
authorization. Provides:

* Protected tool wrappers that authorize before execution
* Correlation ID propagation through LangGraph config
* Audit event emission via configurable audit hook
* Fail-closed: BLOCK and REQUIRE_APPROVAL prevent execution
* ALLOW explicitly permits execution

LangGraph dependencies are isolated in this adapter module. The Security Core
remains framework-independent.

Usage:

    from integrations.langgraph.adapter import LangGraphAgentGuard

    engine = SecurityPolicyEngine(...)
    authz_service = AuthorizationService(engine=engine, ...)
    enforcer = RuntimeEnforcer(authorization_service=authz_service)

    guard = LangGraphAgentGuard(
        enforcer=enforcer,
        identity_provider=identity_provider,
        principal=principal,
    )

    protected_tool = guard.protect_tool(
        action="execute_tool",
        resource="fetch_account_history",
    )(fetch_account_history)

    result = protected_tool(account_id="ACC-1001", config={"configurable": {"request_id": "req-1"}})
"""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable, Dict, Optional

from agent_interface import NormalizedAgentExecutionInterface
from security.contracts import (
    AgentIdentityStatus,
    PermissionScope,
    SecurityPrincipal,
    create_security_context,
    create_security_request,
    new_request_id,
)
from security.enums import PolicyDecision
from security.identity_provider import AgentIdentityProvider
from security.runtime import EnforcementError, RuntimeEnforcer


class LangGraphAgentGuardError(Exception):
    """Raised when LangGraph tool execution is blocked or requires approval."""

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        decision: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.decision = decision


# Backward-compatible alias
AgentGuardError = LangGraphAgentGuardError


class LangGraphAgentGuard:
    """LangGraph adapter for AgentGuard authorization.

    Wraps Phase 1 RuntimeEnforcer to provide protected tool execution for
    LangGraph nodes. All tool calls through this adapter are authorized
    before execution.
    """

    def __init__(
        self,
        *,
        enforcer: RuntimeEnforcer,
        identity_provider: AgentIdentityProvider,
        principal: SecurityPrincipal,
        default_scope: str = "tool:execute",
        audit_hook=None,
    ) -> None:
        self._enforcer = enforcer
        self._identity_provider = identity_provider
        self._principal = principal
        self._default_scope = default_scope
        self._audit_hook = audit_hook

        # Build the NormalizedAgentExecutionInterface facade for compatibility
        self._interface = NormalizedAgentExecutionInterface(
            authorization_service=self._get_authz_service(enforcer),
            enforcer=enforcer,
            identity_provider=identity_provider,
        )

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _get_authz_service(enforcer: RuntimeEnforcer):
        """Best-effort retrieval of the AuthorizationService from an enforcer."""
        auth_service = getattr(enforcer, "_auth_service", None)
        if auth_service is None:
            from security.engine import SecurityPolicyEngine
            from security.identity import IdentityVerifier, PermissionRegistry
            from security.policy import PolicyRegistry
            from security.trust import TrustManager

            perm_reg = PermissionRegistry()
            pol_reg = PolicyRegistry()
            eng = SecurityPolicyEngine(
                identity_provider=None,
                permission_registry=perm_reg,
                policy_registry=pol_reg,
            )
            iv = IdentityVerifier(None, perm_reg)
            tm = TrustManager()
            auth_service = AuthorizationService(engine=eng, identity_verifier=iv, trust_manager=tm)
        return auth_service

    @staticmethod
    def _correlation_id(config: Optional[Dict[str, Any]] = None) -> str:
        """Extract or generate a correlation ID from LangGraph config."""
        if config is not None:
            configurable = config.get("configurable", {}) if isinstance(config, dict) else {}
            rid = configurable.get("request_id") or configurable.get("thread_id")
            if rid:
                return str(rid)
        return new_request_id()

    @staticmethod
    def _parse_scope(scope_value: str) -> PermissionScope:
        """Parse a scope string into a PermissionScope enum."""
        try:
            return PermissionScope(scope_value)
        except ValueError:
            return PermissionScope.TOOL_EXECUTE

    def _emit_audit(
        self,
        *,
        request_id: str,
        decision: str,
        resource: str,
        reason: str,
    ) -> None:
        """Emit an audit event via the configured audit hook."""
        if self._audit_hook is None:
            return
        try:
            self._audit_hook(
                {
                    "request_id": request_id,
                    "agent_id": self._principal.agent_id,
                    "organization_id": self._principal.organization_id,
                    "decision": decision,
                    "resource": resource,
                    "reason": reason,
                }
            )
        except Exception:
            pass  # Audit hook failures must not block authorization

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def protect_tool(
        self,
        *,
        action: str,
        resource: str,
        scope: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator factory: wrap a LangGraph tool callable with authorization.

        The wrapped callable is only invoked when authorization returns ALLOW.
        BLOCK and REQUIRE_APPROVAL raise LangGraphAgentGuardError.
        """

        def decorator(tool_callable: Callable[..., Any]) -> Callable[..., Any]:
            @wraps(tool_callable)
            def wrapper(*args, config: Optional[Dict[str, Any]] = None, **kwargs):
                request_id = self._correlation_id(config)
                scope_enum = self._parse_scope(scope or self._default_scope)

                try:
                    result = self._enforcer.enforce(
                        principal=self._principal,
                        action=action,
                        resource=resource,
                        scope=scope_enum,
                        context={
                            "tool": resource,
                            "correlation_id": request_id,
                        },
                        request_id=request_id,
                    )
                except EnforcementError as exc:
                    self._emit_audit(
                        request_id=request_id,
                        decision="ERROR",
                        resource=resource,
                        reason=str(exc),
                    )
                    raise LangGraphAgentGuardError(
                        f"Authorization enforcement failed for tool '{resource}': {exc}",
                        request_id=request_id,
                        decision="ERROR",
                    ) from exc

                if result.is_blocked:
                    self._emit_audit(
                        request_id=request_id,
                        decision="BLOCK",
                        resource=resource,
                        reason=result.reason,
                    )
                    raise LangGraphAgentGuardError(
                        f"Tool '{resource}' blocked by AgentGuard: {result.reason}",
                        request_id=request_id,
                        decision="BLOCK",
                    )

                if result.requires_approval:
                    self._emit_audit(
                        request_id=request_id,
                        decision="REQUIRE_APPROVAL",
                        resource=resource,
                        reason=result.reason,
                    )
                    raise LangGraphAgentGuardError(
                        f"Tool '{resource}' requires approval: {result.reason}",
                        request_id=request_id,
                        decision="REQUIRE_APPROVAL",
                    )

                # ALLOW: execute exactly once
                self._emit_audit(
                    request_id=request_id,
                    decision="ALLOW",
                    resource=resource,
                    reason=result.reason,
                )
                return tool_callable(*args, **kwargs)

            return wrapper

        return decorator

    def enforce_and_execute(
        self,
        *,
        action: str,
        resource: str,
        tool_callable: Callable[..., Any],
        scope: Optional[str] = None,
        config: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        """Authorize and execute a tool callable in one call.

        Convenience wrapper around protect_tool() for inline use.
        """
        scoped = scope or self._default_scope
        return self.protect_tool(action=action, resource=resource, scope=scoped)(
            tool_callable
        )(**kwargs, config=config)

    def is_authorized(
        self,
        *,
        action: str,
        resource: str,
        config: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """Return True only if the action is explicitly ALLOWED."""
        request_id = self._correlation_id(config)
        try:
            scope_enum = self._parse_scope(self._default_scope)
            return self._enforcer.is_authorized(
                principal=self._principal,
                action=action,
                resource=resource,
                scope=scope_enum,
                request_id=request_id,
            )
        except Exception:
            return False

    def authorize_request(
        self,
        *,
        action: str,
        resource: str,
        config: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
    ):
        """Authorize a request and return the AuthorizationResult.

        Does not execute anything. Caller checks result.is_allowed.
        """
        request_id = self._correlation_id(config)
        scope_enum = self._parse_scope(self._default_scope)
        return self._enforcer.enforce(
            principal=self._principal,
            action=action,
            resource=resource,
            scope=scope_enum,
            context=context,
            request_id=request_id,
        )
