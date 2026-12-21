"""AutoGen adapter for AgentGuard Phase 2.

STATUS: PARTIAL - AutoGen is not installed in this environment.
This adapter defines the integration contract and provides import guards,
but cannot claim verified framework compatibility until AutoGen is
installed and tested.

Integration contract:
- Protected tool execution
- Normalized agent identity
- Action/resource mapping
- Authorization before execution
- Fail-closed behavior
- Correlation IDs
- Audit events

Limitations:
- Do not claim complete A2A message security in Phase 2.
- Only tools explicitly wrapped through this adapter are protected.
- AutoGen's internal agent-to-agent messaging is NOT automatically
  intercepted by AgentGuard.

Do not claim AutoGen support until:
1. `autogen` package is installed
2. Integration tests pass against the installed version
3. Runtime verification confirms tool interception works
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

try:
    from autogen import Tool  # type: ignore[import-not-found]
    _AUTOGEN_AVAILABLE = True
except ImportError:  # pragma: no cover - AutoGen not installed
    Tool = Any  # type: ignore[assignment, misc]
    _AUTOGEN_AVAILABLE = False

from agent_interface import NormalizedAgentExecutionInterface
from security.contracts import SecurityPrincipal
from security.runtime import EnforcementError, RuntimeEnforcer


class AutoGenAgentGuardError(Exception):
    """Raised when AutoGen tool execution is blocked or requires approval."""

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        decision: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.decision = decision


class AutoGenAgentGuard:
    """AutoGen adapter for AgentGuard authorization.

    STATUS: PARTIAL - AutoGen not installed in this environment.

    Wraps Phase 1 RuntimeEnforcer to provide protected tool execution for
    AutoGen agents. All tool calls through this adapter are authorized
    before execution.

    Integration path (when AutoGen is available):
    - Wrap AutoGen tool functions with protect_tool()
    - Use AutoGen runtime hooks for pre-execution authorization
    - Propagate agent_id and organization_id through AutoGen config
    """

    def __init__(
        self,
        *,
        enforcer: RuntimeEnforcer,
        principal: SecurityPrincipal,
        default_scope: str = "tool:execute",
    ) -> None:
        if not _AUTOGEN_AVAILABLE:
            pass
        self._enforcer = enforcer
        self._principal = principal
        self._default_scope = default_scope

    def is_available(self) -> bool:
        """Return True if AutoGen is installed and the adapter is usable."""
        return _AUTOGEN_AVAILABLE

    def protect_tool(
        self,
        *,
        action: str,
        resource: str,
        scope: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator factory: wrap an AutoGen tool callable with authorization."""

        def decorator(tool_callable: Callable[..., Any]) -> Callable[..., Any]:
            if not _AUTOGEN_AVAILABLE:
                def _unavailable(*args, **kwargs):
                    raise AutoGenAgentGuardError(
                        "AutoGen is not installed; cannot execute protected tools",
                        decision="ERROR",
                    )
                return _unavailable

            from functools import wraps

            @wraps(tool_callable)
            def wrapper(*args, config: Optional[Dict[str, Any]] = None, **kwargs):
                import uuid

                request_id = None
                if config is not None:
                    request_id = config.get("request_id") or config.get("thread_id")
                if not request_id:
                    request_id = str(uuid.uuid4())

                from security.contracts import (
                    PermissionScope,
                    create_security_context,
                    create_security_request,
                )
                from security.runtime import EnforcementError

                scope_enum = PermissionScope(scope or self._default_scope)

                sec_request = create_security_request(
                    agent_id=self._principal.agent_id,
                    organization_id=self._principal.organization_id,
                    scope=scope_enum,
                    resource=resource,
                    context={"tool": resource, "correlation_id": request_id},
                    request_id=request_id,
                )

                sec_context = create_security_context(
                    agent_id=self._principal.agent_id,
                    organization_id=self._principal.organization_id,
                    request_id=request_id,
                    metadata={"source": "autogen_adapter"},
                )

                try:
                    result = self._enforcer.enforce(
                        principal=self._principal,
                        action=action,
                        resource=resource,
                        scope=scope_enum,
                        context=sec_context,
                        request_id=request_id,
                    )
                except EnforcementError as exc:
                    raise AutoGenAgentGuardError(
                        f"Authorization enforcement failed for tool '{resource}': {exc}",
                        request_id=request_id,
                        decision="ERROR",
                    ) from exc

                if result.is_blocked:
                    raise AutoGenAgentGuardError(
                        f"Tool '{resource}' blocked by AgentGuard: {result.reason}",
                        request_id=request_id,
                        decision="BLOCK",
                    )

                if result.requires_approval:
                    raise AutoGenAgentGuardError(
                        f"Tool '{resource}' requires approval: {result.reason}",
                        request_id=request_id,
                        decision="REQUIRE_APPROVAL",
                    )

                return tool_callable(*args, **kwargs)

            return wrapper

        return decorator

    def bypass_notice(self) -> str:
        """Document execution paths that bypass AgentGuard.

        Direct tool calls, AutoGen A2A messaging, and direct external API
        calls bypass AgentGuard protection. Only tool calls routed through
        AutoGenAgentGuard.protect_tool() are protected.
        """
        return (
            "Bypass paths: (1) Direct AutoGen tool calls not wrapped with "
            "protect_tool(); (2) AutoGen internal A2A agent messaging; "
            "(3) Direct external API calls from agent code. Only tool calls "
            "routed through AutoGenAgentGuard.protect_tool() are protected."
        )


# Compatibility status
FRAMEWORK_NAME = "autogen"
FRAMEWORK_VERSION = "not installed"
COMPATIBILITY_STATUS = "PARTIAL"
SUPPORTED_CAPABILITIES = [
    "protected_tool_wrappers",
    "pre_execution_authorization",
    "correlation_id_propagation",
    "audit_events",
]
INTEGRATION_STATUS = "not_implemented"
