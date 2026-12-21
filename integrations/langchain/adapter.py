"""LangChain adapter for AgentGuard Phase 2.

STATUS: PARTIAL - LangChain is not installed in this environment.
This adapter defines the integration contract and provides import guards,
but cannot claim verified framework compatibility until LangChain is
installed and tested.

Integration contract:
- Protected tool wrappers using @tool or tool callbacks
- Agent identity propagation through LangChain config
- Normalized action/resource information
- Pre-execution authorization via Phase 1 Security Core
- BLOCK prevents execution; REQUIRE_APPROVAL prevents until approved
- ALLOW permits execution
- Security audit event integration

Do not claim LangChain support until:
1. `langchain` package is installed
2. Integration tests pass against the installed version
3. Runtime verification confirms tool interception works
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

try:
    from langchain_core.tools import BaseTool  # type: ignore[import-not-found]
    _LANGCHAIN_AVAILABLE = True
except ImportError:  # pragma: no cover - LangChain not installed
    BaseTool = Any  # type: ignore[assignment, misc]
    _LANGCHAIN_AVAILABLE = False

from agent_interface import NormalizedAgentExecutionInterface
from security.contracts import SecurityPrincipal, SecurityRequest
from security.runtime import EnforcementError, RuntimeEnforcer


class LangChainAgentGuardError(Exception):
    """Raised when LangChain tool execution is blocked or requires approval."""

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        decision: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.decision = decision


class LangChainAgentGuard:
    """LangChain adapter for AgentGuard authorization.

    STATUS: PARTIAL - LangChain not installed in this environment.

    Wraps Phase 1 RuntimeEnforcer to provide protected tool execution for
    LangChain agents. All tool calls through this adapter are authorized
    before execution.

    Integration path (when LangChain is available):
    - Wrap @tool-decorated functions with protect_tool()
    - Use LangChain callbacks for pre-execution authorization
    - Propagate agent_id and organization_id through LangChain config
    """

    def __init__(
        self,
        *,
        enforcer: RuntimeEnforcer,
        principal: SecurityPrincipal,
        default_scope: str = "tool:execute",
    ) -> None:
        if not _LANGCHAIN_AVAILABLE:
            # Adapter can be instantiated but not used for real integration
            pass
        self._enforcer = enforcer
        self._principal = principal
        self._default_scope = default_scope

    def is_available(self) -> bool:
        """Return True if LangChain is installed and the adapter is usable."""
        return _LANGCHAIN_AVAILABLE

    def protect_tool(
        self,
        *,
        action: str,
        resource: str,
        scope: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator factory: wrap a LangChain tool callable with authorization."""

        def decorator(tool_callable: Callable[..., Any]) -> Callable[..., Any]:
            if not _LANGCHAIN_AVAILABLE:
                def _unavailable(*args, **kwargs):
                    raise LangChainAgentGuardError(
                        "LangChain is not installed; cannot execute protected tools",
                        decision="ERROR",
                    )
                return _unavailable

            from functools import wraps

            @wraps(tool_callable)
            def wrapper(*args, config: Optional[Dict[str, Any]] = None, **kwargs):
                # Extract correlation ID from LangChain config
                request_id = None
                if config is not None:
                    configurable = config.get("configurable", {})
                    request_id = configurable.get("request_id") or configurable.get("thread_id")

                import uuid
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
                    metadata={"source": "langchain_adapter"},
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
                    raise LangChainAgentGuardError(
                        f"Authorization enforcement failed for tool '{resource}': {exc}",
                        request_id=request_id,
                        decision="ERROR",
                    ) from exc

                if result.is_blocked:
                    raise LangChainAgentGuardError(
                        f"Tool '{resource}' blocked by AgentGuard: {result.reason}",
                        request_id=request_id,
                        decision="BLOCK",
                    )

                if result.requires_approval:
                    raise LangChainAgentGuardError(
                        f"Tool '{resource}' requires approval: {result.reason}",
                        request_id=request_id,
                        decision="REQUIRE_APPROVAL",
                    )

                return tool_callable(*args, **kwargs)

            return wrapper

        return decorator

    def bypass_notice(self) -> str:
        """Document execution paths that bypass AgentGuard.

        Direct LLM tool calls, custom tool wrappers not using protect_tool(),
        and direct external API calls bypass AgentGuard protection.
        """
        return (
            "Bypass paths: (1) Direct LLM tool calls not wrapped with "
            "protect_tool(); (2) Custom tool wrappers that bypass the adapter; "
            "(3) Direct external API calls from agent code. Only tool calls "
            "routed through LangChainAgentGuard.protect_tool() are protected."
        )


# Compatibility status
FRAMEWORK_NAME = "langchain"
FRAMEWORK_VERSION = "not installed"
COMPATIBILITY_STATUS = "PARTIAL"
SUPPORTED_CAPABILITIES = [
    "protected_tool_wrappers",
    "pre_execution_authorization",
    "correlation_id_propagation",
    "audit_events",
]
INTEGRATION_STATUS = "not_implemented"
