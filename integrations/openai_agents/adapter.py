"""OpenAI Agents SDK adapter for AgentGuard Phase 2.

STATUS: PARTIAL - OpenAI Agents SDK is not installed in this environment.
This adapter defines the integration contract and provides import guards,
but cannot claim verified framework compatibility until the SDK is
installed and tested.

Integration contract:
- Supported tool integration
- AgentGuard authentication
- Normalized action/resource information
- Authorization before protected execution
- Correct handling of ALLOW, BLOCK, REQUIRE_APPROVAL

Limitations:
- Do not invent APIs or use undocumented internals.
- If safe implementation is not possible, this adapter is marked
  PARTIAL or NOT IMPLEMENTED.

Do not claim OpenAI Agents SDK support until:
1. `openai-agents` package is installed
2. Integration tests pass against the installed version
3. Runtime verification confirms tool interception works
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

try:
    from agents import Agent as OpenAIAgent  # type: ignore[import-not-found]
    _OPENAI_AGENTS_AVAILABLE = True
except ImportError:  # pragma: no cover - OpenAI Agents SDK not installed
    OpenAIAgent = Any  # type: ignore[assignment, misc]
    _OPENAI_AGENTS_AVAILABLE = False

from agent_interface import NormalizedAgentExecutionInterface
from security.contracts import SecurityPrincipal
from security.runtime import EnforcementError, RuntimeEnforcer


class OpenAIAgentsGuardError(Exception):
    """Raised when OpenAI Agents SDK tool execution is blocked or requires approval."""

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        decision: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.decision = decision


class OpenAIAgentsGuard:
    """OpenAI Agents SDK adapter for AgentGuard authorization.

    STATUS: PARTIAL - OpenAI Agents SDK not installed in this environment.

    Wraps Phase 1 RuntimeEnforcer to provide protected tool execution for
    OpenAI Agents SDK agents. All tool calls through this adapter are
    authorized before execution.

    Integration path (when OpenAI Agents SDK is available):
    - Wrap @function_tool-decorated functions with protect_tool()
    - Use SDK hooks for pre-execution authorization
    - Propagate agent_id and organization_id through SDK config
    """

    def __init__(
        self,
        *,
        enforcer: RuntimeEnforcer,
        principal: SecurityPrincipal,
        default_scope: str = "tool:execute",
    ) -> None:
        if not _OPENAI_AGENTS_AVAILABLE:
            pass
        self._enforcer = enforcer
        self._principal = principal
        self._default_scope = default_scope

    def is_available(self) -> bool:
        """Return True if OpenAI Agents SDK is installed and the adapter is usable."""
        return _OPENAI_AGENTS_AVAILABLE

    def protect_tool(
        self,
        *,
        action: str,
        resource: str,
        scope: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator factory: wrap an OpenAI Agents SDK tool callable with authorization."""

        def decorator(tool_callable: Callable[..., Any]) -> Callable[..., Any]:
            if not _OPENAI_AGENTS_AVAILABLE:
                def _unavailable(*args, **kwargs):
                    raise OpenAIAgentsGuardError(
                        "OpenAI Agents SDK is not installed; cannot execute protected tools",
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
                    metadata={"source": "openai_agents_adapter"},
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
                    raise OpenAIAgentsGuardError(
                        f"Authorization enforcement failed for tool '{resource}': {exc}",
                        request_id=request_id,
                        decision="ERROR",
                    ) from exc

                if result.is_blocked:
                    raise OpenAIAgentsGuardError(
                        f"Tool '{resource}' blocked by AgentGuard: {result.reason}",
                        request_id=request_id,
                        decision="BLOCK",
                    )

                if result.requires_approval:
                    raise OpenAIAgentsGuardError(
                        f"Tool '{resource}' requires approval: {result.reason}",
                        request_id=request_id,
                        decision="REQUIRE_APPROVAL",
                    )

                return tool_callable(*args, **kwargs)

            return wrapper

        return decorator

    def bypass_notice(self) -> str:
        """Document execution paths that bypass AgentGuard.

        Direct tool calls, direct external API calls, and any agent code
        that does not route through OpenAIAgentsGuard.protect_tool()
        bypasses AgentGuard protection.
        """
        return (
            "Bypass paths: (1) Direct OpenAI Agents SDK tool calls not wrapped "
            "with protect_tool(); (2) Direct external API calls from agent "
            "code. Only tool calls routed through OpenAIAgentsGuard."
            "protect_tool() are protected."
        )


# Compatibility status
FRAMEWORK_NAME = "openai_agents"
FRAMEWORK_VERSION = "not installed"
COMPATIBILITY_STATUS = "PARTIAL"
SUPPORTED_CAPABILITIES = [
    "protected_tool_wrappers",
    "pre_execution_authorization",
    "correlation_id_propagation",
    "audit_events",
]
INTEGRATION_STATUS = "not_implemented"
