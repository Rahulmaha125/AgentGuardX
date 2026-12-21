"""CrewAI adapter for AgentGuard Phase 2.

STATUS: PARTIAL - CrewAI is not installed in this environment.
This adapter defines the integration contract and provides import guards,
but cannot claim verified framework compatibility until CrewAI is
installed and tested.

Integration contract:
- AgentGuard-protected tools
- Agent and organization identity propagation
- Pre-execution authorization via Phase 1 Security Core
- Correct handling of ALLOW, BLOCK, REQUIRE_APPROVAL
- Security audit events

Limitations:
- Do not claim all CrewAI internal communication is protected unless
  separately implemented and verified.
- Only tools explicitly wrapped through this adapter are protected.
- CrewAI's internal agent-to-agent delegation is NOT automatically
  intercepted by AgentGuard.

Do not claim CrewAI support until:
1. `crewai` package is installed
2. Integration tests pass against the installed version
3. Runtime verification confirms tool interception works
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

try:
    from crewai import Tool  # type: ignore[import-not-found]
    _CREWAI_AVAILABLE = True
except ImportError:  # pragma: no cover - CrewAI not installed
    Tool = Any  # type: ignore[assignment, misc]
    _CREWAI_AVAILABLE = False

from agent_interface import NormalizedAgentExecutionInterface
from security.contracts import SecurityPrincipal
from security.runtime import EnforcementError, RuntimeEnforcer


class CrewAIAgentGuardError(Exception):
    """Raised when CrewAI tool execution is blocked or requires approval."""

    def __init__(
        self,
        message: str,
        request_id: Optional[str] = None,
        decision: Optional[str] = None,
    ):
        super().__init__(message)
        self.request_id = request_id
        self.decision = decision


class CrewAIAgentGuard:
    """CrewAI adapter for AgentGuard authorization.

    STATUS: PARTIAL - CrewAI not installed in this environment.

    Wraps Phase 1 RuntimeEnforcer to provide protected tool execution for
    CrewAI agents. All tool calls through this adapter are authorized
    before execution.

    Integration path (when CrewAI is available):
    - Wrap CrewAI Tool objects with protect_tool()
    - Use CrewAI callbacks for pre-execution authorization
    - Propagate agent_id and organization_id through CrewAI config
    """

    def __init__(
        self,
        *,
        enforcer: RuntimeEnforcer,
        principal: SecurityPrincipal,
        default_scope: str = "tool:execute",
    ) -> None:
        if not _CREWAI_AVAILABLE:
            pass
        self._enforcer = enforcer
        self._principal = principal
        self._default_scope = default_scope

    def is_available(self) -> bool:
        """Return True if CrewAI is installed and the adapter is usable."""
        return _CREWAI_AVAILABLE

    def protect_tool(
        self,
        *,
        action: str,
        resource: str,
        scope: Optional[str] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator factory: wrap a CrewAI tool callable with authorization."""

        def decorator(tool_callable: Callable[..., Any]) -> Callable[..., Any]:
            if not _CREWAI_AVAILABLE:
                def _unavailable(*args, **kwargs):
                    raise CrewAIAgentGuardError(
                        "CrewAI is not installed; cannot execute protected tools",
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
                    metadata={"source": "crewai_adapter"},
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
                    raise CrewAIAgentGuardError(
                        f"Authorization enforcement failed for tool '{resource}': {exc}",
                        request_id=request_id,
                        decision="ERROR",
                    ) from exc

                if result.is_blocked:
                    raise CrewAIAgentGuardError(
                        f"Tool '{resource}' blocked by AgentGuard: {result.reason}",
                        request_id=request_id,
                        decision="BLOCK",
                    )

                if result.requires_approval:
                    raise CrewAIAgentGuardError(
                        f"Tool '{resource}' requires approval: {result.reason}",
                        request_id=request_id,
                        decision="REQUIRE_APPROVAL",
                    )

                return tool_callable(*args, **kwargs)

            return wrapper

        return decorator

    def bypass_notice(self) -> str:
        """Document execution paths that bypass AgentGuard.

        Direct tool calls, internal CrewAI agent delegation, and direct
        external API calls bypass AgentGuard protection. Only tool calls
        routed through CrewAIAgentGuard.protect_tool() are protected.
        """
        return (
            "Bypass paths: (1) Direct CrewAI tool calls not wrapped with "
            "protect_tool(); (2) CrewAI internal agent-to-agent delegation; "
            "(3) Direct external API calls from agent code. Only tool calls "
            "routed through CrewAIAgentGuard.protect_tool() are protected."
        )


# Compatibility status
FRAMEWORK_NAME = "crewai"
FRAMEWORK_VERSION = "not installed"
COMPATIBILITY_STATUS = "PARTIAL"
SUPPORTED_CAPABILITIES = [
    "protected_tool_wrappers",
    "pre_execution_authorization",
    "correlation_id_propagation",
    "audit_events",
]
INTEGRATION_STATUS = "not_implemented"
