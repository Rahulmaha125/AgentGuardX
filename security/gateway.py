"""Runtime Tool Authorization Gateway for AgentGuard.

This module provides a thin wrapper that intercepts tool execution requests from
agents, consults the deterministic :class:`~security.engine.SecurityPolicyEngine`
and enforces a fail‑closed policy: a tool is executed **only** when the engine
returns an explicit ``PolicyDecision.ALLOW``.  All other outcomes (``BLOCK`` or
``REQUIRE_APPROVAL``) raise :class:`~security.exceptions.AuthorizationBlockedError`
with the original :class:`~security.engine.SecurityDecisionOutput` attached for
audit purposes.

The gateway is deliberately lightweight – it does **not** perform any logging,
retry, or side‑effect handling beyond the required authorization check.  All
validation of identifiers, scopes and resources is delegated to the underlying
engine which already implements comprehensive sanitisation.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from core.logging import get_logger
from security.enums import PermissionScope, PolicyDecision
from security.engine import SecurityPolicyEngine, SecurityDecisionOutput
from security.exceptions import AuthorizationBlockedError

logger = get_logger("security.gateway")


class ToolExecutionGateway:
    """Gateway that authorises and dispatches tool execution.

    Parameters
    ----------
    engine:
        A fully‑initialised :class:`SecurityPolicyEngine` instance.  The engine
        encapsulates identity verification, permission checks and policy
        evaluation.  It is injected to keep the gateway stateless and easily
        testable.
    audit_hook:
        Optional callback invoked with every :class:`SecurityDecisionOutput`
        (``ALLOW``, ``BLOCK``, ``REQUIRE_APPROVAL``, invalid input, or engine
        error). On ``ALLOW``, audit failures propagate to avoid un-audited
        execution; on ``BLOCK`` or ``REQUIRE_APPROVAL``, audit failures are
        logged safely and ``AuthorizationBlockedError`` is still raised.

    The public method :meth:`execute_tool` mirrors the signature used by the
    surrounding AgentGuard runtime – callers pass a request identifier, the
    requesting ``agent_id``, the name of the tool to execute, an optional
    ``context`` dictionary with runtime parameters and the callable that will be
    invoked if the request is authorised.
    """

    def __init__(
        self,
        engine: SecurityPolicyEngine,
        audit_hook: Optional[Callable[[SecurityDecisionOutput], None]] = None,
    ) -> None:
        self._engine = engine
        self._audit_hook = audit_hook

    def _emit_audit(
        self,
        decision_output: SecurityDecisionOutput,
        *,
        fail_on_error: bool,
    ) -> None:
        """Forward decision_output to audit_hook without leaking secrets or bypassing blocks."""
        if self._audit_hook is None:
            return
        try:
            self._audit_hook(decision_output)
        except Exception as exc:
            logger.error(
                "Audit hook failed for decision=%s resource=%s (%s)",
                decision_output.decision.value,
                decision_output.resource,
                type(exc).__name__,
            )
            if fail_on_error:
                raise

    def execute_tool(
        self,
        request_id: str,
        agent_id: str,
        tool_name: str,
        context: Optional[Dict[str, Any]],
        tool_callable: Callable[..., Any],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """Authorize a tool request and, if allowed, invoke the provided callable.

        The method follows a strict **fail‑closed** flow:

        1. Validate the supplied identifiers – empty strings are treated as
           malformed and result in a blocked decision.
        2. Call ``self._engine.evaluate`` with ``PermissionScope.TOOL_EXECUTE``
           and the ``tool_name`` as the resource.
        3. If the decision is ``PolicyDecision.ALLOW`` the ``tool_callable`` is
           executed exactly once with the supplied ``*args``/``**kwargs`` and its
           return value is propagated.
        4. For ``BLOCK`` or ``REQUIRE_APPROVAL`` (or any unexpected exception from
           the engine) an :class:`AuthorizationBlockedError` is raised.  The
           ``decision_output`` attribute of the exception contains the
           :class:`SecurityDecisionOutput` produced by the engine, giving the
           caller full audit visibility.

        Parameters
        ----------
        request_id:
            Unique identifier for the request (e.g. a workflow or message ID).
        agent_id:
            Identifier of the agent performing the request.
        tool_name:
            Name of the tool to be executed – also used as the ``resource``
            dimension for policy evaluation.
        context:
            Optional mapping of runtime parameters that may be referenced by
            policies or permission constraints.
        tool_callable:
            The actual Python callable that performs the tool's work.
        *args, **kwargs:
            Arguments forwarded verbatim to ``tool_callable`` when authorised.
        """

        # -------------------------------------------------------------------
        # Basic input sanity checks – keep them minimal; the engine will also
        # enforce its own validation and return a BLOCK decision for malformed
        # inputs.  Raising here provides an early, clear error path.
        # -------------------------------------------------------------------
        if not isinstance(request_id, str) or not request_id.strip():
            request_id = "unknown-request"
        if not isinstance(agent_id, str) or not agent_id.strip():
            agent_id = "unknown-agent"
        if not isinstance(tool_name, str) or not tool_name.strip():
            # Treat an empty or whitespace‑only tool name as a malformed request.
            decision_output = SecurityDecisionOutput(
                request_id=request_id,
                decision=PolicyDecision.BLOCK,
                agent_id=agent_id,
                scope=PermissionScope.TOOL_EXECUTE,
                resource="unknown",
                policy_id=None,
                reason="Invalid or empty tool name supplied to gateway",
                context_snapshot={},
            )
            self._emit_audit(decision_output, fail_on_error=False)
            raise AuthorizationBlockedError(
                "Tool execution blocked: invalid tool name", decision_output
            )

        clean_tool_name = tool_name.strip()

        # -------------------------------------------------------------------
        # Evaluate the request using the existing security engine.  Any unexpected
        # exception from the engine is caught and translated into a BLOCK decision
        # (fail‑closed semantics).
        # -------------------------------------------------------------------
        try:
            decision_output: SecurityDecisionOutput = self._engine.evaluate(
                request_id=request_id,
                agent_id=agent_id,
                scope=PermissionScope.TOOL_EXECUTE,
                resource=clean_tool_name,
                context=context,
            )
        except Exception as exc:  # pragma: no cover – defensive, tests cover via mock
            # Unexpected engine failure – construct a minimal BLOCK decision.
            decision_output = SecurityDecisionOutput(
                request_id=request_id,
                decision=PolicyDecision.BLOCK,
                agent_id=agent_id,
                scope=PermissionScope.TOOL_EXECUTE,
                resource=clean_tool_name,
                policy_id=None,
                reason=f"Authorization engine error: {type(exc).__name__}: {exc}",
                context_snapshot={},
            )
            self._emit_audit(decision_output, fail_on_error=False)
            raise AuthorizationBlockedError(
                "Tool execution blocked due to engine error", decision_output
            ) from exc

        # -------------------------------------------------------------------
        # Act on the engine's decision.
        # -------------------------------------------------------------------
        if decision_output.decision is PolicyDecision.ALLOW:
            self._emit_audit(decision_output, fail_on_error=True)
            # Execute the tool exactly once and return its result.
            return tool_callable(*args, **kwargs)

        # For BLOCK or REQUIRE_APPROVAL emit audit and raise the blocking exception
        # with the decision output attached for caller‑side audit.
        self._emit_audit(decision_output, fail_on_error=False)
        raise AuthorizationBlockedError(
            f"Tool execution blocked: {decision_output.reason}", decision_output
        )
