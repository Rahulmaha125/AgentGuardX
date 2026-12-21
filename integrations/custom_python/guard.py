"""Custom Python agent integration for AgentGuard.

Provides a simple, explicit authorization pattern for custom Python agents
that do not use any AI framework. All protected actions must be authorized
through the AgentGuard Security Core before execution.

Example usage:

    from integrations.custom_python import CustomPythonGuard

    guard = CustomPythonGuard(
        agent_id="my-agent",
        organization_id="my-org",
        credential_id="cred_abc",
        credential_secret="secret",
    )

    principal = guard.authenticate(request_id="req-1")

    result = guard.authorize(
        action="read_customer_data",
        resource="customer_database",
        context={},
    )

    if result.decision == "ALLOW":
        perform_protected_action()
    elif result.decision == "REQUIRE_APPROVAL":
        request_approval()
    else:
        raise PermissionError("AgentGuard blocked execution")
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from agentguard_sdk import (
    AgentGuardClient,
    AgentGuardApprovalRequiredError,
    AgentGuardBlockedError,
    AgentGuardDecision,
    AgentGuardPrincipal,
    AgentGuardRequest,
)


class CustomPythonGuard:
    """Simple explicit authorization guard for custom Python agents.

    Provides default-deny authorization: no protected action proceeds without
    an explicit ALLOW decision from the AgentGuard Security Core.
    """

    def __init__(
        self,
        *,
        agent_id: str,
        organization_id: str,
        credential_id: str,
        credential_secret: str,
        request_timeout_seconds: int = 30,
    ) -> None:
        self._guard = AgentGuardClient(
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
            credential_secret=credential_secret,
            request_timeout_seconds=request_timeout_seconds,
        )
        self._principal: Optional[AgentGuardPrincipal] = None

    def authenticate(self, *, request_id: str) -> AgentGuardPrincipal:
        """Authenticate the custom Python agent.

        Must be called before authorize(). Raises on failure (fail-closed).
        """
        self._principal = self._guard.authenticate(
            agent_id=self._guard.config.agent_id or "",
            organization_id=self._guard.config.organization_id or "",
            credential_id=self._guard.config.credential_id or "",
            plaintext_credential=self._guard.config.credential_secret or "",
            request_id=request_id,
        )
        return self._principal

    def authorize(
        self,
        *,
        action: str,
        resource: str,
        scope: str = "tool:execute",
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
    ) -> AgentGuardDecision:
        """Authorize a protected action.

        Returns AgentGuardDecision. Raises AgentGuardBlockedError on BLOCK
        or AgentGuardApprovalRequiredError on REQUIRE_APPROVAL.
        """
        if self._principal is None:
            raise RuntimeError("Must call authenticate() before authorize()")
        return self._guard.authorize(
            principal=self._principal,
            action=action,
            resource=resource,
            scope=scope,
            context=context,
            request_id=request_id,
        )

    def protected_execute(
        self,
        *,
        action: str,
        resource: str,
        tool_callable: Callable[..., Any],
        scope: str = "tool:execute",
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
        **kwargs: Any,
    ) -> Any:
        """Authorize and execute a protected callable (ALLOW only).

        Returns tool_callable's return value on ALLOW.
        Raises AgentGuardBlockedError on BLOCK.
        Raises AgentGuardApprovalRequiredError on REQUIRE_APPROVAL.
        """
        if self._principal is None:
            raise RuntimeError("Must call authenticate() before protected_execute()")
        return self._guard.enforce_and_execute(
            principal=self._principal,
            action=action,
            resource=resource,
            tool_callable=tool_callable,
            scope=scope,
            context=context,
            request_id=request_id,
            **kwargs,
        )

    def is_authorized(
        self,
        *,
        action: str,
        resource: str,
    ) -> bool:
        """Return True only if the action is explicitly ALLOWED.

        Fail-closed: BLOCK, REQUIRE_APPROVAL, and exceptions return False.
        """
        if self._principal is None:
            return False
        return self._guard.is_authorized(
            principal=self._principal,
            action=action,
            resource=resource,
        )

    @property
    def principal(self) -> Optional[AgentGuardPrincipal]:
        return self._principal
