"""Normalized Agent Execution Interface for AgentGuard Phase 1.

Defines the framework-neutral contract between external callers (future
SDKs, framework adapters, REST clients) and the AgentGuard Security Core.

AI Agent
    |
    v
Future Framework Adapter / SDK
    |
    v
Normalized Security Request
    |
    v
AGENTGUARD SECURITY CORE
    |
    +---- Agent Identity
    |
    +---- Cryptographic Authentication
    |
    +---- Permission Management
    |
    +---- Trust Foundation
    |
    +---- Deterministic Policy Engine
    |
    +---- Authorization Decision
    |
    +---- Audit Event
    |
    v
Authorization Result

No LangGraph, LangChain, CrewAI, AutoGen, or OpenAI Agents SDK types are
imported or referenced here. This interface is pure Python with Pydantic v2
data structures from security.contracts.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional, Protocol, Tuple

from security.authorization_service import AuthorizationService
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    OrganizationIdentity,
    SecurityContext,
    SecurityPrincipal,
    SecurityRequest,
    create_authorization_result,
    create_security_context,
    create_security_request,
    new_request_id,
)
from security.enums import PermissionScope, PolicyDecision
from security.identity_provider import AgentIdentityProvider
from security.runtime import EnforcementError, RuntimeEnforcer


# ---------------------------------------------------------------------------
# Normalized Security Request Interface
# ---------------------------------------------------------------------------


class NormalizedSecurityRequest(Protocol):
    """Protocol for normalized security requests from any framework.

    Framework adapters implement this protocol to translate their
    framework-specific request objects into a form the Security Core can
    evaluate.
    """

    @property
    def request_id(self) -> str:
        """Unique request correlation identifier."""
        ...

    @property
    def agent_id(self) -> str:
        """Agent requesting authorization."""
        ...

    @property
    def organization_id(self) -> str:
        """Agent's organization."""
        ...

    @property
    def scope(self) -> PermissionScope:
        """Requested action scope."""
        ...

    @property
    def resource(self) -> str:
        """Target tool or resource name."""
        ...

    @property
    def context(self) -> Optional[Dict[str, Any]]:
        """Optional request context for policy evaluation."""
        ...


# ---------------------------------------------------------------------------
# Normalized Authorization Result Interface
# ---------------------------------------------------------------------------


class NormalizedAuthorizationResult(Protocol):
    """Protocol for authorization results returned to any framework."""

    @property
    def request_id(self) -> str:
        ...

    @property
    def decision(self) -> PolicyDecision:
        """ALLOW, BLOCK, or REQUIRE_APPROVAL."""
        ...

    @property
    def is_allowed(self) -> bool:
        """True only when decision is ALLOW."""
        ...

    @property
    def is_blocked(self) -> bool:
        """True only when decision is BLOCK."""
        ...

    @property
    def requires_approval(self) -> bool:
        """True only when decision is REQUIRE_APPROVAL."""
        ...

    @property
    def reason(self) -> str:
        ...

    @property
    def agent_id(self) -> str:
        ...

    @property
    def organization_id(self) -> str:
        ...

    @property
    def scope(self) -> PermissionScope:
        ...

    @property
    def resource(self) -> str:
        ...


# ---------------------------------------------------------------------------
# Normalized Agent Execution Interface (Facade)
# ---------------------------------------------------------------------------


class NormalizedAgentExecutionInterface:
    """Facade presenting the Security Core to framework adapters and SDKs.

    This is the primary entry point for future SDKs and adapters. It
    consolidates authentication, authorization, and enforcement into a
    single framework-independent interface.

    Usage:

        interface = NormalizedAgentExecutionInterface(
            auth_service=auth_service,
            authorization_service=authz_service,
            enforcer=enforcer,
        )

        # Authenticate a signed request
        principal = interface.authenticate_request(...)

        # Authorize an action
        result = interface.authorize(principal=principal, request=...)

        # Enforce and execute
        output = interface.enforce_and_execute(
            principal=principal,
            action="execute_tool",
            resource="fetch_account_history",
            tool_callable=my_tool,
        )
    """

    def __init__(
        self,
        *,
        authorization_service: AuthorizationService,
        enforcer: RuntimeEnforcer,
        identity_provider: AgentIdentityProvider,
    ) -> None:
        self._authz_service = authorization_service
        self._enforcer = enforcer
        self._identity_provider = identity_provider

    # ------------------------------------------------------------------
    # Authorization
    # ------------------------------------------------------------------

    def authorize(
        self,
        *,
        principal: SecurityPrincipal,
        request: SecurityRequest,
        context: Optional[SecurityContext] = None,
    ) -> AuthorizationResult:
        """Authorize a request through the Security Core.

        Returns an AuthorizationResult with decision ALLOW, BLOCK, or
        REQUIRE_APPROVAL. Fail-closed: any error results in BLOCK.
        """
        return self._authz_service.authorize(
            principal=principal,
            request=request,
            context=context,
        )

    # ------------------------------------------------------------------
    # Enforcement
    # ------------------------------------------------------------------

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
        before executing.
        """
        return self._enforcer.enforce(
            principal=principal,
            action=action,
            resource=resource,
            scope=scope,
            context=context,
            request_id=request_id,
        )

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

        Returns the tool_callable's return value on ALLOW.
        Raises EnforcementError on BLOCK, REQUIRE_APPROVAL, or error.
        """
        return self._enforcer.enforce_and_execute(
            principal=principal,
            action=action,
            resource=resource,
            scope=scope,
            context=context,
            request_id=request_id,
            tool_callable=tool_callable,
            **kwargs,
        )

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
        return self._enforcer.is_authorized(
            principal=principal,
            action=action,
            resource=resource,
            scope=scope,
            context=context,
            request_id=request_id,
        )

    # ------------------------------------------------------------------
    # Identity lookup
    # ------------------------------------------------------------------

    def agent_exists(self, agent_id: str) -> bool:
        """Return True if the agent is registered in the identity provider."""
        return self._identity_provider.exists(agent_id)

    def agent_is_active(self, agent_id: str) -> bool:
        """Return True if the agent exists and is ACTIVE."""
        return self._identity_provider.is_active(agent_id)

    def get_agent_allowed_tools(self, agent_id: str) -> Tuple[str, ...]:
        """Return the agent's registered allowed_tools as an immutable tuple."""
        return self._identity_provider.get_allowed_tools(agent_id)

    # ------------------------------------------------------------------
    # Factory helpers
    # ------------------------------------------------------------------

    @staticmethod
    def create_request(
        *,
        agent_id: str,
        organization_id: str,
        scope: PermissionScope,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
    ) -> SecurityRequest:
        """Create a validated SecurityRequest."""
        return create_security_request(
            agent_id=agent_id,
            organization_id=organization_id,
            scope=scope,
            resource=resource,
            context=context,
            request_id=request_id,
        )

    @staticmethod
    def create_context(
        *,
        agent_id: str,
        organization_id: str,
        request_id: str,
        source_ip: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SecurityContext:
        """Create a validated SecurityContext."""
        return create_security_context(
            agent_id=agent_id,
            organization_id=organization_id,
            request_id=request_id,
            source_ip=source_ip,
            user_agent=user_agent,
            metadata=metadata,
        )

    @staticmethod
    def create_result(
        *,
        request_id: str,
        decision: PolicyDecision,
        agent_id: str,
        organization_id: str,
        scope: PermissionScope,
        resource: str,
        reason: str,
        policy_id: Optional[str] = None,
        context_snapshot: Optional[Dict[str, Any]] = None,
    ) -> AuthorizationResult:
        """Create a validated AuthorizationResult."""
        return create_authorization_result(
            request_id=request_id,
            decision=decision,
            agent_id=agent_id,
            organization_id=organization_id,
            scope=scope,
            resource=resource,
            reason=reason,
            policy_id=policy_id,
            context_snapshot=context_snapshot,
        )
