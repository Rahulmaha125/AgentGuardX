"""AgentGuard Python SDK - main client.

Provides a simple developer interface for framework-independent
authorization and protected tool execution through Phase 1 Security Core.

Example:

    from agentguard_sdk import AgentGuardClient

    guard = AgentGuardClient(
        agent_id="payment-agent",
        organization_id="bank-001",
        credential_id="cred_abc123",
        credential_secret="plaintext-secret",
    )

    result = guard.authorize(
        action="transfer_money",
        resource="bank_account",
        context={"amount": 50000},
    )
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from security.auth import CredentialStore, NonceStore
from security.authorization_service import AuthorizationService
from security.engine import SecurityPolicyEngine
from security.identity import AgentPermissionProfile, Permission, PermissionRegistry
from security.identity_provider import AgentRegistryIdentityAdapter
from security.policy import PolicyRegistry, SecurityPolicy
from security.runtime import RuntimeEnforcer
from security.trust import TrustManager

from .authentication import SDKAuthenticator
from .authorization import SDKAuthorization
from .config import AgentGuardConfig
from .credentials import CredentialManager
from .execution import SDKExecutor
from .exceptions import (
    AgentGuardAuthenticationError,
    AgentGuardAuthorizationError,
    AgentGuardBlockedError,
    AgentGuardError,
    AgentGuardConnectionError,
    AgentGuardTimeoutError,
)
from .models import AgentGuardDecision, AgentGuardPrincipal, AgentGuardRequest
from .transport import SDKTransport


class AgentGuardClient:
    """Universal AgentGuard SDK client.

    Provides a simple developer interface for authorization and protected
    tool execution through the Phase 1 Security Core. No AI framework
    dependencies.

    Usage (in-process with Phase 1 Security Core):

        guard = AgentGuardClient(
            agent_id="payment-agent",
            organization_id="bank-001",
            credential_id="cred_abc123",
            credential_secret="plaintext-secret",
        )

        # Register the agent in Phase 1 registries first (done by admin/setup)
        guard.register_agent_identity(...)
        guard.register_permissions(...)
        guard.register_policies(...)

        # Authenticate
        principal = guard.authenticate(
            agent_id="payment-agent",
            organization_id="bank-001",
            credential_id="cred_abc123",
            plaintext_credential="plaintext-secret",
            request_id="req-1",
        )

        # Authorize
        try:
            result = guard.authorize(
                principal=principal,
                action="transfer_money",
                resource="bank_account",
                context={"amount": 50000},
            )
            # result.decision == "ALLOW"
        except AgentGuardBlockedError as exc:
            # BLOCK - do not execute
            pass
        except AgentGuardApprovalRequiredError as exc:
            # REQUIRE_APPROVAL - wait for human approval
            pass

        # Protect and execute a tool callable
        try:
            output = guard.enforce_and_execute(
                principal=principal,
                action="execute_tool",
                resource="bank_account",
                tool_callable=my_transfer_function,
                amount=50000,
            )
        except AgentGuardBlockedError:
            pass
    """

    def __init__(
        self,
        *,
        api_url: Optional[str] = None,
        agent_id: Optional[str] = None,
        organization_id: Optional[str] = None,
        credential_id: Optional[str] = None,
        credential_secret: Optional[str] = None,
        request_timeout_seconds: int = 30,
        max_timestamp_skew_seconds: int = 300,
        replay_window_seconds: int = 300,
        # Phase 1 Security Core components (optional; created if not provided)
        authorization_service: Optional[AuthorizationService] = None,
        enforcer: Optional[RuntimeEnforcer] = None,
        identity_provider=None,
        # Phase 1 registries (used to auto-wire Security Core if not provided)
        agent_registry=None,
        permission_registry=None,
        policy_registry=None,
        trust_manager=None,
    ) -> None:
        self._config = AgentGuardConfig(
            api_url=api_url,
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
            credential_secret=credential_secret,
            request_timeout_seconds=request_timeout_seconds,
            max_timestamp_skew_seconds=max_timestamp_skew_seconds,
            replay_window_seconds=replay_window_seconds,
        )
        self._transport = SDKTransport(config=self._config)

        # Wire Phase 1 Security Core
        self._credential_store = CredentialStore()
        self._nonce_store = NonceStore(replay_window_seconds=replay_window_seconds)
        self._credential_manager = CredentialManager(store=self._credential_store)

        if identity_provider is None:
            from agents.registry import AgentRegistry
            from security.identity_provider import AgentRegistryIdentityAdapter

            reg = agent_registry or AgentRegistry()
            identity_provider = AgentRegistryIdentityAdapter(reg)
        self._identity_provider = identity_provider

        self._authenticator = SDKAuthenticator(
            config=self._config,
            credential_store=self._credential_store,
            nonce_store=self._nonce_store,
            identity_provider=self._identity_provider,
        )

        if authorization_service is None:
            self._authz_service = self._build_default_authz_service(
                permission_registry=permission_registry,
                policy_registry=policy_registry,
                trust_manager=trust_manager,
            )
        else:
            self._authz_service = authorization_service

        self._authorization = SDKAuthorization(
            config=self._config,
            authorization_service=self._authz_service,
            identity_provider=self._identity_provider,
        )

        if enforcer is None:
            self._enforcer = RuntimeEnforcer(
                authorization_service=self._authz_service,
            )
        else:
            self._enforcer = enforcer

        self._executor = SDKExecutor(
            config=self._config,
            authorization=self._authorization,
            enforcer=self._enforcer,
        )

    # ------------------------------------------------------------------
    # Credential management
    # ------------------------------------------------------------------

    def create_credential(
        self,
        *,
        agent_id: str,
        organization_id: str,
        plaintext_credential: str,
        expires_in_seconds: Optional[int] = None,
    ):
        """Create a new HMAC-SHA256 credential for an agent.

        Returns the credential record (digest only). Deliver the plaintext
        credential to the agent out-of-band exactly once.
        """
        return self._credential_manager.create_credential(
            agent_id=agent_id,
            organization_id=organization_id,
            plaintext_credential=plaintext_credential,
            expires_in_seconds=expires_in_seconds,
        )

    def rotate_credential(
        self,
        *,
        credential_id: str,
        new_plaintext_credential: str,
    ):
        """Rotate a credential secret."""
        return self._credential_manager.rotate_credential(
            credential_id=credential_id,
            new_plaintext_credential=new_plaintext_credential,
        )

    def revoke_credential(self, credential_id: str):
        """Revoke a credential."""
        return self._credential_manager.revoke_credential(credential_id)

    # ------------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------------

    def authenticate(
        self,
        *,
        agent_id: str,
        organization_id: str,
        credential_id: str,
        plaintext_credential: str,
        request_id: str,
    ) -> AgentGuardPrincipal:
        """Authenticate a caller and return an AgentGuardPrincipal.

        Raises AgentGuardAuthenticationError on failure (fail-closed).
        """
        return self._authenticator.authenticate(
            agent_id=agent_id,
            organization_id=organization_id,
            credential_id=credential_id,
            plaintext_credential=plaintext_credential,
            request_id=request_id,
        )

    # ------------------------------------------------------------------
    # Authorization
    # ------------------------------------------------------------------

    def authorize(
        self,
        *,
        principal: AgentGuardPrincipal,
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
        from security.contracts import PermissionScope, create_security_request

        try:
            scope_enum = PermissionScope(scope)
        except ValueError as exc:
            raise AgentGuardAuthorizationError(
                f"Invalid permission scope '{scope}'",
                reason_code="invalid_scope",
            ) from exc

        sec_request = AgentGuardRequest(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            scope=scope,
            resource=resource,
            context=context or {},
            request_id=request_id,
        )

        return self._authorization.authorize(
            principal=principal,
            request=sec_request,
        )

    def is_authorized(
        self,
        *,
        principal: AgentGuardPrincipal,
        action: str,
        resource: str,
    ) -> bool:
        """Return True only if the action is explicitly ALLOWED.

        Fail-closed: BLOCK, REQUIRE_APPROVAL, and exceptions all return False.
        """
        return self._authorization.is_authorized(
            principal=principal,
            action=action,
            resource=resource,
        )

    # ------------------------------------------------------------------
    # Protected execution
    # ------------------------------------------------------------------

    def enforce_and_execute(
        self,
        *,
        principal: AgentGuardPrincipal,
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
        return self._executor.enforce_and_execute(
            principal=principal,
            action=action,
            resource=resource,
            tool_callable=tool_callable,
            scope=scope,
            context=context,
            request_id=request_id,
            **kwargs,
        )

    # ------------------------------------------------------------------
    # Remote REST integration
    # ------------------------------------------------------------------

    def remote_authorize(
        self,
        *,
        action: str,
        resource: str,
        scope: str = "tool:execute",
        context: Optional[Dict[str, Any]] = None,
        request_id: Optional[str] = None,
    ) -> AgentGuardDecision:
        """Authorize via remote AgentGuard REST API (transport mode).

        Requires api_url and credential configuration.
        """
        if self._config.api_url is None:
            raise AgentGuardConnectionError(
                "api_url is not configured for remote authorization"
            )

        body: Dict[str, Any] = {
            "action": action,
            "resource": resource,
            "scope": scope,
            "context": context or {},
            "agent_id": self._config.agent_id,
            "organization_id": self._config.organization_id,
            "request_id": request_id,
        }

        try:
            resp = self._transport.post_signed(
                path="/api/v1/authorize",
                body=body,
                credential_id=self._config.credential_id or "",
                credential_secret=self._config.credential_secret or "",
                agent_id=self._config.agent_id or "",
                organization_id=self._config.organization_id or "",
            )
        except AgentGuardConnectionError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise AgentGuardAuthorizationError(
                f"Remote authorization failed: {type(exc).__name__}",
                reason_code="remote_error",
            ) from exc

        decision_str = resp.get("decision", "BLOCK")
        return AgentGuardDecision(
            request_id=resp.get("request_id", request_id or ""),
            decision=decision_str,
            agent_id=self._config.agent_id or "",
            organization_id=self._config.organization_id or "",
            scope=scope,
            resource=resource,
            reason=resp.get("reason", ""),
            timestamp=datetime.now(timezone.utc),
            policy_id=resp.get("policy_id"),
            context_snapshot=resp.get("context_snapshot") or {},
        )

    # ------------------------------------------------------------------
    # Security Core wiring helpers
    # ------------------------------------------------------------------

    def _build_default_authz_service(
        self,
        permission_registry=None,
        policy_registry=None,
        trust_manager=None,
    ) -> AuthorizationService:
        """Build a default AuthorizationService from Phase 1 components."""
        if permission_registry is None:
            permission_registry = PermissionRegistry()
        if policy_registry is None:
            policy_registry = PolicyRegistry()
        if trust_manager is None:
            trust_manager = TrustManager()

        engine = SecurityPolicyEngine(
            identity_provider=self._identity_provider,
            permission_registry=permission_registry,
            policy_registry=policy_registry,
        )

        return AuthorizationService(
            engine=engine,
            identity_verifier=None,  # will use default inside service
            trust_manager=trust_manager,
        )

    def register_agent_identity(self, agent_definition) -> None:
        """Register an agent identity in the Phase 1 AgentRegistry.

        Delegates to the underlying identity provider's registry.
        """
        from agents.registry import AgentRegistry

        if isinstance(self._identity_provider.__dict__.get("_registry"), AgentRegistry):
            self._identity_provider._registry.register(agent_definition)
        else:
            raise AgentGuardError(
                "Cannot register agent identity: identity provider does not wrap AgentRegistry"
            )

    def register_permission_profile(self, profile: AgentPermissionProfile) -> None:
        """Register an AgentPermissionProfile in the Phase 1 PermissionRegistry."""
        # Access the permission registry through the authz service's engine
        perm_reg = self._authz_service._engine._permission_registry
        perm_reg.register(profile)

    def register_policy(self, policy: SecurityPolicy) -> None:
        """Register a SecurityPolicy in the Phase 1 PolicyRegistry."""
        pol_reg = self._authz_service._engine._policy_registry
        pol_reg.register(policy)

    @property
    def config(self) -> AgentGuardConfig:
        return self._config

    @property
    def transport(self) -> SDKTransport:
        return self._transport
