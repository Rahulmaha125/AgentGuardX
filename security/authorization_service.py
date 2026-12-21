"""Authorization Service for AgentGuard Phase 1.

Central authorization service that coordinates:

1. Caller authentication (via SecurityPrincipal from Authenticator)
2. Agent identity verification
3. Organization validation
4. Agent status validation
5. Permission evaluation
6. Trust evaluation
7. Deterministic policy evaluation
8. Final authorization decision
9. Audit event creation

The service exposes a framework-independent interface:

    authorize(
        authenticated_principal: SecurityPrincipal,
        security_request: SecurityRequest,
        security_context: SecurityContext,
    ) -> AuthorizationResult

No LangGraph dependency. No LLM dependency. No direct execution of protected
business tools. No implicit ALLOW fallback.

Framework-specific translation (adapters/SDKs) happens outside this service.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from core.logging import get_logger
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    SecurityContext,
    SecurityPrincipal,
    SecurityRequest,
    create_authorization_result,
)
from security.enums import PermissionScope, PolicyDecision
from security.engine import SecurityPolicyEngine, SecurityDecisionOutput
from security.identity import IdentityVerifier
from security.identity_provider import AgentIdentityProvider
from security.trust import (
    TrustEvaluationResult,
    TrustLevel,
    TrustManager,
    evaluate_trust_for_authorization,
)


logger = get_logger("security.authorization_service")


class AuthorizationService:
    """Central authorization service for the AgentGuard Security Core.

    Coordinates authentication, identity, permissions, trust, and policy
    evaluation to produce a deterministic AuthorizationResult.
    """

    def __init__(
        self,
        *,
        engine: SecurityPolicyEngine,
        identity_verifier: IdentityVerifier,
        trust_manager: TrustManager,
        audit_hook: Optional[callable] = None,
    ) -> None:
        self._engine = engine
        self._identity_verifier = identity_verifier
        self._trust_manager = trust_manager
        self._audit_hook = audit_hook
        self._lock = threading.RLock()

    def authorize(
        self,
        *,
        principal: SecurityPrincipal,
        request: SecurityRequest,
        context: Optional[SecurityContext] = None,
    ) -> AuthorizationResult:
        """Authorize a request and return an AuthorizationResult.

        Evaluation sequence:
        1. Validate principal is authenticated and active.
        2. Verify agent identity and permissions via IdentityVerifier.
        3. Evaluate trust level.
        4. Evaluate deterministic security policies.
        5. Combine all signals into a final decision (fail-closed).
        6. Emit audit event.
        7. Return AuthorizationResult.

        Fail-closed: any failure at any step results in BLOCK.
        """
        ctx = context or self._build_default_context(principal, request)
        request_id = request.request_id
        agent_id = principal.agent_id
        organization_id = principal.organization_id

        # Step 1: Validate principal
        if not isinstance(principal, SecurityPrincipal) or not principal.is_authenticated:
            return self._block_result(
                request_id=request_id,
                agent_id=agent_id,
                organization_id=organization_id,
                scope=request.scope,
                resource=request.resource,
                reason="Authentication required: principal not authenticated",
                context=request.context,
            )

        if not principal.is_active:
            return self._block_result(
                request_id=request_id,
                agent_id=agent_id,
                organization_id=organization_id,
                scope=request.scope,
                resource=request.resource,
                reason=f"Agent '{agent_id}' is not active (status: {principal.identity_status.value})",
                context=request.context,
            )

        # Step 2: Organization isolation - principal's org must match request's org
        if principal.organization_id != request.organization_id:
            return self._block_result(
                request_id=request_id,
                agent_id=agent_id,
                organization_id=organization_id,
                scope=request.scope,
                resource=request.resource,
                reason=(
                    f"Organization mismatch: principal org '{principal.organization_id}' "
                    f"!= request org '{request.organization_id}'"
                ),
                context=request.context,
            )

        # Step 3: Identity and permission verification
        identity_result = self._identity_verifier.verify_principal(
            principal=principal,
            scope=request.scope,
            resource=request.resource,
            context=request.context or {},
        )
        if not identity_result.is_valid:
            return self._block_result(
                request_id=request_id,
                agent_id=agent_id,
                organization_id=organization_id,
                scope=request.scope,
                resource=request.resource,
                reason=f"Identity/permission verification failed: {identity_result.reason}",
                context=request.context,
            )

        # Step 4: Trust evaluation (informational; does not auto-grant)
        trust_eval = evaluate_trust_for_authorization(
            trust_manager=self._trust_manager,
            agent_id=agent_id,
            organization_id=organization_id,
            minimum_level=TrustLevel.UNTRUSTED,
        )
        trust_reason = f"Trust: {trust_eval.reason}"

        # Step 5: Deterministic policy evaluation
        decision_output: SecurityDecisionOutput = self._engine.evaluate(
            request_id=request_id,
            agent_id=agent_id,
            scope=request.scope,
            resource=request.resource,
            context=request.context or {},
        )

        # Step 6: Combine signals - fail-closed
        # BLOCK from policy always wins
        # REQUIRE_APPROVAL from policy means not ALLOW
        # Only ALLOW from policy + valid identity + permissions = ALLOW
        if decision_output.decision == PolicyDecision.BLOCK:
            final_decision = PolicyDecision.BLOCK
            final_reason = f"Blocked by policy: {decision_output.reason}; {trust_reason}"
        elif decision_output.decision == PolicyDecision.REQUIRE_APPROVAL:
            final_decision = PolicyDecision.REQUIRE_APPROVAL
            final_reason = f"Approval required: {decision_output.reason}; {trust_reason}"
        elif decision_output.decision == PolicyDecision.ALLOW:
            final_decision = PolicyDecision.ALLOW
            final_reason = f"Allowed: {decision_output.reason}; {trust_reason}"
        else:
            # Should never happen; fail-closed
            final_decision = PolicyDecision.BLOCK
            final_reason = f"Unexpected policy decision: {decision_output.decision}; {trust_reason}"

        # Step 7: Build result
        result = create_authorization_result(
            request_id=request_id,
            decision=final_decision,
            agent_id=agent_id,
            organization_id=organization_id,
            scope=request.scope,
            resource=request.resource,
            reason=final_reason,
            policy_id=decision_output.policy_id,
            context_snapshot=dict(decision_output.context_snapshot) if decision_output.context_snapshot else {},
        )

        # Step 8: Emit audit
        self._emit_audit(
            result=result,
            decision_output=decision_output,
            trust_eval=trust_eval,
        )

        return result

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _block_result(
        self,
        *,
        request_id: str,
        agent_id: str,
        organization_id: str,
        scope: PermissionScope,
        resource: str,
        reason: str,
        context: Optional[Dict[str, Any]],
    ) -> AuthorizationResult:
        """Build a BLOCK authorization result."""
        result = create_authorization_result(
            request_id=request_id,
            decision=PolicyDecision.BLOCK,
            agent_id=agent_id,
            organization_id=organization_id,
            scope=scope,
            resource=resource,
            reason=reason,
            policy_id=None,
            context_snapshot=context or {},
        )
        self._emit_audit(result=result, decision_output=None, trust_eval=None)
        return result

    def _build_default_context(
        self,
        principal: SecurityPrincipal,
        request: SecurityRequest,
    ) -> SecurityContext:
        from security.contracts import create_security_context

        return create_security_context(
            agent_id=principal.agent_id,
            organization_id=principal.organization_id,
            request_id=request.request_id,
            metadata={"source": "authorization_service"},
        )

    def _emit_audit(
        self,
        *,
        result: AuthorizationResult,
        decision_output: Optional[SecurityDecisionOutput],
        trust_eval: Optional[TrustEvaluationResult],
    ) -> None:
        """Emit an audit event via the audit hook, if configured."""
        if self._audit_hook is None:
            return
        try:
            audit_payload: Dict[str, Any] = {
                "request_id": result.request_id,
                "agent_id": result.agent_id,
                "organization_id": result.organization_id,
                "decision": result.decision.value,
                "scope": result.scope.value,
                "resource": result.resource,
                "reason": result.reason,
                "timestamp": result.timestamp.isoformat(),
                "policy_id": result.policy_id,
            }
            if decision_output is not None:
                audit_payload["policy_reason"] = decision_output.reason
                audit_payload["context_snapshot"] = dict(
                    decision_output.context_snapshot
                ) if decision_output.context_snapshot else {}
            if trust_eval is not None:
                audit_payload["trust_level"] = trust_eval.level.value
                audit_payload["trust_score"] = trust_eval.score
                audit_payload["trust_reason"] = trust_eval.reason
            self._audit_hook(audit_payload)
        except Exception as exc:
            logger.error(
                "Audit hook failed for decision=%s resource=%s (%s)",
                result.decision.value,
                result.resource,
                type(exc).__name__,
            )
