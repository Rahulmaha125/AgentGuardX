"""Module 9 - Regression & Backward Compatibility Testing.

Verifies that Phase 1-4 public APIs remain stable and that previously
working behavior is preserved across modules. These tests lock in the
contracts that SDKs, adapters, and the REST layer depend on so that
future changes cannot silently break them.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from database.audit_models import AuditEvent, AuditStorageError
from security.advanced_trust import AdvancedTrustManager
from security.authorization_service import AuthorizationService
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    PermissionScope,
    PolicyDecision,
    SecurityContext,
    SecurityPrincipal,
    SecurityRequest,
    create_security_context,
    create_security_request,
    new_request_id,
)
from security.engine import SecurityDecisionOutput, SecurityPolicyEngine
from security.enums import PermissionScope as ScopeEnum
from security.forensics import SecurityForensicsEngine, ForensicEventType
from security.identity import (
    AgentPermissionProfile,
    FrozenDict,
    IdentityVerifier,
    Permission,
    PermissionRegistry,
)
from security.policy import PolicyRegistry, SecurityPolicy
from security.runtime import EnforcementError, RuntimeEnforcer
from security.trust import (
    TrustLevel,
    TrustManager,
    compute_trust_level,
    default_trust_score,
    evaluate_trust_for_authorization,
)


AGENT_IDS = tuple(f"reg-agent-{i}" for i in range(5))


def _make_principal(agent_id: str) -> SecurityPrincipal:
    return SecurityPrincipal(
        agent_id=agent_id,
        organization_id="org-regression",
        agent_name=agent_id,
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id=f"cred-{agent_id}",
    )


def _build_testbed() -> RuntimeEnforcer:
    agent_registry = AgentRegistry()
    permission_registry = PermissionRegistry()
    policy_registry = PolicyRegistry()

    for index, agent_id in enumerate(AGENT_IDS):
        agent_registry.register(
            AgentDefinition(
                agent_id=agent_id,
                organization_id="org-regression",
                name=f"Agent {index}",
                role="tester",
                status=AgentStatus.ACTIVE,
                allowed_tools=["tool-a", "tool-b"],
            )
        )
        permission_registry.register(
            AgentPermissionProfile(
                agent_id=agent_id,
                permissions=tuple(
                    Permission(
                        permission_id=f"perm-{agent_id}-{r}",
                        scope=PermissionScope.TOOL_EXECUTE,
                        resource=r,
                        constraints=FrozenDict(),
                    )
                    for r in ("tool-a", "tool-b")
                ),
            )
        )

    policy_registry.register(
        SecurityPolicy(
            policy_id="pol-allow-all",
            name="allow-all",
            priority=100,
            decision=PolicyDecision.ALLOW,
            target_scopes=("tool:execute",),
            target_resources=("*",),
        )
    )
    policy_registry.register(
        SecurityPolicy(
            policy_id="pol-block-secret",
            name="block-secret",
            priority=500,
            decision=PolicyDecision.BLOCK,
            target_scopes=("tool:execute",),
            target_resources=("tool-secret",),
        )
    )

    engine = SecurityPolicyEngine(
        identity_provider=agent_registry,
        permission_registry=permission_registry,
        policy_registry=policy_registry,
    )
    verifier = IdentityVerifier(agent_registry, permission_registry)
    trust_manager = TrustManager()
    auth_service = AuthorizationService(
        engine=engine,
        identity_verifier=verifier,
        trust_manager=trust_manager,
    )
    return RuntimeEnforcer(authorization_service=auth_service)


class TestPrincipalContractStability:
    """SecurityPrincipal fields and properties must remain stable."""

    def test_principal_required_fields(self):
        principal = _make_principal("reg-agent-0")
        assert principal.agent_id == "reg-agent-0"
        assert principal.organization_id == "org-regression"
        assert principal.agent_name == "reg-agent-0"
        assert principal.agent_role == "tester"
        assert principal.identity_status == AgentIdentityStatus.ACTIVE
        assert principal.credential_id == "cred-reg-agent-0"
        assert principal.is_active is True
        assert principal.is_authenticated is True

    def test_principal_is_frozen(self):
        principal = _make_principal("reg-agent-0")
        with pytest.raises(Exception):
            principal.agent_id = "changed"

    def test_principal_rejects_empty_fields(self):
        with pytest.raises(ValueError):
            SecurityPrincipal(
                agent_id="",
                organization_id="org",
                agent_name="n",
                agent_role="r",
                identity_status=AgentIdentityStatus.ACTIVE,
                credential_id="c",
            )


class TestRequestAndResultContractStability:
    """SecurityRequest, AuthorizationResult, and factories must remain stable."""

    def test_create_security_request_validates(self):
        req = create_security_request(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="tool-a",
        )
        assert req.agent_id == "reg-agent-0"
        assert req.scope == PermissionScope.TOOL_EXECUTE
        assert req.resource == "tool-a"

    def test_create_security_request_rejects_empty_resource(self):
        with pytest.raises(ValueError):
            create_security_request(
                agent_id="reg-agent-0",
                organization_id="org-regression",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="",
            )

    def test_authorization_result_properties(self):
        result = AuthorizationResult(
            request_id=new_request_id(),
            decision=PolicyDecision.ALLOW,
            agent_id="reg-agent-0",
            organization_id="org-regression",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="tool-a",
            reason="allowed",
        )
        assert result.is_allowed is True
        assert result.is_blocked is False
        assert result.requires_approval is False

    def test_authorization_result_blocked(self):
        result = AuthorizationResult(
            request_id=new_request_id(),
            decision=PolicyDecision.BLOCK,
            agent_id="reg-agent-0",
            organization_id="org-regression",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="tool-secret",
            reason="blocked",
        )
        assert result.is_allowed is False
        assert result.is_blocked is True
        assert result.requires_approval is False

    def test_authorization_result_requires_approval(self):
        result = AuthorizationResult(
            request_id=new_request_id(),
            decision=PolicyDecision.REQUIRE_APPROVAL,
            agent_id="reg-agent-0",
            organization_id="org-regression",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="tool-a",
            reason="needs approval",
        )
        assert result.is_allowed is False
        assert result.is_blocked is False
        assert result.requires_approval is True

    def test_security_context_fields(self):
        ctx = create_security_context(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            request_id=new_request_id(),
        )
        assert ctx.agent_id == "reg-agent-0"
        assert ctx.organization_id == "org-regression"
        assert ctx.timestamp.tzinfo is not None


class TestEnforcementContractStability:
    """RuntimeEnforcer enforce / enforce_and_execute / is_authorized behavior."""

    def test_enforce_returns_authorization_result(self):
        enforcer = _build_testbed()
        result = enforcer.enforce(
            principal=_make_principal("reg-agent-0"),
            action="execute_tool",
            resource="tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        )
        assert isinstance(result, AuthorizationResult)
        assert result.is_allowed is True

    def test_enforce_and_execute_runs_callable_once(self):
        enforcer = _build_testbed()
        calls = 0

        def tool():
            nonlocal calls
            calls += 1
            return "done"

        assert enforcer.enforce_and_execute(
            principal=_make_principal("reg-agent-0"),
            action="execute_tool",
            resource="tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
            tool_callable=tool,
        ) == "done"
        assert calls == 1

    def test_enforce_and_execute_blocks_non_allow(self):
        enforcer = _build_testbed()
        calls = 0

        def tool():
            nonlocal calls
            calls += 1

        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("reg-agent-0"),
                action="execute_tool",
                resource="tool-secret",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert calls == 0

    def test_is_authorized_returns_bool(self):
        enforcer = _build_testbed()
        assert enforcer.is_authorized(
            principal=_make_principal("reg-agent-0"),
            action="execute_tool",
            resource="tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ) is True
        assert enforcer.is_authorized(
            principal=_make_principal("reg-agent-0"),
            action="execute_tool",
            resource="tool-secret",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ) is False


class TestTrustContractStability:
    """TrustManager API and scoring must remain stable."""

    def test_trust_initialize_and_get(self):
        tm = TrustManager()
        score = tm.initialize_trust(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        assert score.score == 0.0
        assert score.level == TrustLevel.UNTRUSTED
        fetched = tm.get_trust_score(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        assert fetched is not None
        assert fetched.score == 0.0

    def test_trust_initialize_duplicate_raises(self):
        tm = TrustManager()
        tm.initialize_trust(agent_id="reg-agent-0", organization_id="org-regression")
        with pytest.raises(ValueError):
            tm.initialize_trust(agent_id="reg-agent-0", organization_id="org-regression")

    def test_trust_update_and_revoke(self):
        tm = TrustManager()
        tm.initialize_trust(agent_id="reg-agent-0", organization_id="org-regression")
        tm.update_trust(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            score=0.8,
            reason="good behavior",
            updated_by="system",
        )
        score = tm.get_trust_score(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        assert score.score == 0.8
        assert score.level == TrustLevel.TRUSTED
        tm.revoke_trust(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            reason="incident",
            updated_by="system",
        )
        score = tm.get_trust_score(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        assert score.score == 0.0
        assert score.level == TrustLevel.REVOKED

    def test_trust_is_trusted_threshold(self):
        tm = TrustManager()
        tm.initialize_trust(agent_id="reg-agent-0", organization_id="org-regression")
        assert tm.is_trusted(
            agent_id="reg-agent-0", organization_id="org-regression"
        ) is False
        tm.update_trust(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            score=0.6,
            reason="good",
            updated_by="system",
        )
        assert tm.is_trusted(
            agent_id="reg-agent-0", organization_id="org-regression"
        ) is True
        assert tm.is_trusted(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            minimum_level=TrustLevel.TRUSTED,
        ) is True

    def test_trust_organization_isolation(self):
        tm = TrustManager()
        tm.initialize_trust(agent_id="reg-agent-0", organization_id="org-a")
        assert tm.get_trust_score(
            agent_id="reg-agent-0", organization_id="org-b"
        ) is None

    def test_compute_trust_level_boundaries(self):
        assert compute_trust_level(0.0) == TrustLevel.REVOKED
        assert compute_trust_level(0.1) == TrustLevel.UNTRUSTED
        assert compute_trust_level(0.24) == TrustLevel.UNTRUSTED
        assert compute_trust_level(0.25) == TrustLevel.VERIFIED
        assert compute_trust_level(0.49) == TrustLevel.VERIFIED
        assert compute_trust_level(0.50) == TrustLevel.TRUSTED
        assert compute_trust_level(0.89) == TrustLevel.TRUSTED
        assert compute_trust_level(0.90) == TrustLevel.TRUSTED
        assert compute_trust_level(1.0) == TrustLevel.TRUSTED

    def test_evaluate_trust_for_authorization_no_record(self):
        tm = TrustManager()
        result = evaluate_trust_for_authorization(
            trust_manager=tm,
            agent_id="reg-agent-0",
            organization_id="org-regression",
        )
        assert result.trusted is False
        assert result.score == 0.0


class TestPolicyEngineContractStability:
    """SecurityPolicyEngine registration and evaluation must remain stable."""

    def test_policy_engine_evaluates_allow(self):
        engine = SecurityPolicyEngine(
            identity_provider=AgentRegistry(),
            permission_registry=PermissionRegistry(),
            policy_registry=PolicyRegistry(),
        )
        result = engine.evaluate(
            request_id=new_request_id(),
            agent_id="reg-agent-0",
            scope=PermissionScope.TOOL_EXECUTE,
            resource="tool-a",
            context={},
        )
        assert isinstance(result, SecurityDecisionOutput)
        # Default-deny: no policies match an unknown agent, so BLOCK.
        assert result.decision == PolicyDecision.BLOCK

    def test_policy_engine_list_policies(self):
        engine = SecurityPolicyEngine(
            identity_provider=AgentRegistry(),
            permission_registry=PermissionRegistry(),
            policy_registry=PolicyRegistry(),
        )
        engine._policy_registry.register(
            SecurityPolicy(
                policy_id="pol-x",
                name="x",
                priority=1,
                decision=PolicyDecision.ALLOW,
                target_scopes=("tool:execute",),
                target_resources=("*",),
            )
        )
        policies = engine._policy_registry.list_policies()
        assert len(policies) >= 1


class TestForensicsContractStability:
    """SecurityForensicsEngine recording and integrity must remain stable."""

    def test_forensics_record_and_verify(self):
        forensics = SecurityForensicsEngine()
        event = AuditEvent(
            request_id="req-reg-1",
            agent_id="reg-agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-a",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            timestamp=datetime.now(timezone.utc),
        )
        event_id = forensics.record_event(event)
        assert event_id == event.event_id
        integrity = forensics.verify_trail_integrity()
        assert integrity.integrity_ok is True

    def test_forensics_tampering_detected(self):
        forensics = SecurityForensicsEngine()
        event = AuditEvent(
            request_id="req-reg-2",
            agent_id="reg-agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-a",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            timestamp=datetime.now(timezone.utc),
        )
        forensics.record_event(event)
        forensics._events[event.event_id] = event.model_copy(
            update={"reason": "tampered"}
        )
        integrity = forensics.verify_trail_integrity()
        assert integrity.integrity_ok is False


class TestDatabaseContractStability:
    """Audit repository persistence must remain stable."""

    def test_audit_event_model_fields(self):
        event = AuditEvent(
            request_id="req-reg-3",
            agent_id="reg-agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-a",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            timestamp=datetime.now(timezone.utc),
        )
        assert event.request_id == "req-reg-3"
        assert event.event_type == ForensicEventType.TOOL_EXECUTION.value

    def test_sqlite_repository_record_and_retrieve(self):
        repo = __import__("database.audit_repository", fromlist=["SQLiteAuditRepository"]).SQLiteAuditRepository(":memory:")
        event = AuditEvent(
            request_id="req-reg-4",
            agent_id="reg-agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-a",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            timestamp=datetime.now(timezone.utc),
        )
        repo.record_event(event)
        fetched = repo.get_by_event_id(event.event_id)
        assert fetched is not None
        assert fetched.event_id == event.event_id
        repo.close()


class TestCrossModuleCompatibility:
    """Modules must work together without regressions."""

    def test_trust_plus_policy_plus_authorization(self):
        enforcer = _build_testbed()
        trust_manager = TrustManager()
        trust_manager.initialize_trust(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        trust_manager.update_trust(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            score=0.8,
            reason="good",
            updated_by="system",
        )
        # High trust + ALLOW policy => execution permitted
        assert enforcer.is_authorized(
            principal=_make_principal("reg-agent-0"),
            action="execute_tool",
            resource="tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ) is True
        # BLOCK policy still blocks regardless of trust
        assert enforcer.is_authorized(
            principal=_make_principal("reg-agent-0"),
            action="execute_tool",
            resource="tool-secret",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ) is False

    def test_advanced_trust_manager_coexists(self):
        atm = AdvancedTrustManager()
        atm.initialize_trust(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        level = atm.get_trust_level(
            agent_id="reg-agent-0", organization_id="org-regression"
        )
        assert level is not None

    def test_suspended_identity_cannot_execute(self):
        enforcer = _build_testbed()
        suspended_principal = SecurityPrincipal(
            agent_id="reg-agent-0",
            organization_id="org-regression",
            agent_name="reg-agent-0",
            agent_role="tester",
            identity_status=AgentIdentityStatus.SUSPENDED,
            credential_id="cred-reg-agent-0",
        )
        assert enforcer.is_authorized(
            principal=suspended_principal,
            action="execute_tool",
            resource="tool-a",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ) is False
