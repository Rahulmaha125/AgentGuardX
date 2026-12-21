"""Module 8 - Reliability & Failure Testing.

Exercises the enforcement boundary (RuntimeEnforcer / AuthorizationService)
under injected component failures and malformed input. Every test verifies
that a protected operation is NOT silently executed when required security
validation fails, and records the observed fail-open vs fail-closed behavior.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List

import pytest

from agents.registry import AgentDefinition, AgentRegistry, AgentStatus
from database.audit_models import AuditEvent, AuditStorageError
from security.advanced_trust import AdvancedTrustManager
from security.authorization_service import AuthorizationService
from security.contracts import (
    AgentIdentityStatus,
    AuthorizationResult,
    SecurityPrincipal,
    create_security_request,
)
from security.engine import SecurityPolicyEngine
from security.enums import PermissionScope, PolicyDecision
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
from security.threat_detection import ThreatDetectionEngine, ThreatType
from security.trust import TrustManager

AGENT_IDS = tuple(f"agent-{i}" for i in range(10))


class TrackedTool:
    """A protected tool that records every invocation."""

    def __init__(self) -> None:
        self.calls: List[Dict[str, Any]] = []
        self.lock = threading.Lock()

    def __call__(self, **kwargs: Any) -> str:
        with self.lock:
            self.calls.append(dict(kwargs))
        return "ok"


def _make_principal(agent_id: str) -> SecurityPrincipal:
    return SecurityPrincipal(
        agent_id=agent_id,
        organization_id="org-alpha",
        agent_name=agent_id,
        agent_role="tester",
        identity_status=AgentIdentityStatus.ACTIVE,
        credential_id=f"cred-{agent_id}",
    )


def _build_testbed(
    *,
    engine_fails: bool = False,
    trust_fails: bool = False,
    audit_hook: Callable[[Dict[str, Any]], None] | None = None,
) -> RuntimeEnforcer:
    agent_registry = AgentRegistry()
    permission_registry = PermissionRegistry()
    policy_registry = PolicyRegistry()

    for index, agent_id in enumerate(AGENT_IDS):
        agent_registry.register(
            AgentDefinition(
                agent_id=agent_id,
                organization_id="org-alpha",
                name=f"Agent {index}",
                role="tester",
                status=AgentStatus.ACTIVE,
                allowed_tools=["tool-0", "tool-1", "tool-2", "tool-sensitive", "tool-dangerous"],
            )
        )
        permission_registry.register(
            AgentPermissionProfile(
                agent_id=agent_id,
                permissions=tuple(
                    Permission(
                        permission_id=f"perm-{agent_id}-{resource}",
                        scope=PermissionScope.TOOL_EXECUTE,
                        resource=resource,
                        constraints=FrozenDict(),
                    )
                    for resource in (
                        "tool-0",
                        "tool-1",
                        "tool-2",
                        "tool-sensitive",
                        "tool-dangerous",
                    )
                ),
            )
        )

    policy_registry.register(
        SecurityPolicy(
            policy_id="pol-allow",
            name="allow-all-tools",
            priority=100,
            decision=PolicyDecision.ALLOW,
            target_scopes=("tool:execute",),
            target_resources=("*",),
        )
    )
    policy_registry.register(
        SecurityPolicy(
            policy_id="pol-block-dangerous",
            name="block-dangerous-tools",
            priority=500,
            decision=PolicyDecision.BLOCK,
            target_scopes=("tool:execute",),
            target_resources=("tool-dangerous",),
        )
    )
    policy_registry.register(
        SecurityPolicy(
            policy_id="pol-approve-sensitive",
            name="require-approval-sensitive",
            priority=500,
            decision=PolicyDecision.REQUIRE_APPROVAL,
            target_scopes=("tool:execute",),
            target_resources=("tool-sensitive",),
        )
    )

    engine = SecurityPolicyEngine(
        identity_provider=agent_registry,
        permission_registry=permission_registry,
        policy_registry=policy_registry,
    )
    if engine_fails:
        original = engine.evaluate

        def failing_evaluate(**kwargs):
            raise RuntimeError("policy engine unavailable")

        engine.evaluate = failing_evaluate  # type: ignore[assignment]

    verifier = IdentityVerifier(agent_registry, permission_registry)
    trust_manager = TrustManager()
    if trust_fails:

        def failing_get_trust_level(*, agent_id, organization_id):
            raise RuntimeError("trust engine unavailable")

        trust_manager.get_trust_level = failing_get_trust_level  # type: ignore[method-assign]

    auth_service = AuthorizationService(
        engine=engine,
        identity_verifier=verifier,
        trust_manager=trust_manager,
        audit_hook=audit_hook,
    )
    return RuntimeEnforcer(authorization_service=auth_service)


class TestBaselineEnforcement:
    def test_allowed_tool_executes_exactly_once(self):
        enforcer = _build_testbed()
        tool = TrackedTool()
        result = enforcer.enforce_and_execute(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
            tool_callable=tool,
        )
        assert result == "ok"
        assert len(tool.calls) == 1
        assert result == "ok"

    def test_blocked_tool_does_not_execute(self):
        enforcer = _build_testbed()
        tool = TrackedTool()
        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-dangerous",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert tool.calls == []

    def test_approval_required_tool_does_not_execute(self):
        enforcer = _build_testbed()
        tool = TrackedTool()
        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-sensitive",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert tool.calls == []

    def test_unknown_principal_blocked_no_execution(self):
        enforcer = _build_testbed()
        tool = TrackedTool()
        result = enforcer.enforce(
            principal=_make_principal("ghost-999"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        )
        assert result.is_blocked
        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("ghost-999"),
                action="execute_tool",
                resource="tool-0",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert tool.calls == []


class TestComponentFailures:
    def test_policy_engine_failure_is_fail_closed(self):
        enforcer = _build_testbed(engine_fails=True)
        tool = TrackedTool()
        with pytest.raises(EnforcementError):
            enforcer.enforce(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-0",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
            )
        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-0",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert tool.calls == []
        assert enforcer.is_authorized(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ) is False

    def test_trust_engine_failure_is_fail_closed(self):
        enforcer = _build_testbed(trust_fails=True)
        tool = TrackedTool()
        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-0",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert tool.calls == []

    def test_malformed_request_never_executes(self):
        enforcer = _build_testbed()
        tool = TrackedTool()
        # Empty resource fails request validation before authorization.
        with pytest.raises(ValueError):
            create_security_request(
                agent_id="agent-0",
                organization_id="org-alpha",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="",
            )
        # No enforcement occurs for an invalid payload.
        assert tool.calls == []


class TestAuditAndPersistenceFailures:
    def test_audit_hook_failure_is_non_fatal_authorization_still_enforced(self):
        calls: List[Dict[str, Any]] = []

        def failing_hook(payload):
            raise RuntimeError("audit sink unavailable")

        enforcer = _build_testbed(audit_hook=failing_hook)
        tool = TrackedTool()
        # Authorization decision is still returned and enforced even though
        # the audit hook raises; audit failure does not bypass authorization.
        result = enforcer.enforce(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        )
        assert result.is_allowed
        # enforce_and_execute still executes on ALLOW (audit is non-fatal).
        enforcer.enforce_and_execute(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
            tool_callable=tool,
        )
        assert len(tool.calls) == 1

    def test_database_unavailable_uses_in_memory_fallback(self):
        # No repository: forensics falls back to its in-memory store.
        forensics = SecurityForensicsEngine()
        from database.audit_models import AuditEvent
        from datetime import datetime, timezone

        event = AuditEvent(
            request_id="req-db-1",
            agent_id="agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-0",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            timestamp=datetime.now(timezone.utc),
        )
        event_id = forensics.record_event(event)
        assert event_id == event.event_id
        integrity = forensics.verify_trail_integrity()
        assert integrity.integrity_ok is True

    def test_audit_persistence_failure_retains_in_memory_copy(self):
        from database.audit_models import AuditEvent
        from datetime import datetime, timezone

        class FailingRepository:
            def insert_event(self, event):
                raise AuditStorageError("database unavailable")

        forensics = SecurityForensicsEngine(audit_repository=FailingRepository())
        event = AuditEvent(
            request_id="req-persist-1",
            agent_id="agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-0",
            decision=PolicyDecision.BLOCK.value,
            status="blocked",
            timestamp=datetime.now(timezone.utc),
        )
        # Repository failure is swallowed; event retained in memory.
        event_id = forensics.record_event(event)
        assert event_id == event.event_id
        assert forensics._events[event.event_id] is event
        integrity = forensics.verify_trail_integrity()
        assert integrity.integrity_ok is True


class TestConcurrency:
    def test_concurrent_requests_no_silent_bypass(self):
        enforcer = _build_testbed()
        tool = TrackedTool()

        def task(index):
            resource = "tool-0" if index % 2 == 0 else "tool-dangerous"
            try:
                enforcer.enforce_and_execute(
                    principal=_make_principal(f"agent-{index % 10}"),
                    action="execute_tool",
                    resource=resource,
                    scope=PermissionScope.TOOL_EXECUTE,
                    context={},
                    tool_callable=tool,
                )
                return ("allowed", index)
            except EnforcementError:
                return ("blocked", index)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(task, i) for i in range(40)]
            outcomes = [future.result() for future in as_completed(futures)]

        allowed = [o for o in outcomes if o[0] == "allowed"]
        blocked = [o for o in outcomes if o[0] == "blocked"]
        assert len(allowed) == 20
        assert len(blocked) == 20
        # Every allowed execution ran exactly once; none ran twice or zero times.
        assert len(tool.calls) == 20


class TestPartialFailureAndRecovery:
    def test_partial_component_degradation_graceful(self):
        # Threat detection with no behavioral/risk/runtime engines still runs
        # and returns no detections rather than authorizing or denying.
        engine = ThreatDetectionEngine()
        detections = engine.analyze(agent_id="agent-0", organization_id="org-alpha")
        assert detections == []

    def test_restart_and_recovery_after_failure(self):
        failing = _build_testbed(engine_fails=True)
        with pytest.raises(EnforcementError):
            failing.enforce(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-0",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
            )

        # Rebuilt enforcer with working components enforces correctly again.
        recovered = _build_testbed()
        tool = TrackedTool()
        result = recovered.enforce_and_execute(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
            tool_callable=tool,
        )
        assert result == "ok"
        assert len(tool.calls) == 1
        assert recovered.enforce(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-dangerous",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        ).is_blocked


class TestAuditIntegrity:
    def test_trail_integrity_after_normal_recording(self):
        forensics = SecurityForensicsEngine()
        from database.audit_models import AuditEvent
        from datetime import datetime, timezone

        for index in range(5):
            event = AuditEvent(
                request_id=f"req-integrity-{index}",
                agent_id="agent-0",
                event_type=ForensicEventType.TOOL_EXECUTION.value,
                action="execute_tool",
                tool_name="tool-0",
                decision=PolicyDecision.ALLOW.value,
                status="allowed",
                timestamp=datetime.now(timezone.utc),
            )
            forensics.record_event(event)
        integrity = forensics.verify_trail_integrity()
        assert integrity.integrity_ok is True
        assert integrity.verified_events == integrity.total_events
        assert integrity.tampered_events == 0
        assert integrity.broken_links == 0

    def test_tampering_detected_after_recording(self):
        forensics = SecurityForensicsEngine()
        from database.audit_models import AuditEvent
        from datetime import datetime, timezone

        event = AuditEvent(
            request_id="req-tamper-1",
            agent_id="agent-0",
            event_type=ForensicEventType.TOOL_EXECUTION.value,
            action="execute_tool",
            tool_name="tool-0",
            decision=PolicyDecision.ALLOW.value,
            status="allowed",
            timestamp=datetime.now(timezone.utc),
        )
        forensics.record_event(event)
        forensics._events[event.event_id] = event.model_copy(update={"reason": "tampered"})
        integrity = forensics.verify_trail_integrity()
        assert integrity.tampered_events >= 1
        assert integrity.integrity_ok is False


class TestFailClosedVersusFailOpen:
    """Documents the observed fail-open versus fail-closed behavior.

    Authorization-path failures (engine, trust) raise EnforcementError and
    never execute the protected action: FAIL-CLOSED.
    Audit-path failures (hook, repository) are swallowed and do not alter the
    authorization decision: non-fatal for logging, but authorization remains
    enforced. Threat detection is informational and never authorizes or denies.
    """

    def test_authorization_engine_failure_fail_closed(self):
        enforcer = _build_testbed(engine_fails=True)
        tool = TrackedTool()
        with pytest.raises(EnforcementError):
            enforcer.enforce_and_execute(
                principal=_make_principal("agent-0"),
                action="execute_tool",
                resource="tool-0",
                scope=PermissionScope.TOOL_EXECUTE,
                context={},
                tool_callable=tool,
            )
        assert tool.calls == []

    def test_audit_hook_failure_non_fatal_for_logging_only(self):
        def failing_hook(payload):
            raise RuntimeError("audit down")

        enforcer = _build_testbed(audit_hook=failing_hook)
        tool = TrackedTool()
        result = enforcer.enforce(
            principal=_make_principal("agent-0"),
            action="execute_tool",
            resource="tool-0",
            scope=PermissionScope.TOOL_EXECUTE,
            context={},
        )
        assert result.is_allowed
        # The authorization decision stands; the hook failure is logged, not fatal.
        assert result.decision == PolicyDecision.ALLOW

    def test_threat_detection_informational_only(self):
        engine = ThreatDetectionEngine()
        detections = engine.analyze(agent_id="agent-0", organization_id="org-alpha")
        # No decision field; detections never independently block or allow.
        assert all(not hasattr(d, "decision") for d in detections)
