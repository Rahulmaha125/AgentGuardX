"""Deterministic concurrency and request-scoped isolation tests for AgentGuard API (Step 9)."""

from __future__ import annotations

import os
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from unittest.mock import Mock, patch

import pytest
from fastapi import Request
from fastapi.testclient import TestClient

from api.app import create_app
from api.dependencies import (
    SecurityBaseline,
    build_default_security_baseline,
    create_request_security_context,
    get_llm,
    get_request_security_context,
)
from agents.registry import AgentDefinition, AgentStatus
from database.audit_repository import SQLiteAuditRepository
from security.delegation import MAX_GLOBAL_DELEGATION_DEPTH, DelegationRequest
from security.enums import PermissionScope, PolicyDecision
from security.exceptions import AuthorizationBlockedError
from security.identity import AgentPermissionProfile, Permission
from security.policy import PolicyCondition, SecurityPolicy


def _demo_key_headers() -> dict[str, str]:
    """Return headers with the demo execution key for internal workflow tests."""
    key = os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY", "")
    if key:
        return {"X-AgentGuard-Demo-Key": key}
    return {}


def _payload(tx_id: str, amount: float = 2000.0, desc: str = "Standard payment") -> dict:
    return {
        "user_request": "Analyze transaction security.",
        "transaction_data": {
            "transaction_id": tx_id,
            "amount": amount,
            "currency": "USD",
            "timestamp": datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc).isoformat(),
            "sender_account": "ACC-1001",
            "receiver_account": "ACC-2002",
            "description": desc,
        },
    }


def _mock_llm() -> Mock:
    llm = Mock()
    llm.invoke.return_value = Mock(content='{"status": "ok"}')
    return llm


def test_concurrent_requests_have_distinct_ids_and_isolated_mutable_registries():
    """Two concurrent requests run across threads with barrier sync and keep distinct mutable state."""
    app = create_app(audit_repository=SQLiteAuditRepository(":memory:"))
    llm = _mock_llm()
    app.dependency_overrides[get_llm] = lambda: llm

    baseline = app.state.security_baseline
    barrier = threading.Barrier(2, timeout=5.0)
    captured_contexts = []
    lock = threading.Lock()

    def _isolated_ctx_with_barrier():
        ctx = create_request_security_context(baseline=baseline, llm=llm)
        with lock:
            captured_contexts.append(ctx)
        barrier.wait()
        return ctx

    app.dependency_overrides[get_request_security_context] = _isolated_ctx_with_barrier

    with TestClient(app) as client:
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(client.post, "/api/v1/workflows/run", json=_payload("tx-c1"), headers=_demo_key_headers())
            f2 = pool.submit(client.post, "/api/v1/workflows/run", json=_payload("tx-c2"), headers=_demo_key_headers())
            r1 = f1.result(timeout=10.0)
            r2 = f2.result(timeout=10.0)

    assert r1.status_code == 200
    assert r2.status_code == 200

    id1 = r1.json()["request_id"]
    id2 = r2.json()["request_id"]
    uuid.UUID(id1)
    uuid.UUID(id2)
    assert id1 != id2

    assert len(captured_contexts) == 2
    ctx1, ctx2 = captured_contexts
    assert ctx1 is not ctx2
    assert ctx1.permission_registry is not ctx2.permission_registry
    assert ctx1.delegation_engine._delegation_registry is not ctx2.delegation_engine._delegation_registry
    assert ctx1.policy_engine is not ctx2.policy_engine
    assert ctx1.gateway is not ctx2.gateway
    # Read-only baseline registries are shared safely
    assert ctx1.agent_registry is ctx2.agent_registry
    assert ctx1.policy_engine._policy_registry is ctx2.policy_engine._policy_registry

    # Each DelegationRegistry holds only its own request's 3 delegation records
    recs1 = ctx1.delegation_engine._delegation_registry.list_records()
    recs2 = ctx2.delegation_engine._delegation_registry.list_records()
    assert len(recs1) == 3
    assert len(recs2) == 3
    ids1 = {r.delegation_id for r in recs1}
    ids2 = {r.delegation_id for r in recs2}
    assert ids1.isdisjoint(ids2)


def test_concurrent_request_a_and_request_b_cannot_use_each_others_permissions():
    """Verify bidirectionally under a barrier that A's and B's delegated permissions never cross over."""
    base = build_default_security_baseline()

    # Baseline A: coordinator can delegate transaction tools, NOT calculate_risk_score
    baseline_a = SecurityBaseline(
        agent_registry=base.agent_registry,
        policy_registry=base.policy_registry,
        coordinator_profile=AgentPermissionProfile(
            agent_id="coordinator-agent",
            permissions=(
                Permission(permission_id="a-del", scope=PermissionScope.AGENT_DELEGATE, resource="*"),
                Permission(permission_id="a-hist", scope=PermissionScope.TOOL_EXECUTE, resource="fetch_account_history"),
                Permission(permission_id="a-vel", scope=PermissionScope.TOOL_EXECUTE, resource="check_velocity"),
            ),
        ),
    )

    # Baseline B: coordinator can delegate calculate_risk_score, NOT transaction tools
    baseline_b = SecurityBaseline(
        agent_registry=base.agent_registry,
        policy_registry=base.policy_registry,
        coordinator_profile=AgentPermissionProfile(
            agent_id="coordinator-agent",
            permissions=(
                Permission(permission_id="b-del", scope=PermissionScope.AGENT_DELEGATE, resource="*"),
                Permission(permission_id="b-risk", scope=PermissionScope.TOOL_EXECUTE, resource="calculate_risk_score"),
            ),
        ),
    )

    app = create_app(baseline=base, audit_repository=SQLiteAuditRepository(":memory:"))
    llm = _mock_llm()
    app.dependency_overrides[get_llm] = lambda: llm

    barrier = threading.Barrier(2, timeout=5.0)
    ctx_by_role = {}
    lock = threading.Lock()

    def _ctx_for_role(request: Request):
        role = request.headers.get("x-test-role")
        selected = baseline_a if role == "req-a" else baseline_b
        ctx = create_request_security_context(baseline=selected, llm=llm)
        with lock:
            ctx_by_role[role] = ctx
        barrier.wait()
        return ctx

    app.dependency_overrides[get_request_security_context] = _ctx_for_role

    with TestClient(app) as client:
        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(
                client.post,
                "/api/v1/workflows/run",
                json=_payload("tx-req-a"),
                headers={"x-test-role": "req-a", **_demo_key_headers()},
            )
            fb = pool.submit(
                client.post,
                "/api/v1/workflows/run",
                json=_payload("tx-req-b"),
                headers={"x-test-role": "req-b", **_demo_key_headers()},
            )
            ra = fa.result(timeout=10.0)
            rb = fb.result(timeout=10.0)

    # Both fail closed (403) because coordinator cannot delegate the missing downstream scope:
    # A cannot obtain calculate_risk_score from B, and B cannot obtain transaction tools from A.
    assert ra.status_code == 403
    assert rb.status_code == 403
    assert ra.json()["request_id"] != rb.json()["request_id"]

    ctx_a = ctx_by_role["req-a"]
    ctx_b = ctx_by_role["req-b"]

    # Verify Request A's context has coordinator-only perms for A and did not inherit B's risk perm
    assert not ctx_a.permission_registry.exists("risk-agent")
    # Verify Request B's context did not inherit A's transaction permissions
    assert not ctx_b.permission_registry.exists("transaction-agent")

    # Also verify cross-tool authorization via Gateway fails closed in each isolated context
    with pytest.raises(AuthorizationBlockedError):
        ctx_a.gateway.execute_tool(
            "req-check-a",
            "risk-agent",
            "calculate_risk_score",
            {"amount": 2000.0},
            lambda *args, **kwargs: None,
        )
    with pytest.raises(AuthorizationBlockedError):
        ctx_b.gateway.execute_tool(
            "req-check-b",
            "transaction-agent",
            "fetch_account_history",
            {"account_id": "ACC-1001"},
            lambda *args, **kwargs: None,
        )


def test_concurrent_full_and_restricted_requests_isolate_mid_workflow():
    """Synchronize mid-workflow so A finishes delegation before B reaches transaction_node."""
    base = build_default_security_baseline()
    restricted_baseline = SecurityBaseline(
        agent_registry=base.agent_registry,
        policy_registry=base.policy_registry,
        coordinator_profile=AgentPermissionProfile(
            agent_id="coordinator-agent",
            permissions=(
                Permission(permission_id="r-del", scope=PermissionScope.AGENT_DELEGATE, resource="*"),
            ),
        ),
    )

    app = create_app(baseline=base, audit_repository=SQLiteAuditRepository(":memory:"))
    llm = _mock_llm()
    app.dependency_overrides[get_llm] = lambda: llm

    from workflows.nodes import WorkflowNodes

    barrier = threading.Barrier(2, timeout=5.0)
    orig_coord = WorkflowNodes.coordinator_node

    def _synced_coord(self, state):
        res = orig_coord(self, state)
        barrier.wait()
        return res

    ctx_by_role = {}

    def _ctx_for_role(request: Request):
        role = request.headers.get("x-test-role")
        selected = base if role == "full" else restricted_baseline
        ctx = create_request_security_context(baseline=selected, llm=llm)
        ctx_by_role[role] = ctx
        return ctx

    app.dependency_overrides[get_request_security_context] = _ctx_for_role

    with patch.object(WorkflowNodes, "coordinator_node", _synced_coord):
        with TestClient(app) as client:
            with ThreadPoolExecutor(max_workers=2) as pool:
                fa = pool.submit(
                    client.post,
                    "/api/v1/workflows/run",
                    json=_payload("tx-full-mid"),
                    headers={"x-test-role": "full", **_demo_key_headers()},
                )
                fb = pool.submit(
                    client.post,
                    "/api/v1/workflows/run",
                    json=_payload("tx-restr-mid"),
                    headers={"x-test-role": "restricted", **_demo_key_headers()},
                )
                ra = fa.result(timeout=10.0)
                rb = fb.result(timeout=10.0)

    assert ra.status_code == 200
    assert rb.status_code == 403
    assert ctx_by_role["full"].permission_registry.exists("transaction-agent")
    assert not ctx_by_role["restricted"].permission_registry.exists("transaction-agent")


def test_blocked_and_failed_workflows_do_not_contaminate_subsequent_requests():
    """Blocked and failed workflows leave zero cross-request artifacts or permissions."""
    baseline = build_default_security_baseline()
    baseline.policy_registry.register(
        SecurityPolicy(
            policy_id="block-high-amt-risk",
            name="Block high amount risk score",
            priority=200,
            enabled=True,
            target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
            target_resources=("calculate_risk_score",),
            conditions=(PolicyCondition(field_path="amount", operator="gte", value=50000.0),),
            decision=PolicyDecision.BLOCK,
        )
    )
    app = create_app(baseline=baseline, audit_repository=SQLiteAuditRepository(":memory:"))
    llm = _mock_llm()
    app.dependency_overrides[get_llm] = lambda: llm

    contexts = []

    def _capture_ctx():
        ctx = create_request_security_context(baseline=baseline, llm=llm)
        contexts.append(ctx)
        return ctx

    app.dependency_overrides[get_request_security_context] = _capture_ctx

    with TestClient(app) as client:
        # 1. Blocked request (passes coordinator + transaction, blocked at risk)
        r_blocked = client.post("/api/v1/workflows/run", json=_payload("tx-block", amount=60000.0), headers=_demo_key_headers())
        assert r_blocked.status_code == 403

        # 2. Unexpected internal failure mid-graph
        with patch("api.routes.build_workflow_graph", side_effect=RuntimeError("internal boom")):
            r_failed = client.post("/api/v1/workflows/run", json=_payload("tx-fail", amount=2000.0), headers=_demo_key_headers())
        assert r_failed.status_code == 500

        # 3. Clean subsequent request
        r_ok = client.post("/api/v1/workflows/run", json=_payload("tx-ok", amount=2000.0), headers=_demo_key_headers())
        assert r_ok.status_code == 200
        body = r_ok.json()
        assert body["workflow_status"] == "complete"
        assert body["errors"] == []
        assert body["request_id"] not in {
            r_blocked.json()["request_id"],
            r_failed.json()["request_id"],
        }

    assert len(contexts) == 3
    assert contexts[0].permission_registry is not contexts[2].permission_registry
    assert contexts[1].delegation_engine._delegation_registry.list_records() == []
    assert len(contexts[2].delegation_engine._delegation_registry.list_records()) == 3


def test_request_scoped_context_preserves_depth_limit_attenuation_and_gateway_boundary():
    """Verify depth limit 5, permission attenuation, and gateway boundary in request context."""
    baseline = build_default_security_baseline()
    for idx in range(MAX_GLOBAL_DELEGATION_DEPTH + 1):
        baseline.agent_registry.register(
            AgentDefinition(
                agent_id=f"depth-agent-{idx}",
                name=f"Depth {idx}",
                role="worker",
                allowed_tools=["fetch_account_history"],
                status=AgentStatus.ACTIVE,
            )
        )

    ctx = create_request_security_context(baseline=baseline, llm=None)
    for idx in range(MAX_GLOBAL_DELEGATION_DEPTH + 1):
        ctx.permission_registry.register(
            AgentPermissionProfile(
                agent_id=f"depth-agent-{idx}",
                permissions=(
                    Permission(
                        permission_id=f"p-subdel-{idx}",
                        scope=PermissionScope.AGENT_DELEGATE,
                        resource="*",
                    ),
                ),
            )
        )

    # 1. Attenuation: coordinator cannot delegate undelegated tool 'delete_everything'
    esc_req = DelegationRequest(
        delegation_id="del-esc-api",
        parent_agent_id="coordinator-agent",
        child_agent_id="transaction-agent",
        requested_permissions=(
            Permission(
                permission_id="perm-esc",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="delete_everything",
            ),
        ),
    )
    esc_dec = ctx.delegation_engine.delegate(esc_req)
    assert esc_dec.allowed is False
    assert esc_dec.decision == PolicyDecision.BLOCK

    # 2. Gateway rejects transaction-agent before delegation
    with pytest.raises(AuthorizationBlockedError):
        ctx.gateway.execute_tool(
            "req-pre-del",
            "transaction-agent",
            "fetch_account_history",
            {"account_id": "ACC-1001"},
            lambda *a, **kw: None,
            "ACC-1001",
        )

    # 3. Max delegation depth = 5 enforced
    parent = "coordinator-agent"
    for depth in range(1, MAX_GLOBAL_DELEGATION_DEPTH + 1):
        child = f"depth-agent-{depth - 1}"
        req = DelegationRequest(
            delegation_id=f"del-chain-{depth}",
            parent_agent_id=parent,
            child_agent_id=child,
            requested_permissions=(
                Permission(
                    permission_id=f"p-hist-{depth}",
                    scope=PermissionScope.TOOL_EXECUTE,
                    resource="fetch_account_history",
                ),
            ),
            max_subdelegation_depth=MAX_GLOBAL_DELEGATION_DEPTH,
        )
        dec = ctx.delegation_engine.delegate(req)
        assert dec.allowed is True
        assert dec.record.depth == depth
        # Keep child's AGENT_DELEGATE plus its newly attenuated TOOL_EXECUTE permission
        existing_perms = ctx.permission_registry.get(child).permissions
        ctx.permission_registry.upsert(
            AgentPermissionProfile(
                agent_id=child,
                permissions=tuple(existing_perms) + dec.record.effective_permissions,
            )
        )
        parent = child

    # Depth 6 must be rejected and not registered
    exceed_req = DelegationRequest(
        delegation_id="del-chain-exceed",
        parent_agent_id=parent,
        child_agent_id=f"depth-agent-{MAX_GLOBAL_DELEGATION_DEPTH}",
        requested_permissions=(),
    )
    exceed_dec = ctx.delegation_engine.delegate(exceed_req)
    assert exceed_dec.allowed is False
    assert exceed_dec.decision == PolicyDecision.BLOCK
    assert "depth" in exceed_dec.reason.lower()
    assert not ctx.delegation_engine._delegation_registry.exists("del-chain-exceed")
