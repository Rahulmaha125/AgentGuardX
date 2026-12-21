"""Controlled External AI Agent Integration Demonstration (Step 11).

Demonstrates an independent external organization ("Acme FinOps") running its
own procurement AI agent that authenticates with the AgentGuard FastAPI backend
over HTTP (via ``httpx.ASGITransport``), submits a structured tool request, passes
deterministic AgentGuard identity, permission, policy, and ToolExecutionGateway
checks, executes a registered server-side sandbox adapter, and persists an audit
trail in SQLite.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import httpx

from api.app import create_app
from database.audit_repository import SQLiteAuditRepository
from external_integration.adapters import build_default_external_adapter_registry
from external_integration.registry import ExternalIdentityRegistry
from external_integration.service import ExternalIntegrationService
from security.enums import PermissionScope, PolicyDecision
from security.identity import Permission
from security.policy import PolicyCondition, SecurityPolicy


def setup_demo_external_app(
    db_path: Path,
    *,
    org_id: str = "acme-finops",
    agent_id: str = "acme-procurement-agent",
    external_token: str | None = None,
) -> Tuple[Any, SQLiteAuditRepository, ExternalIntegrationService, str]:
    """Provision a sandbox external organization and FastAPI app for local demonstration."""
    token = external_token or f"ext-demo-{secrets.token_urlsafe(16)}"
    audit_repo = SQLiteAuditRepository(db_path)
    identity_reg = ExternalIdentityRegistry()
    adapter_reg = build_default_external_adapter_registry()

    identity_reg.register_organization(
        organization_id=org_id,
        name="Acme FinOps Sandbox Corp",
        policies=(
            SecurityPolicy(
                policy_id="acme-allow-invoice-below-50k",
                name="Allow sandbox invoice verification below 50k",
                priority=100,
                enabled=True,
                target_agents=(agent_id,),
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_invoice_verify",),
                conditions=(PolicyCondition(field_path="amount", operator="lt", value=50000.0),),
                decision=PolicyDecision.ALLOW,
            ),
            SecurityPolicy(
                policy_id="acme-approval-high-value-invoice",
                name="Require approval for high-value invoice verification",
                priority=200,
                enabled=True,
                target_agents=(agent_id,),
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_invoice_verify",),
                conditions=(PolicyCondition(field_path="amount", operator="gte", value=50000.0),),
                decision=PolicyDecision.REQUIRE_APPROVAL,
            ),
        ),
    )

    identity_reg.register_agent(
        organization_id=org_id,
        agent_id=agent_id,
        name="Acme Procurement AI Agent",
        role="procurement_verifier",
        allowed_tools=("sandbox_invoice_verify",),
        permissions=(
            Permission(
                permission_id="acme-perm-invoice",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sandbox_invoice_verify",
            ),
        ),
        credential=token,
    )

    service = ExternalIntegrationService(
        identity_registry=identity_reg,
        adapter_registry=adapter_reg,
    )
    app = create_app(
        audit_repository=audit_repo,
        external_integration_service=service,
    )
    return app, audit_repo, service, token


def run_live_http_demo(db_path: Path | None = None) -> Dict[str, Any]:
    """Run an end-to-end HTTP integration flow against the AgentGuard FastAPI ASGI app."""
    temp_dir = None
    if db_path is None:
        temp_dir = tempfile.TemporaryDirectory()
        db_path = Path(temp_dir.name) / "demo_external_audit.sqlite3"

    app, audit_repo, _, token = setup_demo_external_app(db_path)

    async def _execute_http_flow() -> Dict[str, Any]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://127.0.0.1:8000",
            timeout=5.0,
        ) as client:
            health_resp = await client.get("/health")
            assert health_resp.status_code == 200

            connect_resp = await client.post(
                "/api/v1/external/agents/connect",
                json={"organization_id": "acme-finops", "agent_id": "acme-procurement-agent"},
                headers={"X-External-Token": token},
            )
            exec_resp = await client.post(
                "/api/v1/external/execute",
                json={
                    "organization_id": "acme-finops",
                    "agent_id": "acme-procurement-agent",
                    "tool_name": "sandbox_invoice_verify",
                    "parameters": {
                        "invoice_id": "INV-2026-0042",
                        "vendor_name": "Trusted Cloud Sandbox LLC",
                        "amount": 12500.0,
                    },
                },
                headers={"X-External-Token": token},
            )
            blocked_resp = await client.post(
                "/api/v1/external/execute",
                json={
                    "organization_id": "acme-finops",
                    "agent_id": "acme-procurement-agent",
                    "tool_name": "sandbox_invoice_verify",
                    "parameters": {
                        "invoice_id": "INV-2026-9999",
                        "vendor_name": "High Value Sandbox Vendor",
                        "amount": 85000.0,
                    },
                },
                headers={"X-External-Token": token},
            )
            overview_resp = await client.get(
                "/api/v1/ecosystem/overview",
                params={"ecosystem": "external", "organization_id": "acme-finops"},
            )
        events = audit_repo.list_events(agent_id="acme-procurement-agent")
        return {
            "connect_status": connect_resp.status_code,
            "execute_status": exec_resp.status_code,
            "execute_body": exec_resp.json(),
            "approval_blocked_status": blocked_resp.status_code,
            "approval_blocked_body": blocked_resp.json(),
            "ecosystem_overview": overview_resp.json(),
            "persisted_audit_count": len(events),
        }

    try:
        return asyncio.run(_execute_http_flow())
    finally:
        audit_repo.close()
        if temp_dir is not None:
            temp_dir.cleanup()


if __name__ == "__main__":
    os.environ.setdefault("AGENTGUARD_INTEGRATION_SECRET", secrets.token_hex(32))
    summary = run_live_http_demo()
    print(f"Connect HTTP: {summary['connect_status']}")
    print(f"Authorized Execute HTTP: {summary['execute_status']} -> {summary['execute_body']['status']}")
    print(f"High-Value Approval Block HTTP: {summary['approval_blocked_status']} -> {summary['approval_blocked_body']['status']}")
    print(f"SQLite Audit Events Persisted: {summary['persisted_audit_count']}")
