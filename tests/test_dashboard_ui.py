"""Streamlit Dashboard UI, API connectivity, and Ecosystem isolation tests (Step 12)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from unittest.mock import Mock

import httpx
from streamlit.testing.v1 import AppTest

from api.app import create_app
from api.dependencies import get_llm
from dashboard.charts.diagrams import (
    build_external_delegation_graph,
    build_external_ecosystem_diagram,
    build_internal_delegation_graph,
    build_internal_ecosystem_diagram,
)
from dashboard.services.api_client import AgentGuardApiClient
from database.audit_models import AuditEvent
from database.audit_repository import SQLiteAuditRepository
from external_integration.adapters import build_default_external_adapter_registry
from external_integration.registry import ExternalIdentityRegistry
from external_integration.service import ExternalIntegrationService
from security.enums import PermissionScope, PolicyDecision
from security.identity import Permission
from security.policy import SecurityPolicy


class _ASGITransportBridge(httpx.BaseTransport):
    """Bridges synchronous httpx.Client calls inside Streamlit ScriptRunner to FastAPI ASGI."""

    def __init__(self, asgi_app) -> None:
        self._app = asgi_app

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode("utf-8")

        async def _call() -> httpx.Response:
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=self._app),
                base_url="http://testserver",
                timeout=5.0,
            ) as ac:
                resp = await ac.request(
                    method=request.method,
                    url=path,
                    headers=dict(request.headers),
                    content=request.content,
                )
                return httpx.Response(
                    status_code=resp.status_code,
                    headers=resp.headers,
                    content=resp.content,
                )

        return asyncio.run(_call())


def _make_dashboard_backend(tmp_path, *, admin_key: str | None = "dash-admin-key-123"):
    db_path = tmp_path / "dash_ui_audit.sqlite3"
    audit_repo = SQLiteAuditRepository(db_path)
    identity_reg = ExternalIdentityRegistry()
    adapter_reg = build_default_external_adapter_registry()
    service = ExternalIntegrationService(
        identity_registry=identity_reg,
        adapter_registry=adapter_reg,
    )
    app = create_app(
        audit_repository=audit_repo,
        external_integration_service=service,
        external_admin_key=admin_key,
    )
    mock_llm = Mock()
    mock_llm.invoke.return_value = Mock(content="Mocked LLM summary")
    app.dependency_overrides[get_llm] = lambda: mock_llm
    client = AgentGuardApiClient(
        base_url="http://testserver",
        timeout=5.0,
        transport=_ASGITransportBridge(app),
    )
    return app, audit_repo, identity_reg, client


def test_dashboard_demo_client_sends_machine_key_without_logging_it():
    def handler(req: httpx.Request) -> httpx.Response:
        assert req.headers["X-AgentGuard-Demo-Key"] == "dashboard-demo-machine-key"
        return httpx.Response(
            200,
            json={
                "request_id": "00000000-0000-0000-0000-000000000001",
                "workflow_status": "complete",
                "synthetic_demo": True,
            },
        )

    client = AgentGuardApiClient(
        transport=httpx.MockTransport(handler),
        demo_key="dashboard-demo-machine-key",
    )
    result = client.run_internal_workflow(
        user_request="Synthetic demo",
        transaction_data={
            "transaction_id": "tx-demo",
            "amount": 100.0,
            "currency": "USD",
            "timestamp": "2026-12-01T10:00:00+00:00",
            "sender_account": "ACC-1001",
            "receiver_account": "ACC-2002",
            "description": "Synthetic demo payment",
        },
    )
    assert result.ok is True
    assert result.data["synthetic_demo"] is True


def test_api_client_handles_timeouts_and_connection_errors_safely():
    def _timeout_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=req)

    def _conn_err_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=req)

    c_timeout = AgentGuardApiClient(transport=httpx.MockTransport(_timeout_handler))
    res_to = c_timeout.health()
    assert res_to.ok is False
    assert "timed out" in (res_to.error or "").lower()

    c_conn = AgentGuardApiClient(transport=httpx.MockTransport(_conn_err_handler))
    res_conn = c_conn.health()
    assert res_conn.ok is False
    assert "unable to connect" in (res_conn.error or "").lower()


def test_diagram_builders_never_merge_ecosystems_or_invent_external_edges():
    internal_agents = [
        {"agent_id": "coordinator-agent", "role": "coordinator", "status": "active", "allowed_tools": []},
        {"agent_id": "transaction-agent", "role": "transaction", "status": "active", "allowed_tools": ["fetch_account_history"]},
        {"agent_id": "risk-agent", "role": "risk", "status": "active", "allowed_tools": ["calculate_risk_score"]},
        {"agent_id": "investigation-agent", "role": "investigation", "status": "active", "allowed_tools": ["query_sanctions_list"]},
        {"agent_id": "report-agent", "role": "reporting", "status": "active", "allowed_tools": []},
    ]
    fig_int = build_internal_ecosystem_diagram(internal_agents, [])
    int_labels = set(fig_int.data[-1].text)
    assert "coordinator-agent" in int_labels
    assert "ext-worker" not in int_labels

    assert build_internal_delegation_graph(internal_agents, []) is None

    delegation_events = [
        {
            "event_type": "delegation",
            "parent_agent_id": "coordinator-agent",
            "child_agent_id": "transaction-agent",
            "metadata": {"ecosystem": "internal"},
        },
        {
            "event_type": "delegation",
            "parent_agent_id": "coordinator-agent",
            "child_agent_id": "risk-agent",
            "metadata": {"ecosystem": "external", "organization_id": "org-acme"},
        },
        {
            "event_type": "delegation",
            "parent_agent_id": "coordinator-agent",
            "child_agent_id": "ext-worker",
            "metadata": {"ecosystem": "internal"},
        },
    ]
    fig_del = build_internal_delegation_graph(internal_agents, delegation_events)
    assert fig_del is not None
    assert len(fig_del.data[0].x) == 3
    assert set(fig_del.data[-1].text) == {"coordinator-agent", "transaction-agent"}

    # External ecosystem with 0 agents returns None
    assert build_external_ecosystem_diagram("org-empty", [], [], []) is None
    # External delegation with 0 recorded delegation edges returns None (never invents edges)
    assert build_external_delegation_graph("org-empty", []) is None

    fig_ext = build_external_ecosystem_diagram(
        "org-acme",
        [{"agent_id": "acme-agent", "connection_status": "active", "allowed_tools": ["sandbox_invoice_verify"]}],
        [{"tool_name": "sandbox_invoice_verify"}],
        [],
    )
    ext_labels = set(fig_ext.data[-1].text)
    assert "acme-agent" in ext_labels
    assert "coordinator-agent" not in ext_labels

    fig_ext_del = build_external_delegation_graph(
        "org-acme",
        [
            {
                "event_type": "delegation",
                "parent_agent_id": "acme-parent",
                "child_agent_id": "acme-child",
                "metadata": {"ecosystem": "external", "organization_id": "org-acme"},
            },
            {
                "event_type": "delegation",
                "parent_agent_id": "other-parent",
                "child_agent_id": "other-child",
                "metadata": {"ecosystem": "external", "organization_id": "org-other"},
            },
            {
                "event_type": "delegation",
                "parent_agent_id": "internal-parent",
                "child_agent_id": "internal-child",
                "metadata": {"ecosystem": "internal", "organization_id": "org-acme"},
            },
        ],
    )
    assert fig_ext_del is not None
    assert len(fig_ext_del.data[0].x) == 3
    assert set(fig_ext_del.data[-1].text) == {"acme-parent", "acme-child"}


def test_kpi_cards_distinguish_unavailable_metrics_from_real_zeroes():
    at = AppTest.from_string(
        "import streamlit as st\n"
        "from dashboard.components.layout import render_kpi_cards\n"
        "render_kpi_cards(st.session_state.get('metrics'))\n"
    )
    at.run()
    unavailable_html = "\n".join(markdown.value for markdown in at.markdown)
    assert "Total Requests" in unavailable_html
    assert '<div class="ag-kpi-value">N/A</div>' in unavailable_html
    assert "Audit Events" not in unavailable_html

    at.session_state["metrics"] = {
        "total_events": 0,
        "allowed_count": 0,
        "blocked_count": 0,
        "approval_required_count": 0,
        "security_alerts_count": 0,
        "success_rate": None,
    }
    at.run()
    zero_html = "\n".join(markdown.value for markdown in at.markdown)
    assert '<div class="ag-kpi-value">0</div>' in zero_html
    assert '<div class="ag-kpi-value">N/A</div>' in zero_html


def test_internal_dashboard_defaults_without_admin_key_and_keeps_registry_available(
    tmp_path,
    monkeypatch,
):
    monkeypatch.delenv("AGENTGUARD_EXTERNAL_ADMIN_KEY", raising=False)
    _, _, _, api_client = _make_dashboard_backend(tmp_path, admin_key=None)

    at = AppTest.from_file("D:/AgentGuard/dashboard/app.py", default_timeout=45)
    at.session_state["_injected_api_client"] = api_client
    at.run()

    assert not at.exception
    assert at.radio(key="dash_eco_mode_radio").value == "Internal Ecosystem"
    assert any(
        "Internal audit metrics unavailable (HTTP 403)" in element.value
        for element in at.warning
    )
    overview = api_client.get_ecosystem_overview(ecosystem="internal")
    assert overview.ok
    assert {
        agent["agent_id"] for agent in overview.data["agents"]
    } == {
        "coordinator-agent",
        "transaction-agent",
        "risk-agent",
        "investigation-agent",
        "report-agent",
    }

    at.radio(key="sidebar_nav_radio").set_value("Agents").run()
    assert not at.exception
    agents_text = "\n".join(markdown.value for markdown in at.markdown)
    for agent_id in (
        "coordinator-agent",
        "transaction-agent",
        "risk-agent",
        "investigation-agent",
        "report-agent",
    ):
        assert agent_id in agents_text


def test_streamlit_dashboard_renders_all_pages_and_header_buttons_against_real_backend(tmp_path):
    app, repo, id_reg, api_client = _make_dashboard_backend(tmp_path)

    # 1. Start in empty state -> Internal default, no external orgs connected
    at = AppTest.from_file("D:/AgentGuard/dashboard/app.py", default_timeout=45)
    at.session_state["_injected_api_client"] = api_client
    at.session_state["admin_key"] = "dash-admin-key-123"
    at.run()
    assert not at.exception

    # Dashboard panels render with backend-unavailable values rather than fabricated metrics.
    md_text = "\n".join(m.value for m in at.markdown)
    assert "Live Agent Monitor" in md_text
    assert "Security Analytics" in md_text
    assert "Recent Audit Logs" in md_text
    assert "Security Alerts" in md_text
    assert "N/A" in md_text

    # The Agents view continues to expose the actual internal registry records.
    at.radio(key="sidebar_nav_radio").set_value("Agents").run()
    assert not at.exception
    md_text = "\n".join(m.value for m in at.markdown)
    for aid in (
        "coordinator-agent",
        "transaction-agent",
        "risk-agent",
        "investigation-agent",
        "report-agent",
    ):
        assert aid in md_text

    # Switch to External Ecosystem with no connected org -> empty state message
    at.radio(key="sidebar_nav_radio").set_value("Dashboard").run()
    at.radio(key="dash_eco_mode_radio").set_value("External Ecosystem").run()
    assert not at.exception
    info_text = "\n".join(i.value for i in at.info)
    assert "No active external agents connected." in info_text

    # Switch back to Internal Ecosystem
    at.radio(key="dash_eco_mode_radio").set_value("Internal Ecosystem").run()
    assert not at.exception

    # Click Top Header buttons: Site Adapter -> External Agents -> Add External Agents -> Refresh
    at.button(key="hdr_btn_site_adapter").click().run()
    assert not at.exception
    assert any("sandbox_account_lookup" in m.value for m in at.markdown)

    at.button(key="hdr_btn_external_agents").click().run()
    assert not at.exception

    at.button(key="hdr_btn_add_external").click().run()
    assert not at.exception

    # Register & connect a real external org via backend and verify External mode segregation
    id_reg.register_organization(
        "org-step12",
        "Step12 Partner",
        policies=(
            SecurityPolicy(
                policy_id="allow-s12",
                name="Allow lookup",
                priority=100,
                enabled=True,
                target_scopes=(PermissionScope.TOOL_EXECUTE.value,),
                target_resources=("sandbox_account_lookup",),
                conditions=(),
                decision=PolicyDecision.ALLOW,
            ),
        ),
    )
    id_reg.register_agent(
        organization_id="org-step12",
        agent_id="s12-external-bot",
        name="Step12 Bot",
        allowed_tools=("sandbox_account_lookup",),
        permissions=(
            Permission(
                permission_id="p-s12",
                scope=PermissionScope.TOOL_EXECUTE,
                resource="sandbox_account_lookup",
            ),
        ),
        credential="s12-super-secret-token",
    )
    id_reg.connect_agent("org-step12", "s12-external-bot", "s12-super-secret-token")

    # Seed real audit events for populated Live Monitor / Audit Logs / Alerts / Analytics
    repo.record_events(
        [
            AuditEvent(
                request_id="req-ui-1",
                agent_id="s12-external-bot",
                event_type="external_tool_execution",
                action="execute_tool",
                tool_name="sandbox_account_lookup",
                decision="ALLOW",
                status="allowed",
                metadata={"ecosystem": "external", "organization_id": "org-step12"},
                timestamp=datetime.now(timezone.utc),
            ),
            AuditEvent(
                request_id="req-ui-2",
                agent_id="s12-external-bot",
                event_type="external_tool_execution",
                action="execute_tool",
                tool_name="sandbox_compliance_check",
                decision="BLOCK",
                status="blocked",
                reason="Default deny",
                metadata={"ecosystem": "external", "organization_id": "org-step12"},
                timestamp=datetime.now(timezone.utc),
            ),
        ]
    )

    # Ecosystem selection is shared by all dashboard views in this session.
    at.radio(key="sidebar_nav_radio").set_value("Live Monitor").run()
    at.selectbox(key="live_monitor_scope_ecosystem").set_value("external").run()
    assert not at.exception
    assert at.session_state["ecosystem_mode"] == "External Ecosystem"
    at.radio(key="sidebar_nav_radio").set_value("Dashboard").run()
    assert at.radio(key="dash_eco_mode_radio").value == "External Ecosystem"

    # Navigate back to Dashboard -> External Ecosystem shows ONLY org-step12's agent (never internal agents!)
    at.radio(key="dash_eco_mode_radio").set_value("External Ecosystem").run()
    assert not at.exception
    ext_md = "\n".join(m.value for m in at.markdown)
    assert "s12-external-bot" in ext_md
    assert "s12-super-secret-token" not in ext_md
    assert "coordinator-agent" not in ext_md
    assert "Security Analytics" in ext_md
    assert "Live Agent Monitor" in ext_md

    # Visit every remaining sidebar page and confirm clean rendering with zero exceptions
    for page_name in (
        "Live Monitor",
        "Delegation Graph",
        "Audit Logs",
        "Security Alerts",
        "Analytics",
        "Settings",
        "About",
    ):
        at.radio(key="sidebar_nav_radio").set_value(page_name).run()
        assert not at.exception, f"Page {page_name} raised exception: {at.exception}"


def test_dashboard_context_is_shared_within_session_and_isolated_between_sessions(tmp_path):
    _, repo, identity_reg, api_client = _make_dashboard_backend(tmp_path)
    for organization_id, agent_id in (
        ("org-context-a", "agent-context-a"),
        ("org-context-b", "agent-context-b"),
    ):
        identity_reg.register_organization(organization_id, organization_id)
        identity_reg.register_agent(
            organization_id=organization_id,
            agent_id=agent_id,
            name=agent_id,
            credential=f"{agent_id}-secret-token",
        )
    repo.record_events(
        [
            AuditEvent(
                request_id="context-internal",
                agent_id="coordinator-agent",
                event_type="tool_execution",
                status="allowed",
                decision="ALLOW",
                metadata={"ecosystem": "internal"},
                timestamp=datetime.now(timezone.utc),
            ),
            AuditEvent(
                request_id="context-a",
                agent_id="agent-context-a",
                event_type="external_tool_execution",
                status="blocked",
                decision="BLOCK",
                metadata={"ecosystem": "external", "organization_id": "org-context-a"},
                timestamp=datetime.now(timezone.utc),
            ),
            AuditEvent(
                request_id="context-b",
                agent_id="agent-context-b",
                event_type="external_tool_execution",
                status="blocked",
                decision="BLOCK",
                metadata={"ecosystem": "external", "organization_id": "org-context-b"},
                timestamp=datetime.now(timezone.utc),
            ),
        ]
    )

    dashboard_a = AppTest.from_file("D:/AgentGuard/dashboard/app.py", default_timeout=45)
    dashboard_a.session_state["_injected_api_client"] = api_client
    dashboard_a.session_state["admin_key"] = "dash-admin-key-123"
    dashboard_a.run()
    assert dashboard_a.radio(key="dash_eco_mode_radio").value == "Internal Ecosystem"

    dashboard_b = AppTest.from_file("D:/AgentGuard/dashboard/app.py", default_timeout=45)
    dashboard_b.session_state["_injected_api_client"] = api_client
    dashboard_b.session_state["admin_key"] = "dash-admin-key-123"
    dashboard_b.run()

    dashboard_a.radio(key="dash_eco_mode_radio").set_value("External Ecosystem").run()
    dashboard_a.selectbox(key="selected_external_org").set_value("org-context-b").run()
    assert dashboard_a.radio(key="dash_eco_mode_radio").value == "External Ecosystem"
    assert dashboard_b.radio(key="dash_eco_mode_radio").value == "Internal Ecosystem"
    home_text = "\n".join(item.value for item in dashboard_a.markdown)
    assert "agent-context-b" in home_text
    assert "agent-context-a" not in home_text
    assert "coordinator-agent" not in home_text

    dashboard_a.radio(key="sidebar_nav_radio").set_value("Live Monitor").run()
    assert dashboard_a.selectbox(key="live_monitor_scope_ecosystem").value == "external"
    assert dashboard_a.selectbox(key="selected_external_org").value == "org-context-b"
    monitor_text = "\n".join(item.value for item in dashboard_a.markdown)
    assert "agent-context-b" in monitor_text
    assert "agent-context-a" not in monitor_text
    assert "coordinator-agent" not in monitor_text

    dashboard_a.radio(key="sidebar_nav_radio").set_value("Audit Logs").run()
    audit_table_text = "\n".join(str(table.value) for table in dashboard_a.dataframe)
    assert "context-b" in audit_table_text
    assert "context-a" not in audit_table_text
    assert "context-internal" not in audit_table_text

    dashboard_a.radio(key="sidebar_nav_radio").set_value("Security Alerts").run()
    alert_table_text = "\n".join(str(table.value) for table in dashboard_a.dataframe)
    assert "agent-context-b" in alert_table_text
    assert "agent-context-a" not in alert_table_text
    assert "coordinator-agent" not in alert_table_text

    dashboard_a.radio(key="sidebar_nav_radio").set_value("Live Monitor").run()
    dashboard_a.selectbox(key="live_monitor_scope_ecosystem").set_value("internal").run()
    dashboard_a.radio(key="sidebar_nav_radio").set_value("Dashboard").run()
    assert dashboard_a.radio(key="dash_eco_mode_radio").value == "Internal Ecosystem"
    assert dashboard_b.radio(key="dash_eco_mode_radio").value == "Internal Ecosystem"
