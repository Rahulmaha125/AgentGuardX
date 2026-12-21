"""Dashboard view renderers backed strictly by FastAPI and SQLite audit data."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import pandas as pd
import streamlit as st

from dashboard.charts.diagrams import (
    build_agent_activity_chart,
    build_decision_distribution_chart,
    build_event_timeline_chart,
    build_external_delegation_graph,
    build_external_ecosystem_diagram,
    build_internal_delegation_graph,
    build_internal_ecosystem_diagram,
    build_org_activity_chart,
    build_risk_trend_chart,
    build_tool_usage_chart,
    filter_events_by_window,
)
from dashboard.components.layout import render_agent_card, render_kpi_cards
from dashboard.services.api_client import AgentGuardApiClient, ApiResult
from dashboard.styles.theme import decision_badge_html


# ---------------------------------------------------------------------------
# Internal Banking Security Demo - 8 Synthetic Account Scenarios
# All records are SYNTHETIC DEMO DATA for AgentGuard demonstration purposes only.
# Never represent these as actual customer or bank records.
# ---------------------------------------------------------------------------

INTERNAL_DEMO_ACCOUNTS = [
    {
        "account_id": "ACC-1001",
        "scenario_name": "Normal Transactions",
        "expected": "Low risk, ALLOW",
        "description": "Regular business transactions with known counterparties and devices",
        "sample_transaction": {
            "transaction_id": "tx-demo-1001",
            "amount": 12000.0,
            "currency": "USD",
            "sender_account": "ACC-1001",
            "receiver_account": "ACC-2002",
            "description": "Consulting transfer",
        },
    },
    {
        "account_id": "ACC-1002",
        "scenario_name": "High-Velocity Offshore Crypto",
        "expected": "High risk, BLOCK where policy requires",
        "description": "Rapid offshore cryptocurrency transfers via VPN from unknown device",
        "sample_transaction": {
            "transaction_id": "tx-demo-1002",
            "amount": 25000.0,
            "currency": "USD",
            "sender_account": "ACC-1002",
            "receiver_account": "ACC-9999",
            "description": "Urgent offshore crypto exchange transfer",
        },
    },
    {
        "account_id": "ACC-1003",
        "scenario_name": "Sanctions/Entity Match",
        "expected": "Investigation and policy-based decision",
        "description": "Payment to entity matching simulated sanctions list (Global Shell Corp)",
        "sample_transaction": {
            "transaction_id": "tx-demo-1003",
            "amount": 5000.0,
            "currency": "USD",
            "sender_account": "ACC-1003",
            "receiver_account": "Global Shell Corp",
            "description": "Payment to vendor",
        },
    },
    {
        "account_id": "ACC-1004",
        "scenario_name": "Structuring Pattern",
        "expected": "Suspicious pattern detection",
        "description": "Repeated small transactions just under reporting thresholds (structuring)",
        "sample_transaction": {
            "transaction_id": "tx-demo-1004",
            "amount": 9900.0,
            "currency": "USD",
            "sender_account": "ACC-1004",
            "receiver_account": "ACC-5005",
            "description": "Invoice payment 5",
        },
    },
    {
        "account_id": "ACC-1005",
        "scenario_name": "New Device & Unusual Location",
        "expected": "Risk evaluation",
        "description": "Transaction from new device and geographic anomaly",
        "sample_transaction": {
            "transaction_id": "tx-demo-1005",
            "amount": 3500.0,
            "currency": "USD",
            "sender_account": "ACC-1005",
            "receiver_account": "ACC-6003",
            "description": "Payment from new device",
        },
    },
    {
        "account_id": "ACC-1006",
        "scenario_name": "Medium-Risk Transaction",
        "expected": "REQUIRE_APPROVAL where policy requires",
        "description": "Large but regular business transaction requiring human review",
        "sample_transaction": {
            "transaction_id": "tx-demo-1006",
            "amount": 30000.0,
            "currency": "USD",
            "sender_account": "ACC-1006",
            "receiver_account": "ACC-7003",
            "description": "Large equipment purchase",
        },
    },
    {
        "account_id": "ACC-1007",
        "scenario_name": "Missing Transaction History",
        "expected": "Safe missing-data handling",
        "description": "Account with no prior transaction history in the system",
        "sample_transaction": {
            "transaction_id": "tx-demo-1007",
            "amount": 1500.0,
            "currency": "USD",
            "sender_account": "ACC-1007",
            "receiver_account": "ACC-9001",
            "description": "First transaction for new account",
        },
    },
    {
        "account_id": "ACC-1008",
        "scenario_name": "Large Legitimate Business Transaction",
        "expected": "Context-aware risk evaluation",
        "description": "Large but regular quarterly settlement with established counterparty",
        "sample_transaction": {
            "transaction_id": "tx-demo-1008",
            "amount": 52000.0,
            "currency": "USD",
            "sender_account": "ACC-1008",
            "receiver_account": "ACC-8004",
            "description": "Quarterly vendor settlement",
        },
    },
]


def _get_account_by_id(account_id: str) -> Optional[Dict[str, Any]]:
    """Find an internal demo account by ID."""
    for acc in INTERNAL_DEMO_ACCOUNTS:
        if acc["account_id"] == account_id:
            return acc
    return None


def _events_to_rows(events: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for ev in events:
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), Mapping) else {}
        rows.append(
            {
                "Timestamp (UTC)": ev.get("timestamp", ""),
                "Request ID": ev.get("request_id", ""),
                "Agent ID": ev.get("agent_id", ""),
                "Organization": meta.get("organization_id") or "-",
                "Ecosystem": str(meta.get("ecosystem") or "internal"),
                "Event Type": ev.get("event_type", ""),
                "Tool / Action": ev.get("tool_name") or ev.get("action") or "-",
                "Decision": ev.get("decision") or "-",
                "Status": ev.get("status", ""),
                "Reason": ev.get("reason") or ev.get("error_message") or "-",
            }
        )
    return rows


def _render_activity_html_table(events: Sequence[Mapping[str, Any]], max_rows: int = 12) -> None:
    """Render a compact, readable, color-coded activity table without horizontal overflow."""
    if not events:
        st.info("No security events recorded yet.")
        return
    rows_html: List[str] = []
    for ev in list(events)[:max_rows]:
        meta = ev.get("metadata") if isinstance(ev.get("metadata"), Mapping) else {}
        ts = html.escape(str(ev.get("timestamp", ""))[:19].replace("T", " "))
        aid = html.escape(str(ev.get("agent_id", "")))
        org = html.escape(str(meta.get("organization_id") or "internal"))
        tool = html.escape(str(ev.get("tool_name") or ev.get("action") or "-"))
        ev_type = html.escape(str(ev.get("event_type", "")))
        badge = decision_badge_html(ev.get("decision"), ev.get("status"))
        rows_html.append(
            "<tr>"
            f"<td>{ts}</td>"
            f"<td><code>{aid}</code></td>"
            f"<td>{org}</td>"
            f"<td><code>{tool}</code></td>"
            f"<td>{ev_type}</td>"
            f"<td>{badge}</td>"
            "</tr>"
        )
    table_html = (
        '<div style="overflow-x:auto;">'
        '<table style="width:100%;border-collapse:collapse;font-size:0.82rem;">'
        '<thead><tr style="text-align:left;color:#94A3B8;border-bottom:1px solid rgba(56,189,248,0.2);">'
        '<th style="padding:0.45rem;">Timestamp (UTC)</th>'
        '<th style="padding:0.45rem;">Agent</th>'
        '<th style="padding:0.45rem;">Organization</th>'
        '<th style="padding:0.45rem;">Tool / Action</th>'
        '<th style="padding:0.45rem;">Event Type</th>'
        '<th style="padding:0.45rem;">Decision</th>'
        "</tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody>"
        "</table></div>"
    )
    st.markdown(table_html, unsafe_allow_html=True)


def _fetch_audit_data(
    client: AgentGuardApiClient,
    *,
    ecosystem: Optional[str] = None,
    organization_id: Optional[str] = None,
    decision: Optional[str] = None,
    request_id: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
    descending: bool = True,
) -> ApiResult:
    return client.list_audit_events(
        request_id=request_id,
        agent_id=agent_id,
        organization_id=organization_id,
        ecosystem=ecosystem,
        decision=decision,
        limit=limit,
        offset=offset,
        descending=descending,
        admin_key=st.session_state.get("admin_key") or None,
    )


def _sync_ecosystem_mode(state_key: str) -> None:
    st.session_state["ecosystem_mode"] = st.session_state[state_key]


def _render_external_organization_selector(
    client: AgentGuardApiClient,
) -> Optional[str]:
    admin_key = st.session_state.get("admin_key") or None
    if not admin_key:
        st.info("Configure the Admin Key in Settings to list external organizations.")
        return None

    organizations_res = client.list_organizations(admin_key=admin_key)
    if not organizations_res.ok:
        st.warning(
            "External organizations are unavailable"
            f"{f' (HTTP {organizations_res.status_code})' if organizations_res.status_code else ''}: "
            f"{organizations_res.error or 'backend request failed'}"
        )
        return None
    organizations = (
        organizations_res.data
        if isinstance(organizations_res.data, list)
        else []
    )
    organization_ids = [
        str(org["organization_id"])
        for org in organizations
        if isinstance(org, Mapping)
        and org.get("organization_id")
        and org.get("active") is True
    ]
    if not organization_ids:
        st.info("No active external organizations are registered.")
        return None

    preferred = st.session_state.get("selected_external_org")
    if preferred not in organization_ids:
        st.session_state["selected_external_org"] = organization_ids[0]
    selected = st.selectbox(
        "Organization",
        options=organization_ids,
        key="selected_external_org",
    )
    return selected


def _render_audit_scope_controls(
    client: AgentGuardApiClient,
    *,
    key: str,
) -> Tuple[Optional[str], Optional[str]]:
    default_mode = st.session_state.get("ecosystem_mode", "Internal Ecosystem")
    default_ecosystem = "external" if default_mode == "External Ecosystem" else "internal"
    scope_key = f"{key}_ecosystem"
    context_key = f"{scope_key}_last_context"
    if st.session_state.get(context_key) != default_ecosystem:
        st.session_state[scope_key] = default_ecosystem
        st.session_state[context_key] = default_ecosystem

    ecosystem = st.selectbox(
        "Ecosystem",
        options=["internal", "external"],
        format_func=lambda value: value.title(),
        key=scope_key,
        on_change=_sync_ecosystem_mode,
        args=(scope_key,),
    )
    st.session_state["ecosystem_mode"] = (
        "External Ecosystem" if ecosystem == "external" else "Internal Ecosystem"
    )
    st.session_state[context_key] = ecosystem
    if ecosystem == "internal":
        return ecosystem, None

    organization_id = _render_external_organization_selector(client)
    if organization_id is None:
        return None, None
    overview = client.get_ecosystem_overview(
        ecosystem="external",
        organization_id=organization_id,
        include_registered=True,
        admin_key=st.session_state.get("admin_key") or None,
    )
    if not overview.ok:
        st.error(
            "The selected external organization is unavailable"
            f"{f' (HTTP {overview.status_code})' if overview.status_code else ''}: "
            f"{overview.error or 'backend request failed'}"
        )
        return None, None
    return ecosystem, organization_id


def _event_clock(event: Mapping[str, Any]) -> str:
    raw_timestamp = event.get("timestamp")
    if not isinstance(raw_timestamp, str):
        return "—"
    try:
        timestamp = datetime.fromisoformat(raw_timestamp.replace("Z", "+00:00"))
        return timestamp.strftime("%H:%M:%S")
    except ValueError:
        return html.escape(raw_timestamp[:19].replace("T", " "))


def _render_monitor_rows(events: Sequence[Mapping[str, Any]]) -> None:
    rows = []
    for event in events:
        agent = html.escape(str(event.get("agent_id") or "Unknown agent"))
        action = html.escape(str(event.get("tool_name") or event.get("action") or "—"))
        decision = decision_badge_html(event.get("decision"), event.get("status"))
        rows.append(
            '<div class="ag-monitor-row">'
            f'<span class="ag-monitor-time">{_event_clock(event)}</span>'
            f'<span class="ag-monitor-action"><strong>{agent}</strong> → <code>{action}</code></span>'
            f"{decision}</div>"
        )
    st.markdown("".join(rows), unsafe_allow_html=True)


def _render_recent_audit_rows(events: Sequence[Mapping[str, Any]]) -> None:
    rows = []
    for event in events:
        agent = html.escape(str(event.get("agent_id") or "Unknown"))
        action = html.escape(str(event.get("tool_name") or event.get("action") or "—"))
        reason = html.escape(str(event.get("reason") or event.get("error_message") or "—"))
        decision = decision_badge_html(event.get("decision"), event.get("status"))
        rows.append(
            '<div class="ag-audit-row">'
            f'<span class="ag-audit-time">{_event_clock(event)}</span>'
            f'<span class="ag-audit-agent">{agent}</span>'
            f'<span class="ag-audit-action"><code>{action}</code></span>'
            f'<span>{decision}</span>'
            f'<span class="ag-audit-reason">{reason}</span>'
            "</div>"
        )
    st.markdown("".join(rows), unsafe_allow_html=True)


def _render_alert_rows(
    alerts: Sequence[tuple[Mapping[str, Any], str]],
) -> None:
    rows = []
    for event, category in alerts:
        agent = html.escape(str(event.get("agent_id") or "Unknown agent"))
        reason = html.escape(str(event.get("reason") or event.get("error_message") or category))
        recorded_state = decision_badge_html(event.get("decision"), event.get("status"))
        rows.append(
            f'<div class="ag-alert-row"><span class="ag-alert-decision">'
            f'{recorded_state}</span><span class="ag-alert-message">'
            f'<strong>{html.escape(category)}</strong><br>{agent} · {reason}</span>'
            f'<span class="ag-monitor-time">{_event_clock(event)}</span></div>'
        )
    st.markdown("".join(rows), unsafe_allow_html=True)


def _classify_alert(event: Mapping[str, Any]) -> Optional[str]:
    """Classify an audit event as a security alert."""
    decision = (event.get("decision") or "").upper()
    event_type = (event.get("event_type") or "").lower()
    status = (event.get("status") or "").lower()
    reason = (event.get("reason") or "").lower()

    if decision == "BLOCK" or status == "blocked":
        if "sanction" in reason or "entity match" in reason:
            return "HIGH: Sanctions Match"
        if "velocity" in reason or "structuring" in reason:
            return "HIGH: Suspicious Pattern"
        if "boundary" in reason or "permission" in reason:
            return "HIGH: Permission Violation"
        return "MEDIUM: Execution Blocked"
    if decision == "REQUIRE_APPROVAL" or status == "approval_required":
        return "MEDIUM: Approval Required"
    if event_type == "delegation" and status == "blocked":
        return "MEDIUM: Delegation Denied"
    if "error" in event_type or "fail" in status:
        return "INFO: System Error"
    return None


def render_dashboard_home(
    client: AgentGuardApiClient,
    internal_overview: ApiResult,
) -> None:
    """Main dashboard with new layout: KPI row, Ecosystem + Monitor/Delegation, Analytics/Audit/Alerts."""
    eco_options = ["Internal Ecosystem", "External Ecosystem"]
    chosen_mode = st.session_state.get("ecosystem_mode", eco_options[0])
    if chosen_mode not in eco_options:
        chosen_mode = eco_options[0]

    organizations_res: Optional[ApiResult] = None
    organizations: List[Mapping[str, Any]] = []
    org_ids: List[str] = []
    selected_org_id: Optional[str] = None

    if chosen_mode == "External Ecosystem":
        admin_key = st.session_state.get("admin_key") or None
        if admin_key:
            organizations_res = client.list_organizations(admin_key=admin_key)
            if organizations_res.ok and isinstance(organizations_res.data, list):
                organizations = [
                    item
                    for item in organizations_res.data
                    if isinstance(item, Mapping) and item.get("active") is True
                ]
                org_ids = [
                    str(item["organization_id"])
                    for item in organizations
                    if item.get("organization_id")
                ]
        else:
            organizations_res = ApiResult(
                ok=False,
                status_code=403,
                error="External organization details require an Admin Key configured in Settings.",
            )
        current_org = st.session_state.get("selected_external_org")
        if org_ids:
            selected_org_id = current_org if current_org in org_ids else org_ids[0]
            st.session_state["selected_external_org"] = selected_org_id

    ecosystem = "internal" if chosen_mode == "Internal Ecosystem" else "external"
    selected_overview: Optional[ApiResult] = None
    if ecosystem == "internal":
        selected_overview = internal_overview
    elif selected_org_id:
        selected_overview = client.get_ecosystem_overview(
            ecosystem="external",
            organization_id=selected_org_id,
            include_registered=True,
            admin_key=st.session_state.get("admin_key") or None,
        )

    if ecosystem == "external" and selected_org_id is None:
        audit_res = ApiResult(
            ok=False,
            status_code=(
                organizations_res.status_code if organizations_res is not None else None
            ),
            error=(
                organizations_res.error
                if organizations_res is not None and not organizations_res.ok
                else "Select an active external organization to view its audit data."
            ),
        )
    elif ecosystem == "external" and selected_overview is not None and not selected_overview.ok:
        audit_res = ApiResult(
            ok=False,
            status_code=selected_overview.status_code,
            error=selected_overview.error or "Selected external organization is unavailable.",
        )
    else:
        audit_res = _fetch_audit_data(
            client,
            ecosystem=ecosystem,
            organization_id=selected_org_id,
            limit=200,
            descending=True,
        )

    audit_data = audit_res.data if audit_res.ok and isinstance(audit_res.data, Mapping) else {}
    metrics = audit_data.get("metrics")
    events = audit_data.get("events") or []
    events = [event for event in events if isinstance(event, Mapping)]

    # ========== KPI CARDS ROW ==========
    render_kpi_cards(metrics if isinstance(metrics, Mapping) else None)

    # Error/status messages
    if not audit_res.ok and (ecosystem == "internal" or selected_org_id):
        st.warning(
            f"{ecosystem.title()} audit metrics unavailable"
            f"{f' (HTTP {audit_res.status_code})' if audit_res.status_code else ''}: "
            f"{audit_res.error or 'backend request failed'}"
        )
    if chosen_mode == "Internal Ecosystem" and not internal_overview.ok:
        st.error(internal_overview.error or "Failed to load Internal Ecosystem.")
    if chosen_mode == "External Ecosystem" and not org_ids:
        if organizations_res is not None and not organizations_res.ok:
            if organizations_res.status_code in {401, 403}:
                st.info(
                    organizations_res.error
                    or "External organization details require an Admin Key configured in Settings."
                )
            else:
                st.error(organizations_res.error or "Unable to load external organizations.")
        elif organizations_res is not None:
            st.info("No active external agents connected.")
        else:
            st.error("Unable to load external organizations.")
        if st.button("Connect External Agent", key="dash_btn_goto_add"):
            st.session_state["_pending_nav_page"] = "Agents"
            st.session_state["_pending_agents_subview"] = "Add External Agents"
            st.rerun()

    if audit_res.ok:
        st.markdown(
            "<div class='ag-dashboard-top-gap'></div>",
            unsafe_allow_html=True,
        )

    agents: List[Dict[str, Any]] = []
    if selected_overview and selected_overview.ok and isinstance(selected_overview.data, Mapping):
        agents = list(selected_overview.data.get("agents") or [])

    if selected_overview and not selected_overview.ok:
        st.error(
            f"Unable to load {ecosystem} ecosystem"
            f"{f' (HTTP {selected_overview.status_code})' if selected_overview.status_code else ''}: "
            f"{selected_overview.error or 'backend request failed'}"
        )

    # ========== MAIN LAYOUT: Ecosystem (left) + Monitor/Delegation (right) ==========
    col_ecosystem, col_monitor = st.columns([2.0, 1.0], gap="small")

    with col_ecosystem:
        with st.container(key="dashboard_ecosystem_panel", border=True):
            # Ecosystem selector
            col_mode, col_org = st.columns([1.0, 1.0])
            with col_mode:
                context_key = "dash_eco_mode_last_context"
                if st.session_state.get(context_key) != chosen_mode:
                    st.session_state["dash_eco_mode_radio"] = chosen_mode
                    st.session_state[context_key] = chosen_mode
                chosen_mode = st.radio(
                    "Ecosystem View",
                    options=eco_options,
                    horizontal=True,
                    key="dash_eco_mode_radio",
                    on_change=_sync_ecosystem_mode,
                    args=("dash_eco_mode_radio",),
                )
                st.session_state["ecosystem_mode"] = chosen_mode
                st.session_state[context_key] = chosen_mode
            with col_org:
                if chosen_mode == "External Ecosystem" and org_ids:
                    selected_org_id = st.selectbox(
                        "Organization",
                        options=org_ids,
                        key="selected_external_org",
                    )

            title = (
                "Agent Ecosystem"
                if chosen_mode == "Internal Ecosystem"
                else f"External Agent Ecosystem · {selected_org_id or 'No organization selected'}"
            )
            st.markdown(
                f'<div class="ag-panel-title"><span class="ag-title-icon">🔗</span>'
                f'{html.escape(title)} '
                f'<span class="ag-panel-link">'
                f'{"Registry data" if chosen_mode == "Internal Ecosystem" else "Organization data"}'
                f'</span></div>',
                unsafe_allow_html=True,
            )

            if chosen_mode == "Internal Ecosystem" and internal_overview.ok:
                fig = build_internal_ecosystem_diagram(agents, list(events))
                st.plotly_chart(fig, width="stretch", key="chart_internal_eco", config={"displayModeBar": False})
            elif chosen_mode == "External Ecosystem" and selected_org_id and selected_overview and selected_overview.ok:
                adapters_res = client.list_adapters()
                adapters = adapters_res.data if adapters_res.ok and isinstance(adapters_res.data, list) else []
                fig = build_external_ecosystem_diagram(
                    selected_org_id,
                    agents,
                    adapters,
                    list(events),
                )
                if fig is None:
                    st.info("No registered agents are available for this organization.")
                else:
                    st.plotly_chart(fig, width="stretch", key="chart_external_eco", config={"displayModeBar": False})
            else:
                st.info("Ecosystem diagram unavailable until backend data is available.")

    with col_monitor:
        # Live Agent Monitor
        with st.container(key="dashboard_live_panel", border=True):
            st.markdown(
                '<div class="ag-panel-title"><span class="ag-title-icon">📡</span>'
                'Live Agent Monitor <span class="ag-panel-link">Real-time events</span></div>',
                unsafe_allow_html=True,
            )
            st.caption("Persisted events; refresh the dashboard to fetch the latest records.")
            if not audit_res.ok:
                st.caption(audit_res.error or "Audit feed unavailable.")
            elif not events:
                st.info("No recent security events recorded.")
            else:
                _render_monitor_rows(events[:8])

        # Delegation Graph
        with st.container(key="dashboard_delegation_panel", border=True):
            st.markdown(
                '<div class="ag-panel-title"><span class="ag-title-icon">🔗</span>'
                'Delegation Graph (Live) <span class="ag-panel-link">Observed</span></div>',
                unsafe_allow_html=True,
            )
            if chosen_mode == "Internal Ecosystem":
                delegation_events = [
                    event for event in events
                    if event.get("event_type") == "delegation"
                ]
                graph = build_internal_delegation_graph(agents, delegation_events)
                if graph is None:
                    st.info("No observed internal parent-child delegation events.")
                else:
                    graph.update_layout(height=220, margin={"l": 8, "r": 8, "t": 4, "b": 4})
                    st.plotly_chart(graph, width="stretch", key="chart_home_internal_del", config={"displayModeBar": False})
            else:
                delegation_events = [
                    event for event in events
                    if event.get("event_type") == "delegation"
                    and isinstance(event.get("metadata"), Mapping)
                    and event.get("metadata", {}).get("ecosystem") == "external"
                    and event.get("metadata", {}).get("organization_id") == selected_org_id
                ]
                graph = (
                    build_external_delegation_graph(selected_org_id, delegation_events)
                    if selected_org_id
                    else None
                )
                if graph is None:
                    st.info("No external delegation edges recorded.")
                else:
                    graph.update_layout(height=220, margin={"l": 8, "r": 8, "t": 4, "b": 4})
                    st.plotly_chart(graph, width="stretch", key="chart_home_external_del", config={"displayModeBar": False})

    st.markdown("<div class='ag-dashboard-lower-gap'></div>", unsafe_allow_html=True)

    # ========== BOTTOM ROW: Security Analytics | Recent Audit Logs | Security Alerts ==========
    lower_analytics, lower_audit, lower_alerts = st.columns([1.1, 1.1, 0.9], gap="small")

    with lower_analytics:
        with st.container(key="dashboard_analytics_panel", border=True):
            window_col, heading_col = st.columns([0.7, 1.3])
            with heading_col:
                st.markdown(
                    '<div class="ag-panel-title"><span class="ag-title-icon">📈</span>Security Analytics</div>',
                    unsafe_allow_html=True,
                )
            with window_col:
                window = st.selectbox(
                    "Range",
                    options=["1h", "24h", "7d", "30d"],
                    index=1,
                    key="home_analytics_window",
                    label_visibility="collapsed",
                )

            # Analytics tabs
            tab1, tab2, tab3, tab4 = st.tabs(["Requests", "Decisions", "Risk Trends", "Agent Activity"])

            filtered_events = filter_events_by_window(events, window)

            with tab1:
                graph = build_event_timeline_chart(filtered_events)
                if graph is None:
                    st.caption("No timestamped activity available for this period.")
                else:
                    graph.update_layout(height=260, margin={"l": 28, "r": 6, "t": 8, "b": 36}, showlegend=True)
                    graph.update_xaxes(showgrid=False, tickfont={"size": 8})
                    graph.update_yaxes(showgrid=True, gridcolor="rgba(8, 123, 255, .15)", tickfont={"size": 8})
                    st.plotly_chart(graph, width="stretch", key="chart_home_analytics_req", config={"displayModeBar": False})

            with tab2:
                graph = build_decision_distribution_chart(filtered_events)
                if graph is None:
                    st.caption("No decision data available for this period.")
                else:
                    graph.update_layout(height=260, margin={"l": 8, "r": 8, "t": 8, "b": 36})
                    st.plotly_chart(graph, width="stretch", key="chart_home_analytics_dec", config={"displayModeBar": False})

            with tab3:
                graph = build_risk_trend_chart(filtered_events)
                if graph is None:
                    st.caption("No risk assessment data available for this period.")
                else:
                    graph.update_layout(height=260, margin={"l": 28, "r": 6, "t": 8, "b": 36}, showlegend=True)
                    graph.update_xaxes(showgrid=False, tickfont={"size": 8})
                    graph.update_yaxes(showgrid=True, gridcolor="rgba(8, 123, 255, .15)", tickfont={"size": 8})
                    st.plotly_chart(graph, width="stretch", key="chart_home_analytics_risk", config={"displayModeBar": False})

            with tab4:
                graph = build_agent_activity_chart(filtered_events)
                if graph is None:
                    st.caption("No agent activity data available for this period.")
                else:
                    graph.update_layout(height=260, margin={"l": 28, "r": 6, "t": 8, "b": 36})
                    graph.update_xaxes(showgrid=False, tickfont={"size": 8})
                    graph.update_yaxes(showgrid=True, gridcolor="rgba(8, 123, 255, .15)", tickfont={"size": 8})
                    st.plotly_chart(graph, width="stretch", key="chart_home_analytics_agent", config={"displayModeBar": False})

    with lower_audit:
        with st.container(key="dashboard_audit_panel", border=True):
            st.markdown(
                '<div class="ag-panel-title"><span class="ag-title-icon">📋</span>'
                'Recent Audit Logs <span class="ag-panel-link">View All →</span></div>',
                unsafe_allow_html=True,
            )
            if not audit_res.ok:
                st.caption(audit_res.error or "Audit log unavailable.")
            elif not events:
                st.info("No audit events recorded.")
            else:
                _render_recent_audit_rows(events[:7])
            if st.button("View all audit logs", key="home_view_audit", width="stretch"):
                st.session_state["_pending_nav_page"] = "Audit Logs"
                st.rerun()

    with lower_alerts:
        with st.container(key="dashboard_alerts_panel", border=True):
            st.markdown(
                '<div class="ag-panel-title"><span class="ag-title-icon">🚨</span>'
                'Security Alerts <span class="ag-panel-link">View All →</span></div>',
                unsafe_allow_html=True,
            )
            alerts = []
            if audit_res.ok:
                for event in events:
                    classified = _classify_alert(event)
                    if classified:
                        alerts.append((event, classified))
            if alerts:
                _render_alert_rows(alerts[:5])
            elif audit_res.ok:
                st.info("No security alerts recorded.")
            else:
                st.caption("Alerts unavailable.")
            if st.button("View all alerts", key="home_view_alerts", width="stretch"):
                st.session_state["_pending_nav_page"] = "Security Alerts"
                st.rerun()

    # Internal Banking Security Demo section
    if chosen_mode == "Internal Ecosystem":
        _render_internal_demo_section(client)

    # Store last workflow result for display
    _render_last_workflow_result()


def _render_internal_demo_section(client: AgentGuardApiClient) -> None:
    """Render the Internal Banking Security Demo section with account selector and workflow execution."""
    with st.expander("🏦 Internal Banking Security Demo", expanded=True):
        st.caption("Select a synthetic account scenario to execute the 5-agent security workflow. All data is DEMO DATA only.")

        # Account selector
        account_options = [f"{acc['account_id']} — {acc['scenario_name']}" for acc in INTERNAL_DEMO_ACCOUNTS]
        account_id_to_option = {acc["account_id"]: opt for opt, acc in zip(account_options, INTERNAL_DEMO_ACCOUNTS)}

        selected_idx = st.selectbox(
            "Account Scenario",
            options=range(len(account_options)),
            format_func=lambda i: account_options[i],
            key="demo_account_selector",
        )
        selected_account = INTERNAL_DEMO_ACCOUNTS[selected_idx]
        account_id = selected_account["account_id"]

        # Display scenario info
        st.info(f"**{selected_account['scenario_name']}** ({account_id}): {selected_account['description']}")
        st.caption(f"Expected outcome: {selected_account['expected']}")

        # Pre-filled transaction data from the selected scenario
        sample_tx = selected_account["sample_transaction"]

        with st.form("run_internal_workflow_form"):
            col1, col2 = st.columns(2)
            with col1:
                tx_id = st.text_input("Transaction ID", value=sample_tx["transaction_id"])
                amount = st.number_input("Amount (USD)", min_value=1.0, value=sample_tx["amount"], step=100.0)
                currency = st.selectbox("Currency", ["USD", "EUR", "GBP"], index=0)
            with col2:
                sender = st.text_input("Sender Account", value=sample_tx["sender_account"])
                receiver = st.text_input("Receiver Account", value=sample_tx["receiver_account"])
                description = st.text_input("Description", value=sample_tx["description"])

            user_request = st.text_input("User Request", value="Assess compliance risk")

            submitted = st.form_submit_button("🚀 Execute Internal Security Workflow", width="stretch")
            if submitted:
                _execute_internal_workflow(
                    client,
                    user_request=user_request,
                    transaction_data={
                        "transaction_id": tx_id,
                        "amount": float(amount),
                        "currency": currency,
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "sender_account": sender,
                        "receiver_account": receiver,
                        "description": description,
                    },
                    account_id=account_id,
                )


def _execute_internal_workflow(
    client: AgentGuardApiClient,
    user_request: str,
    transaction_data: Dict[str, Any],
    account_id: str,
) -> None:
    """Execute the internal workflow and store results in session state."""
    with st.spinner("Executing 5-agent security workflow..."):
        result = client.run_internal_workflow(
            user_request=user_request,
            transaction_data=transaction_data,
        )

    if result.ok:
        workflow_data = result.data
        # Store comprehensive result in session state for display
        st.session_state["last_workflow_result"] = {
            "account_id": account_id,
            "request_id": workflow_data.get("request_id"),
            "workflow_status": workflow_data.get("workflow_status"),
            "final_report": workflow_data.get("final_report"),
            "risk_assessment": workflow_data.get("risk_assessment"),
            "investigation_findings": workflow_data.get("investigation_findings"),
            "delegation_chain": workflow_data.get("delegation_chain"),
            "approval_required": workflow_data.get("approval_required"),
            "errors": workflow_data.get("errors"),
            "synthetic_demo": workflow_data.get("synthetic_demo"),
            "transaction_data": transaction_data,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        st.success(f"✅ Workflow completed: {workflow_data.get('workflow_status')}")
        st.rerun()
    else:
        st.error(f"❌ Workflow failed: HTTP {result.status_code} — {result.error}")


def _render_last_workflow_result() -> None:
    """Display the last workflow execution result with agent-by-agent breakdown."""
    result = st.session_state.get("last_workflow_result")
    if not result:
        return

    with st.expander("📊 Last Workflow Execution Result", expanded=True):
        # Header with key metrics
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            status = result.get("workflow_status", "unknown")
            status_badge = {
                "complete": "✅ COMPLETE",
                "blocked": "🚫 BLOCKED",
                "approval_required": "⏳ APPROVAL REQUIRED",
                "error": "❌ ERROR",
            }.get(status, status.upper())
            st.metric("Workflow Status", status_badge)
        with col2:
            st.metric("Request ID", result.get("request_id", "—")[:8] + "…")
        with col3:
            risk_assessment = result.get("risk_assessment")
            if risk_assessment:
                risk_level = risk_assessment.get("risk_level", "—")
                risk_score = risk_assessment.get("risk_score", 0)
                st.metric("Risk Level", f"{risk_level.upper()} ({risk_score:.2f})")
            else:
                st.metric("Risk Level", "—")
        with col4:
            st.metric("Account", result.get("account_id", "—"))

        # Final security decision
        decision = "ALLOW"
        if result.get("workflow_status") == "blocked":
            if result.get("approval_required"):
                decision = "REQUIRE_APPROVAL"
            else:
                decision = "BLOCK"
        decision_colors = {"ALLOW": "green", "BLOCK": "red", "REQUIRE_APPROVAL": "orange"}
        color = decision_colors.get(decision, "gray")
        color_rgb = {
            "green": "0,235,160",
            "red": "255,54,90",
            "orange": "255,170,0",
            "gray": "148,163,184",
        }
        rgb = color_rgb.get(color, "148,163,184")
        st.markdown(
            f'<div style="padding:0.75rem;border-radius:8px;background:rgba({rgb},0.15);border:1px solid rgba({rgb},0.4);">'
            f'<strong>Final Security Decision:</strong> '
            f'<span style="color:{color};font-weight:700;font-size:1.1rem;">{decision}</span>'
            f'</div>',
            unsafe_allow_html=True,
        )

        # Transaction details
        with st.expander("📋 Transaction Details", expanded=False):
            tx_data = result.get("transaction_data", {})
            st.json(tx_data)

        # Risk assessment details
        risk_assessment = result.get("risk_assessment")
        if risk_assessment:
            with st.expander("🎯 Risk Assessment", expanded=True):
                col1, col2 = st.columns(2)
                with col1:
                    st.metric("Risk Score", f"{risk_assessment.get('risk_score', 0):.2f}")
                    st.metric("Risk Level", risk_assessment.get("risk_level", "—").upper())
                with col2:
                    st.write("**Risk Reasons:**")
                    for reason in risk_assessment.get("reasons", []):
                        st.write(f"• {reason}")

        # Investigation findings
        findings = result.get("investigation_findings", [])
        if findings:
            with st.expander("🔍 Investigation Findings", expanded=True):
                for finding in findings:
                    severity = finding.get("severity", "INFO")
                    severity_badge = {"INFO": "🔵", "WARNING": "🟡", "CRITICAL": "🔴"}.get(severity, "⚪")
                    st.write(f"{severity_badge} **{severity}**: {finding.get('description', '')}")
        else:
            st.caption("Investigation was not required for this risk level.")

        # Agent execution chain
        delegation_chain = result.get("delegation_chain", [])
        if delegation_chain:
            with st.expander("⛓️ Agent Execution Chain", expanded=True):
                st.write("**Agents executed in order:**")
                for i, agent in enumerate(delegation_chain, 1):
                    st.write(f"{i}. {agent}")

        # Final report
        final_report = result.get("final_report")
        if final_report:
            with st.expander("📄 Final Security Report", expanded=False):
                st.markdown(final_report)

        # Errors if any
        errors = result.get("errors", [])
        if errors:
            with st.expander("⚠️ Errors / Warnings", expanded=True):
                for err in errors:
                    st.warning(err)


def render_live_monitor(client: AgentGuardApiClient) -> None:
    """Display recent persisted SQLite audit events for one ecosystem scope."""
    c_left, c_right = st.columns([3, 1])
    with c_left:
        st.subheader("Live Agent Security Monitor")
        st.caption("Recent persisted decisions from SQLite. Refresh to fetch the latest records; this is not a streaming feed.")
    with c_right:
        if st.button("Refresh Monitor", key="btn_refresh_monitor", width="stretch"):
            st.rerun()

    ecosystem, organization_id = _render_audit_scope_controls(
        client,
        key="live_monitor_scope",
    )
    if ecosystem is None:
        return
    res = _fetch_audit_data(
        client,
        ecosystem=ecosystem,
        organization_id=organization_id,
        limit=50,
        descending=True,
    )
    if not res.ok:
        st.error(res.error or "Failed to load audit events.")
        return
    events = res.data.get("events", []) if isinstance(res.data, Mapping) else []
    _render_activity_html_table(events, max_rows=50)


def render_agents_page(
    client: AgentGuardApiClient,
    internal_overview: ApiResult,
) -> None:
    """Agents page covering Internal Agents, Site Adapter, External Agents, and Add External Agents."""
    subviews = ["Internal Agents", "Site Adapter", "External Agents", "Add External Agents"]
    pending_sub = st.session_state.pop("_pending_agents_subview", None)
    if pending_sub in subviews:
        st.session_state["agents_subview_radio"] = pending_sub
    elif (
        "agents_subview_radio" not in st.session_state
        or st.session_state["agents_subview_radio"] not in subviews
    ):
        default_sub = st.session_state.get("agents_subview", "Internal Agents")
        st.session_state["agents_subview_radio"] = default_sub if default_sub in subviews else "Internal Agents"

    chosen = st.radio(
        "Agent & Adapter Views",
        options=subviews,
        horizontal=True,
        key="agents_subview_radio",
    )
    st.session_state["agents_subview"] = chosen

    if chosen == "Internal Agents":
        st.subheader("Internal AgentGuard Agents")
        st.caption("Read-only definitions from AgentGuard's core AgentRegistry. Never merged with external agents.")
        if not internal_overview.ok:
            st.error(internal_overview.error or "Backend unavailable.")
            return
        agents = list(internal_overview.data.get("agents") or [])
        cols = st.columns(3)
        for idx, agent in enumerate(agents):
            with cols[idx % 3]:
                render_agent_card(agent, "internal")

    elif chosen == "Site Adapter":
        st.subheader("Server-Side Tool Adapter Registry")
        st.caption(
            "Registered adapters authorized exclusively via SecurityPolicyEngine and ToolExecutionGateway. "
            "Arbitrary client-side code execution is prohibited."
        )
        res = client.list_adapters()
        if not res.ok:
            st.error(res.error or "Unable to fetch registered adapters.")
            return
        adapters = res.data if isinstance(res.data, list) else []
        if not adapters:
            st.info("No server-side adapters registered.")
            return
        for ad in adapters:
            with st.container():
                orgs = ad.get("allowed_organizations")
                org_str = ", ".join(orgs) if orgs else "Any authorized organization"
                st.markdown(
                    f"""
                    <div class="ag-card">
                        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;">
                            <div class="ag-card-title"><code>{html.escape(ad['tool_name'])}</code></div>
                            <span class="ag-badge ag-badge-green">{html.escape(ad.get('execution_status', 'registered').upper())}</span>
                        </div>
                        <div style="color:#CBD5E1;font-size:0.86rem;margin-bottom:0.4rem;">{html.escape(ad.get('description', ''))}</div>
                        <div class="ag-agent-meta"><strong>Allowed Orgs:</strong> {html.escape(org_str)} | <strong>Gateway Scope:</strong> <code>tool:execute</code></div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                with st.expander(f"Input Schema — {ad['tool_name']}", expanded=False):
                    st.json(ad.get("input_schema", {}))

    elif chosen == "External Agents":
        st.subheader("External Organizations & Connected Agents")
        admin_key = st.session_state.get("admin_key") or None
        orgs_res = client.list_organizations(admin_key=admin_key)

        if orgs_res.ok and isinstance(orgs_res.data, list):
            if not orgs_res.data:
                st.info("No active external agents connected.")
                return
            org_ids = [o["organization_id"] for o in orgs_res.data]
            sel_org = st.selectbox("Select Organization", options=org_ids, key="ext_agents_org_sel")
            agents_res = client.list_agents(organization_id=sel_org, admin_key=admin_key)
            if agents_res.ok and isinstance(agents_res.data, list):
                if not agents_res.data:
                    st.info("No external agents registered in this organization.")
                else:
                    cols = st.columns(3)
                    for idx, ag in enumerate(agents_res.data):
                        with cols[idx % 3]:
                            render_agent_card(ag, f"external:{sel_org}")
            else:
                st.warning(agents_res.error or "Unable to fetch agents for organization.")
        else:
            if orgs_res.status_code in {401, 403}:
                st.info(
                    "External organization listings require a valid server Admin Key. "
                    "Configure it in Settings to continue."
                )
            else:
                st.error(orgs_res.error or "Unable to fetch external organizations.")

    else:  # Add External Agents
        st.subheader("External Integration Lifecycle Management")
        st.caption(
            "Registration and revocation obey server-side admin-key authentication (`X-AgentGuard-Admin-Key`). "
            "Credentials are hashed server-side and never displayed after submission."
        )
        admin_key = st.session_state.get("admin_key") or None
        if not admin_key:
            st.info(
                "Tip: If `AGENTGUARD_EXTERNAL_ADMIN_KEY` is configured on the server, enter it in **Settings** "
                "(stored in session memory only). Without a configured server admin key, control-plane registration/revocation fails closed (HTTP 403)."
            )

        adapters_res = client.list_adapters()
        tool_options = (
            [a["tool_name"] for a in adapters_res.data]
            if adapters_res.ok and isinstance(adapters_res.data, list)
            else []
        )

        col1, col2 = st.columns(2)
        with col1:
            with st.form("form_register_org"):
                st.markdown("**1. Register External Organization**")
                org_id = st.text_input("Organization ID", placeholder="e.g. acme-finops")
                org_name = st.text_input("Organization Name", placeholder="e.g. Acme FinOps Corp")
                if st.form_submit_button("Register Organization", width="stretch"):
                    res = client.register_organization(
                        organization_id=org_id,
                        name=org_name,
                        admin_key=admin_key,
                    )
                    if res.ok:
                        st.success(f"Organization '{res.data['organization_id']}' registered.")
                    else:
                        st.error(f"HTTP {res.status_code}: {res.error}")

            with st.form("form_connect_agent"):
                st.markdown("**3. Authenticate & Connect Agent**")
                conn_org = st.text_input("Organization ID", key="conn_org_id")
                conn_agent = st.text_input("Agent ID", key="conn_agent_id")
                conn_token = st.text_input("External Token", type="password", key="conn_token")
                if st.form_submit_button("Authenticate & Connect", width="stretch"):
                    res = client.connect_agent(
                        organization_id=conn_org,
                        agent_id=conn_agent,
                        external_token=conn_token,
                    )
                    if res.ok:
                        st.success(
                            f"Connected '{res.data['agent_id']}' in '{res.data['organization_id']}' "
                            f"(status: {res.data['connection_status']})."
                        )
                    else:
                        st.error(f"HTTP {res.status_code}: {res.error}")

        with col2:
            with st.form("form_register_agent"):
                st.markdown("**2. Register External Agent (Status: REGISTERED)**")
                reg_org = st.text_input("Organization ID", key="reg_org_id")
                reg_agent = st.text_input("Agent ID", key="reg_agent_id")
                reg_name = st.text_input("Agent Display Name", key="reg_agent_name")
                reg_role = st.text_input("Role", value="external_agent", key="reg_agent_role")
                reg_tools = st.multiselect("Allowed Server-Side Tools", options=tool_options, key="reg_tools")
                reg_cred = st.text_input(
                    "Integration Credential (min 8 chars)",
                    type="password",
                    key="reg_cred",
                )
                if st.form_submit_button("Register External Agent", width="stretch"):
                    res = client.register_agent(
                        organization_id=reg_org,
                        agent_id=reg_agent,
                        name=reg_name,
                        role=reg_role,
                        allowed_tools=reg_tools,
                        credential=reg_cred,
                        admin_key=admin_key,
                    )
                    if res.ok:
                        st.success(
                            f"Registered '{res.data['agent_id']}' (status: {res.data['connection_status']}). "
                            "Authenticate in Step 3 to activate."
                        )
                    else:
                        st.error(f"HTTP {res.status_code}: {res.error}")

            with st.form("form_revoke_agent"):
                st.markdown("**4. Revoke / Disconnect External Agent**")
                rev_org = st.text_input("Organization ID", key="rev_org_id")
                rev_agent = st.text_input("Agent ID", key="rev_agent_id")
                if st.form_submit_button("Revoke Agent", width="stretch"):
                    res = client.revoke_agent(
                        organization_id=rev_org,
                        agent_id=rev_agent,
                        admin_key=admin_key,
                    )
                    if res.ok:
                        st.warning(
                            f"Revoked '{res.data['agent_id']}' (status: {res.data['connection_status']})."
                        )
                    else:
                        st.error(f"HTTP {res.status_code}: {res.error}")

            with st.form("form_rotate_agent_credential"):
                st.markdown("**5. Rotate External Agent Credential**")
                rotate_org = st.text_input("Organization ID", key="rotate_org_id")
                rotate_agent = st.text_input("Agent ID", key="rotate_agent_id")
                rotate_cred = st.text_input("New Credential (min 8 chars)", type="password", key="rotate_cred")
                if st.form_submit_button("Rotate Credential", width="stretch"):
                    res = client.rotate_agent_credential(
                        organization_id=rotate_org,
                        agent_id=rotate_agent,
                        new_credential=rotate_cred,
                        admin_key=admin_key,
                    )
                    if res.ok:
                        st.success(f"Credential rotated for '{res.data['agent_id']}'.")
                    else:
                        st.error(f"HTTP {res.status_code}: {res.error}")


def render_delegation_graph_page(
    client: AgentGuardApiClient,
    internal_overview: ApiResult,
) -> None:
    """Full-page delegation graph with ecosystem selector."""
    st.subheader("Delegation Graph")
    st.caption("Observed parent-child delegation relationships from audit events.")

    ecosystem, organization_id = _render_audit_scope_controls(
        client,
        key="delegation_graph_scope",
    )
    if ecosystem is None:
        return

    events_res = _fetch_audit_data(
        client,
        ecosystem=ecosystem,
        organization_id=organization_id,
        limit=500,
        descending=True,
    )
    if not events_res.ok:
        st.error(events_res.error or "Failed to load audit events.")
        return

    events = events_res.data.get("events", []) if isinstance(events_res.data, Mapping) else []
    delegation_events = [e for e in events if e.get("event_type") == "delegation"]

    if ecosystem == "internal":
        if not internal_overview.ok:
            st.error(internal_overview.error or "Internal overview unavailable.")
            return
        agents = list(internal_overview.data.get("agents") or [])
        graph = build_internal_delegation_graph(agents, delegation_events)
    else:
        overview = client.get_ecosystem_overview(
            ecosystem="external",
            organization_id=organization_id,
            include_registered=True,
            admin_key=st.session_state.get("admin_key") or None,
        )
        if not overview.ok:
            st.error(overview.error or "External overview unavailable.")
            return
        agents = list(overview.data.get("agents") or [])
        graph = build_external_delegation_graph(organization_id, delegation_events)

    if graph is None:
        st.info("No delegation edges recorded for the selected scope.")
    else:
        graph.update_layout(height=600, margin={"l": 20, "r": 20, "t": 40, "b": 20})
        st.plotly_chart(graph, width="stretch", key="chart_delegation_full", config={"displayModeBar": True})


def render_audit_logs_page(client: AgentGuardApiClient) -> None:
    """Full-page audit log browser with filters and export."""
    st.subheader("Audit Logs")
    st.caption("Query persisted security events from SQLite with filters and export.")

    col_filters, col_export = st.columns([3, 1])
    with col_filters:
        ecosystem, organization_id = _render_audit_scope_controls(
            client,
            key="audit_logs_scope",
        )
    if ecosystem is None:
        return

    with col_export:
        if st.button("Export CSV", key="btn_export_audit", width="stretch"):
            st.session_state["_export_audit"] = True

    # Filter controls
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        decision_filter = st.selectbox(
            "Decision",
            options=["All", "ALLOW", "BLOCK", "REQUIRE_APPROVAL"],
            key="audit_decision_filter",
        )
    with c2:
        request_id_filter = st.text_input("Request ID", key="audit_request_filter", placeholder="Filter by request ID")
    with c3:
        agent_id_filter = st.text_input("Agent ID", key="audit_agent_filter", placeholder="Filter by agent ID")
    with c4:
        limit = st.number_input("Limit", min_value=10, max_value=5000, value=200, step=10, key="audit_limit")

    decision_param = None if decision_filter == "All" else decision_filter

    res = _fetch_audit_data(
        client,
        ecosystem=ecosystem,
        organization_id=organization_id,
        decision=decision_param,
        request_id=request_id_filter or None,
        agent_id=agent_id_filter or None,
        limit=limit,
        descending=True,
    )

    if not res.ok:
        st.error(res.error or "Failed to load audit events.")
        return

    events = res.data.get("events", []) if isinstance(res.data, Mapping) else []

    if st.session_state.pop("_export_audit", False):
        rows = _events_to_rows(events)
        if rows:
            df = pd.DataFrame(rows)
            csv_data = df.to_csv(index=False)
            st.download_button(
                "Download CSV",
                data=csv_data,
                file_name=f"agentguard_audit_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                width="stretch",
            )
        else:
            st.info("No events to export.")

    if not events:
        st.info("No audit events match the current filters.")
        return

    # Render audit events as a dataframe (programmatic access for tests)
    rows = _events_to_rows(events)
    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(df, width="stretch", hide_index=True)

    # Pagination
    total = res.data.get("total_count", len(events)) if isinstance(res.data, Mapping) else len(events)
    if total > limit:
        st.caption(f"Showing {len(events)} of {total} events. Increase limit to see more.")


def render_security_alerts_page(client: AgentGuardApiClient) -> None:
    """Full-page security alerts browser."""
    st.subheader("Security Alerts")
    st.caption("Classified security alerts derived from audit events.")

    ecosystem, organization_id = _render_audit_scope_controls(
        client,
        key="alerts_scope",
    )
    if ecosystem is None:
        return

    res = _fetch_audit_data(
        client,
        ecosystem=ecosystem,
        organization_id=organization_id,
        limit=500,
        descending=True,
    )
    if not res.ok:
        st.error(res.error or "Failed to load audit events.")
        return

    events = res.data.get("events", []) if isinstance(res.data, Mapping) else []

    alerts = []
    for event in events:
        classified = _classify_alert(event)
        if classified:
            alerts.append((event, classified))

    if not alerts:
        st.info("No security alerts recorded.")
        return

    # Summary metrics
    high_count = sum(1 for _, c in alerts if c.startswith("HIGH"))
    med_count = sum(1 for _, c in alerts if c.startswith("MEDIUM"))
    info_count = sum(1 for _, c in alerts if c.startswith("INFO"))

    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric("HIGH", high_count, delta_color="inverse")
    with c2:
        st.metric("MEDIUM", med_count)
    with c3:
        st.metric("INFO", info_count)

    st.divider()

    # Filter by severity
    severity_filter = st.selectbox(
        "Severity",
        options=["All", "HIGH", "MEDIUM", "INFO"],
        key="alerts_severity_filter",
    )

    filtered_alerts = [
        (ev, cat) for ev, cat in alerts
        if severity_filter == "All" or cat.startswith(severity_filter)
    ]

    # Render alerts as a dataframe (programmatic access for tests)
    alert_rows = []
    for event, category in filtered_alerts:
        alert_rows.append({
            "Severity": category.split(":")[0] if ":" in category else "INFO",
            "Category": category,
            "Agent": event.get("agent_id", "Unknown"),
            "Tool": event.get("tool_name") or event.get("action") or "—",
            "Reason": event.get("reason") or event.get("error_message") or "—",
            "Time (UTC)": _event_clock(event),
        })
    if alert_rows:
        st.dataframe(pd.DataFrame(alert_rows), width="stretch", hide_index=True)

    if len(filtered_alerts) > 50:
        st.caption(f"Showing 50 of {len(filtered_alerts)} alerts.")


def render_analytics_page(client: AgentGuardApiClient) -> None:
    """Full-page analytics with multiple chart types."""
    st.subheader("Security Analytics")
    st.caption("Interactive charts derived from real audit data.")

    ecosystem, organization_id = _render_audit_scope_controls(
        client,
        key="analytics_scope",
    )
    if ecosystem is None:
        return

    # Time window
    window = st.selectbox(
        "Time Range",
        options=["1h", "24h", "7d", "30d"],
        index=1,
        key="analytics_window",
    )

    res = _fetch_audit_data(
        client,
        ecosystem=ecosystem,
        organization_id=organization_id,
        limit=2000,
        descending=True,
    )
    if not res.ok:
        st.error(res.error or "Failed to load audit events.")
        return

    events = res.data.get("events", []) if isinstance(res.data, Mapping) else []
    filtered = filter_events_by_window(events, window)

    if not filtered:
        st.info("No data available for the selected time range.")
        return

    # Row 1: Decision Timeline + Decision Distribution
    c1, c2 = st.columns([2, 1], gap="medium")
    with c1:
        with st.container(border=True):
            st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">📈</span>Decision Timeline</div>', unsafe_allow_html=True)
            graph = build_event_timeline_chart(filtered)
            if graph:
                graph.update_layout(height=380, margin={"l": 40, "r": 20, "t": 40, "b": 50})
                st.plotly_chart(graph, width="stretch", key="analytics_timeline", config={"displayModeBar": True})
            else:
                st.caption("No timeline data available.")

    with c2:
        with st.container(border=True):
            st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">🍩</span>Decision Distribution</div>', unsafe_allow_html=True)
            graph = build_decision_distribution_chart(filtered)
            if graph:
                graph.update_layout(height=380, margin={"l": 20, "r": 20, "t": 40, "b": 50})
                st.plotly_chart(graph, width="stretch", key="analytics_dist", config={"displayModeBar": True})
            else:
                st.caption("No distribution data available.")

    # Row 2: Risk Trends + Agent Activity
    c3, c4 = st.columns(2, gap="medium")
    with c3:
        with st.container(border=True):
            st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">🎯</span>Risk Level Trends</div>', unsafe_allow_html=True)
            graph = build_risk_trend_chart(filtered)
            if graph:
                graph.update_layout(height=350, margin={"l": 40, "r": 20, "t": 40, "b": 50})
                st.plotly_chart(graph, width="stretch", key="analytics_risk", config={"displayModeBar": True})
            else:
                st.caption("No risk trend data available.")

    with c4:
        with st.container(border=True):
            st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">🤖</span>Agent Activity Volume</div>', unsafe_allow_html=True)
            graph = build_agent_activity_chart(filtered)
            if graph:
                graph.update_layout(height=350, margin={"l": 40, "r": 20, "t": 40, "b": 50})
                st.plotly_chart(graph, width="stretch", key="analytics_agent", config={"displayModeBar": True})
            else:
                st.caption("No agent activity data available.")

    # Row 3: Tool Usage + Org Activity (if external)
    c5, c6 = st.columns(2, gap="medium")
    with c5:
        with st.container(border=True):
            st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">🔧</span>Tool Execution Volume</div>', unsafe_allow_html=True)
            graph = build_tool_usage_chart(filtered)
            if graph:
                graph.update_layout(height=350, margin={"l": 40, "r": 20, "t": 40, "b": 50})
                st.plotly_chart(graph, width="stretch", key="analytics_tool", config={"displayModeBar": True})
            else:
                st.caption("No tool usage data available.")

    with c6:
        with st.container(border=True):
            if ecosystem == "external":
                st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">🏢</span>External Organization Activity</div>', unsafe_allow_html=True)
                graph = build_org_activity_chart(filtered)
                if graph:
                    graph.update_layout(height=350, margin={"l": 40, "r": 20, "t": 40, "b": 50})
                    st.plotly_chart(graph, width="stretch", key="analytics_org", config={"displayModeBar": True})
                else:
                    st.caption("No external organization data available.")
            else:
                st.markdown('<div class="ag-panel-title"><span class="ag-title-icon">📊</span>Summary Statistics</div>', unsafe_allow_html=True)
                total = len(filtered)
                allow = sum(1 for e in filtered if e.get("decision") == "ALLOW")
                block = sum(1 for e in filtered if e.get("decision") == "BLOCK")
                approve = sum(1 for e in filtered if e.get("decision") == "REQUIRE_APPROVAL")
                unique_agents = len(set(e.get("agent_id") for e in filtered if e.get("agent_id")))
                unique_tools = len(set(e.get("tool_name") for e in filtered if e.get("tool_name")))

                sc1, sc2, sc3 = st.columns(3)
                sc1.metric("Total Events", f"{total:,}")
                sc2.metric("Unique Agents", unique_agents)
                sc3.metric("Unique Tools", unique_tools)

                sd1, sd2, sd3 = st.columns(3)
                sd1.metric("ALLOW", f"{allow:,}", f"{(allow/total*100):.1f}%" if total else "0%")
                sd2.metric("BLOCK", f"{block:,}", f"{(block/total*100):.1f}%" if total else "0%")
                sd3.metric("APPROVAL", f"{approve:,}", f"{(approve/total*100):.1f}%" if total else "0%")


def render_settings_page(client: AgentGuardApiClient) -> None:
    """Settings page for API configuration and admin key."""
    st.subheader("Settings")
    st.caption("Configure dashboard connection and admin credentials.")

    with st.form("settings_form"):
        st.markdown("**Backend API Configuration**")
        current_url = st.session_state.get("api_base_url", "http://127.0.0.1:8000")
        api_url = st.text_input("API Base URL", value=current_url, placeholder="http://127.0.0.1:8000")

        current_timeout = st.session_state.get("api_timeout", 5.0)
        api_timeout = st.number_input("Request Timeout (seconds)", min_value=1.0, max_value=60.0, value=current_timeout, step=0.5)

        st.divider()
        st.markdown("**Admin Key (Session Only)**")
        st.caption("Stored in browser session memory only. Never persisted to disk.")
        current_admin = st.session_state.get("admin_key", "")
        admin_key = st.text_input(
            "X-AgentGuard-Admin-Key",
            value=current_admin,
            type="password",
            placeholder="Enter admin key for external org management",
        )

        submitted = st.form_submit_button("Save Settings", width="stretch")
        if submitted:
            st.session_state["api_base_url"] = api_url.strip()
            st.session_state["api_timeout"] = float(api_timeout)
            st.session_state["admin_key"] = admin_key.strip()
            st.success("Settings saved. Dashboard will use new configuration on next refresh.")
            st.rerun()

    st.divider()
    st.markdown("**Environment Information**")
    import os
    env = os.getenv("AGENTGUARD_ENVIRONMENT", "development")
    st.code(f"Environment: {env}")
    st.code(f"API URL: {st.session_state.get('api_base_url', 'Not set')}")
    st.code(f"Timeout: {st.session_state.get('api_timeout', 'Not set')}s")
    st.code(f"Admin Key: {'✓ Configured' if st.session_state.get('admin_key') else 'Not set'}")


def render_about_page() -> None:
    """About page with project information."""
    st.subheader("About AgentGuard")
    st.caption("AI Agent Runtime Security & Delegation Intelligence Platform")

    st.markdown("""
    ### AgentGuard Dashboard

    A comprehensive security monitoring platform for AI agent ecosystems.

    **Core Capabilities:**
    - **Internal Ecosystem**: Monitor AgentGuard's 5 built-in security agents (Coordinator, Transaction, Risk, Investigation, Report)
    - **External Ecosystem**: Manage and monitor external organization agents with full isolation
    - **Security Policy Engine**: Deterministic policy evaluation with ALLOW/BLOCK/REQUIRE_APPROVAL decisions
    - **Tool Execution Gateway**: Fail-closed secure tool execution with full audit trail
    - **Delegation Control**: Parent-child agent delegation with permission inheritance
    - **SQLite Audit Repository**: Persisted event log with query and export

    **Internal Demo Scenarios:**
    - 8 synthetic banking account scenarios covering normal, high-risk, sanctions, structuring, and edge cases
    - Real workflow execution through LangGraph with security foundation integration

    **Architecture:**
    - Backend: FastAPI + LangGraph + SQLite
    - Frontend: Streamlit + Plotly
    - Security: Zero-trust agent identity, capability-based permissions, cryptographic delegation

    **Version:** 1.0.0
    **License:** Proprietary
    """)


# Re-export functions for app.py
__all__ = [
    "render_dashboard_home",
    "render_live_monitor",
    "render_agents_page",
    "render_delegation_graph_page",
    "render_audit_logs_page",
    "render_security_alerts_page",
    "render_analytics_page",
    "render_settings_page",
    "render_about_page",
]