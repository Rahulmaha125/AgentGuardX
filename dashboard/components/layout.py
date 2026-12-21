"""Shared layout components: sidebar navigation, header bar, KPI cards, and badges."""

from __future__ import annotations

import html
from typing import Any, Dict, Mapping, Optional

import streamlit as st

from dashboard.services.api_client import ApiResult
from dashboard.styles.theme import decision_badge_html

NAV_PAGES = [
    "Dashboard",
    "Live Monitor",
    "Agents",
    "Delegation Graph",
    "Audit Logs",
    "Security Alerts",
    "Analytics",
    "Settings",
    "About",
]

NAV_ICONS = {
    "Dashboard": "📊",
    "Live Monitor": "📡",
    "Agents": "🤖",
    "Delegation Graph": "🔗",
    "Audit Logs": "📋",
    "Security Alerts": "🚨",
    "Analytics": "📈",
    "Settings": "⚙️",
    "About": "ℹ️",
}

SHIELD_SVG = """
<svg width="28" height="28" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <path d="M12 2L4 5.5V11.5C4 16.5 7.4 21.1 12 22.5C16.6 21.1 20 16.5 20 11.5V5.5L12 2Z"
        stroke="#087BFF" stroke-width="1.8" fill="rgba(8,123,255,0.14)"/>
  <path d="M9.5 12.2L11.2 13.9L14.8 10.2" stroke="#00EBA0" stroke-width="1.9"
        stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def render_sidebar(health_res: ApiResult, active_ecosystem: str) -> str:
    """Render sidebar navigation, branding, and real backend status."""
    with st.sidebar:
        # Branding
        st.markdown(
            f"""
            <div class="ag-sidebar-brand">
                <div>{SHIELD_SVG}</div>
                <div class="ag-sidebar-brand-text">
                    <div class="ag-sidebar-brand-title">AgentGuard</div>
                    <div class="ag-sidebar-brand-subtitle">Secure · Monitor · Control</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Navigation
        pending_nav = st.session_state.pop("_pending_nav_page", None)
        if pending_nav in NAV_PAGES:
            st.session_state["sidebar_nav_radio"] = pending_nav
        elif "sidebar_nav_radio" not in st.session_state or st.session_state["sidebar_nav_radio"] not in NAV_PAGES:
            default_nav = st.session_state.get("nav_page", "Dashboard")
            st.session_state["sidebar_nav_radio"] = default_nav if default_nav in NAV_PAGES else "Dashboard"

        selected = st.radio(
            "Navigation",
            options=NAV_PAGES,
            format_func=lambda page: f"{NAV_ICONS.get(page, '•')}  {page}",
            key="sidebar_nav_radio",
            label_visibility="collapsed",
        )
        st.session_state["nav_page"] = selected
        if selected == "Agents" and "agents_subview" not in st.session_state:
            st.session_state["agents_subview"] = "Internal Agents"

        st.divider()

        # System Status
        if health_res.ok:
            service_name = (
                health_res.data.get("service", "agentguard-api")
                if isinstance(health_res.data, Mapping)
                else "agentguard-api"
            )
            version = (
                health_res.data.get("version", "1.0.0")
                if isinstance(health_res.data, Mapping)
                else "1.0.0"
            )
            uptime = (
                health_res.data.get("uptime", "0s")
                if isinstance(health_res.data, Mapping)
                else "0s"
            )
            st.markdown(
                f"""
                <div class="ag-sidebar-status">
                    <div style="display:flex;align-items:center;gap:0.5rem;margin-bottom:0.5rem;">
                        <span class="ag-badge ag-badge-green">●</span>
                        <strong>System Status: Healthy</strong>
                    </div>
                    <div style="display:grid;grid-template-columns:1fr 1fr;gap:0.25rem;font-size:0.65rem;">
                        <div><span style="color:#8FA7C4;">Service:</span> <span>{html.escape(str(service_name))}</span></div>
                        <div><span style="color:#8FA7C4;">Version:</span> <span>{html.escape(str(version))}</span></div>
                        <div><span style="color:#8FA7C4;">Uptime:</span> <span>{html.escape(str(uptime))}</span></div>
                        <div><span style="color:#8FA7C4;">Ecosystem:</span> <span class="ag-badge ag-badge-cyan">{html.escape(active_ecosystem.upper())}</span></div>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                '<span class="ag-badge ag-badge-red">● API OFFLINE</span>',
                unsafe_allow_html=True,
            )
            st.markdown(
                f'<div class="ag-sidebar-status ag-sidebar-status-error">'
                f'Service unavailable<br><strong>{html.escape(health_res.error or "FastAPI backend unreachable")}</strong>'
                f"</div>",
                unsafe_allow_html=True,
            )

    return st.session_state.get("nav_page", "Dashboard")


def render_top_header(health_res: ApiResult, last_updated: str) -> None:
    """Render top dashboard header and functional action buttons."""
    status_badge = (
        '<span class="ag-badge ag-badge-live">LIVE</span>'
        if health_res.ok
        else '<span class="ag-badge ag-badge-red">OFFLINE</span>'
    )
    st.markdown(
        f'<div class="ag-status-strip"><span>{status_badge}</span>'
        f'<span class="ag-badge ag-badge-blue">Updated: {html.escape(last_updated)}</span></div>',
        unsafe_allow_html=True,
    )

    col_title, col_actions = st.columns([3.4, 1.0], gap="small")
    with col_title:
        st.markdown(
            f"""
            <div class="ag-header-bar">
                <div>
                    <h1 class="ag-title">AgentGuard Ecosystem Dashboard</h1>
                    <p class="ag-subtitle">Monitor your internal and external agents with advanced security.</p>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_actions:
        st.markdown(
            f"""
            <div style="display:flex;align-items:center;gap:0.5rem;justify-content:flex-end;">
                {status_badge}
                <span class="ag-badge ag-badge-blue" style="font-size:0.7rem;">{html.escape(last_updated)}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if st.button("↻", key="hdr_btn_refresh", width="stretch", help="Refresh dashboard data"):
            st.session_state["refresh_counter"] = st.session_state.get("refresh_counter", 0) + 1
            st.rerun()
        if st.button("🔌 Site Adapter", key="hdr_btn_site_adapter", width="stretch", help="Manage site adapters"):
            st.session_state["_pending_nav_page"] = "Agents"
            st.session_state["_pending_agents_subview"] = "Site Adapter"
            st.rerun()
        if st.button("🌐 External Agents", key="hdr_btn_external_agents", width="stretch", help="View external agents"):
            st.session_state["_pending_nav_page"] = "Agents"
            st.session_state["_pending_agents_subview"] = "External Agents"
            st.rerun()
        if st.button("＋ Add External Agents", key="hdr_btn_add_external", width="stretch", help="Register new external agents"):
            st.session_state["_pending_nav_page"] = "Agents"
            st.session_state["_pending_agents_subview"] = "Add External Agents"
            st.rerun()


def render_kpi_cards(metrics: Optional[Mapping[str, Any]]) -> None:
    """Render 6 equal-height responsive KPI cards from real SQLite audit metrics."""
    def metric_value(key: str) -> str:
        if metrics is None or key not in metrics or metrics[key] is None:
            return "N/A"
        value = metrics[key]
        if key == "success_rate":
            return f"{value:.1f}%" if isinstance(value, (int, float)) else "N/A"
        return f"{value:,}" if isinstance(value, int) else "N/A"

    def metric_trend(key: str) -> str:
        """Calculate trend indicator (placeholder - would need historical data)."""
        return "↗"  # Simplified for now

    cards = [
        ("📊", "Total Requests", metric_value("total_events"), "cyan", "cyan"),
        ("✅", "Allowed", metric_value("allowed_count"), "green", "green"),
        ("🚫", "Blocked", metric_value("blocked_count"), "red", "red"),
        ("⏳", "Approval Required", metric_value("approval_required_count"), "amber", "orange"),
        ("🚨", "Security Alerts", metric_value("security_alerts_count"), "purple", "purple"),
        ("📈", "Success Rate", metric_value("success_rate"), "teal", "teal"),
    ]

    cols = st.columns(6, gap="small")
    for col, (icon, label, val, accent, trend_color) in zip(cols, cards):
        with col:
            st.markdown(
                f"""
                <div class="ag-kpi-card ag-kpi-{accent}">
                    <div class="ag-kpi-heading">
                        <span class="ag-kpi-icon">{html.escape(icon)}</span>
                        <span class="ag-kpi-label">{html.escape(label)}</span>
                    </div>
                    <div class="ag-kpi-value">{html.escape(val)}</div>
                    <div class="ag-kpi-trend" style="color: var(--kpi-accent, #087BFF);">{html.escape(metric_trend(label))} <span style="color:#8FA7C4;font-weight:400;">vs last period</span></div>
                </div>
                """,
                unsafe_allow_html=True,
            )


def render_agent_card(agent: Mapping[str, Any], ecosystem_label: str) -> None:
    """Render a compact, word-wrapped agent card with zero raw secrets."""
    aid = html.escape(str(agent.get("agent_id") or "Unavailable"))
    name = html.escape(str(agent.get("name") or aid))
    role = html.escape(str(agent.get("role") or "Unavailable"))
    status_value = agent.get("connection_status") or agent.get("status")
    status = str(status_value) if status_value else "unavailable"
    raw_tools = agent.get("allowed_tools")
    tools = (
        ", ".join(str(tool) for tool in raw_tools)
        if isinstance(raw_tools, list)
        else "Unavailable"
    )
    if isinstance(raw_tools, list) and not raw_tools:
        tools = "None allowed"
    badge = decision_badge_html(status, status)
    status_label = "Connection status" if ecosystem_label.startswith("external:") else "Registry status"
    st.markdown(
        f"""
        <div class="ag-agent-card">
            <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:0.4rem;flex-wrap:wrap;">
                <div class="ag-agent-name">{name}</div>
                {badge}
            </div>
            <div class="ag-agent-meta"><strong>ID:</strong> {aid}</div>
            <div class="ag-agent-meta"><strong>Role:</strong> {role} | <strong>Ecosystem:</strong> {html.escape(ecosystem_label)}</div>
            <div class="ag-agent-meta"><strong>{status_label}:</strong> {html.escape(status)}</div>
            <div class="ag-agent-meta"><strong>Tools:</strong> {html.escape(tools)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )