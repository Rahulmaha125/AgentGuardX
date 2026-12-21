"""AgentGuard Streamlit Dashboard entry point (Step 12).

Run locally alongside the FastAPI backend:
    1. Start backend:  .venv\\Scripts\\python.exe -m uvicorn api.app:app --host 127.0.0.1 --port 8000
    2. Start UI:       .venv\\Scripts\\python.exe -m streamlit run dashboard\\app.py
"""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.components.layout import render_sidebar, render_top_header
from dashboard.view_renderers import (
    render_about_page,
    render_agents_page,
    render_analytics_page,
    render_audit_logs_page,
    render_dashboard_home,
    render_delegation_graph_page,
    render_live_monitor,
    render_security_alerts_page,
    render_settings_page,
)
from dashboard.services.api_client import AgentGuardApiClient
from dashboard.styles.theme import GLOBAL_CSS
from core.config import AgentGuardConfigurationError, validate_dashboard_api_url


def get_api_client() -> AgentGuardApiClient:
    """Build or retrieve the backend API client (supports test client injection)."""
    injected = st.session_state.get("_injected_api_client")
    if isinstance(injected, AgentGuardApiClient):
        return injected
    environment = os.getenv("AGENTGUARD_ENVIRONMENT", "development").strip().lower()
    configured_url = os.getenv("AGENTGUARD_API_URL")
    if environment == "production" and not configured_url:
        raise AgentGuardConfigurationError(
            "AGENTGUARD_API_URL is required in production."
        )
    base_url = st.session_state.get(
        "api_base_url",
        configured_url or "http://127.0.0.1:8000",
    )
    base_url = validate_dashboard_api_url(
        base_url,
        production=environment == "production",
    )
    timeout = float(st.session_state.get("api_timeout", 5.0))
    return AgentGuardApiClient(
        base_url=base_url,
        timeout=timeout,
        demo_key=os.getenv("AGENTGUARD_DEMO_EXECUTION_KEY"),
    )


def main() -> None:
    st.set_page_config(
        page_title="AgentGuard | Runtime Security Dashboard",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(GLOBAL_CSS, unsafe_allow_html=True)
    st.session_state.setdefault("ecosystem_mode", "Internal Ecosystem")
    st.session_state.setdefault("selected_external_org", "")

    try:
        client = get_api_client()
    except AgentGuardConfigurationError as exc:
        st.error(str(exc))
        return
    health_res = client.health()
    last_updated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    eco_mode = st.session_state.get("ecosystem_mode", "Internal Ecosystem")
    active_eco = "external" if eco_mode == "External Ecosystem" else "internal"

    active_page = render_sidebar(health_res, active_eco)
    render_top_header(health_res, last_updated)

    internal_overview = client.get_ecosystem_overview(
        ecosystem="internal",
        admin_key=st.session_state.get("admin_key") or None,
    )

    if active_page == "Dashboard":
        render_dashboard_home(client, internal_overview)
    elif active_page == "Live Monitor":
        render_live_monitor(client)
    elif active_page == "Agents":
        render_agents_page(client, internal_overview)
    elif active_page == "Delegation Graph":
        render_delegation_graph_page(client, internal_overview)
    elif active_page == "Audit Logs":
        render_audit_logs_page(client)
    elif active_page == "Security Alerts":
        render_security_alerts_page(client)
    elif active_page == "Analytics":
        render_analytics_page(client)
    elif active_page == "Settings":
        render_settings_page(client)
    elif active_page == "About":
        render_about_page()


if __name__ == "__main__":
    main()
