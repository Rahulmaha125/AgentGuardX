"""Dark navy cybersecurity design system and responsive CSS for AgentGuard Dashboard."""

from __future__ import annotations

import html
from typing import Optional

PALETTE = {
    "bg_primary": "#030B18",
    "bg_secondary": "#07162B",
    "surface": "#0A1B33",
    "surface_elevated": "#0D2340",
    "border": "rgba(8, 123, 255, 0.42)",
    "text_primary": "#F5F8FF",
    "text_secondary": "#8FA7C4",
    "cyan": "#00D5FF",
    "blue": "#087BFF",
    "green": "#00EBA0",
    "purple": "#A855F7",
    "orange": "#FFAA00",
    "red": "#FF365A",
}

GLOBAL_CSS = """
<style>
:root {
    --ag-bg: #030B18;
    --ag-bg-secondary: #07162B;
    --ag-surface: #0A1B33;
    --ag-surface-elevated: #0D2340;
    --ag-border: rgba(8, 123, 255, 0.42);
    --ag-text: #F5F8FF;
    --ag-muted: #8FA7C4;
    --ag-cyan: #00D5FF;
    --ag-blue: #087BFF;
    --ag-green: #00EBA0;
    --ag-purple: #A855F7;
    --ag-orange: #FFAA00;
    --ag-red: #FF365A;
}

.stApp {
    background: radial-gradient(ellipse at 70% 20%, #0A1B33 0%, #030B18 60%);
    color: var(--ag-text);
}

#MainMenu, footer { visibility: hidden; }
header[data-testid="stHeader"] {
    height: 0;
    background: transparent;
}
div[data-testid="stToolbar"] { display: none; }

section[data-testid="stSidebar"] {
    width: 250px !important;
    min-width: 250px !important;
    background: linear-gradient(180deg, #07162B 0%, #030B18 100%);
    border-right: 1px solid rgba(8, 123, 255, 0.38);
}
section[data-testid="stSidebar"] > div:first-child {
    width: 250px !important;
    padding: 0.75rem 0.75rem 1rem;
}

.block-container {
    max-width: 100%;
    padding: 0.75rem 1rem 1rem;
}

.ag-header-bar {
    min-height: 80px;
    box-sizing: border-box;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 0.75rem;
    padding: 0.5rem 0.875rem;
    margin: 0 0 1rem;
    background: linear-gradient(90deg, rgba(10, 27, 51, 0.95), rgba(3, 11, 24, 0.85));
    border: 1px solid rgba(8, 123, 255, 0.32);
    border-radius: 14px;
    box-shadow: 0 4px 24px rgba(0, 0, 0, 0.4), inset 0 1px 0 rgba(8, 123, 255, 0.1);
}
.ag-header-bar > div:first-child { flex: 1 1 360px; min-width: 0; }
.ag-header-bar > .ag-header-actions { flex: 0 1 auto; display: flex; gap: 0.5rem; align-items: center; }
.ag-status-strip {
    display: flex;
    justify-content: flex-end;
    align-items: center;
    gap: 0.5rem;
    min-height: 28px;
    padding: 0 0.25rem;
    margin-bottom: 0.5rem;
}
h1.ag-title {
    margin: 0;
    color: #F5F8FF;
    font-size: clamp(1.35rem, 1.8vw, 1.85rem) !important;
    line-height: 1.2 !important;
    font-weight: 700 !important;
    letter-spacing: -0.02em;
    padding: 0 !important;
}
p.ag-subtitle {
    margin: 0.15rem 0 0 !important;
    color: #8FA7C4 !important;
    font-size: 0.875rem !important;
    line-height: 1.3 !important;
}
.ag-meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 0.375rem; }
.ag-badge {
    display: inline-flex;
    align-items: center;
    padding: 0.175rem 0.55rem;
    border: 1px solid transparent;
    border-radius: 999px;
    font-size: 0.7rem;
    font-weight: 650;
    white-space: nowrap;
}
.ag-badge-green { color: #75FFB7; background: rgba(0, 235, 160, .14); border-color: rgba(0, 235, 160, .42); }
.ag-badge-red { color: #FF7B99; background: rgba(255, 54, 90, .14); border-color: rgba(255, 54, 90, .4); }
.ag-badge-amber { color: #FFD075; background: rgba(255, 170, 0, .14); border-color: rgba(255, 170, 0, .42); }
.ag-badge-blue { color: #86BCFF; background: rgba(8, 123, 255, .16); border-color: rgba(8, 123, 255, .42); }
.ag-badge-cyan { color: #75EFFF; background: rgba(0, 213, 255, .12); border-color: rgba(0, 213, 255, .4); }
.ag-badge-purple { color: #D6A5FF; background: rgba(168, 85, 247, .15); border-color: rgba(168, 85, 247, .42); }
.ag-badge-live { color: #00EBA0; background: rgba(0, 235, 160, .18); border-color: rgba(0, 235, 160, .5); animation: ag-pulse 2s infinite; }
@keyframes ag-pulse {
    0%, 100% { box-shadow: 0 0 8px rgba(0, 235, 160, 0.4); }
    50% { box-shadow: 0 0 20px rgba(0, 235, 160, 0.7); }
}

.ag-kpi-card {
    position: relative;
    min-height: 116px;
    box-sizing: border-box;
    overflow: hidden;
    padding: 0.75rem 0.875rem 0.625rem;
    border: 1px solid var(--kpi-border, rgba(8, 123, 255, .48));
    border-radius: 14px;
    background: linear-gradient(145deg, var(--kpi-bg, rgba(8, 123, 255, .18)), rgba(3, 11, 24, .95) 80%);
    box-shadow: inset 0 0 24px var(--kpi-glow, rgba(8, 123, 255, .08)), 0 2px 16px var(--kpi-glow, rgba(8, 123, 255, .08));
    transition: transform 0.2s ease, box-shadow 0.2s ease;
}
.ag-kpi-card:hover {
    transform: translateY(-2px);
    box-shadow: inset 0 0 32px var(--kpi-glow, rgba(8, 123, 255, .12)), 0 8px 28px var(--kpi-glow, rgba(8, 123, 255, .15));
}
.ag-kpi-card:before {
    content: "";
    position: absolute;
    left: 0;
    top: 0.7rem;
    bottom: 0.7rem;
    width: 3.5px;
    border-radius: 4px;
    background: var(--kpi-accent, #087BFF);
    box-shadow: 0 0 14px var(--kpi-accent, #087BFF);
}
.ag-kpi-blue { --kpi-accent: #087BFF; --kpi-bg: rgba(8, 123, 255, .22); --kpi-border: rgba(8, 123, 255, .5); --kpi-glow: rgba(8, 123, 255, .12); }
.ag-kpi-green { --kpi-accent: #00EBA0; --kpi-bg: rgba(0, 235, 160, .19); --kpi-border: rgba(0, 235, 160, .48); --kpi-glow: rgba(0, 235, 160, .13); }
.ag-kpi-red { --kpi-accent: #FF365A; --kpi-bg: rgba(255, 54, 90, .2); --kpi-border: rgba(255, 54, 90, .48); --kpi-glow: rgba(255, 54, 90, .12); }
.ag-kpi-amber { --kpi-accent: #FFAA00; --kpi-bg: rgba(255, 144, 0, .2); --kpi-border: rgba(255, 170, 0, .5); --kpi-glow: rgba(255, 170, 0, .12); }
.ag-kpi-purple { --kpi-accent: #A855F7; --kpi-bg: rgba(168, 85, 247, .2); --kpi-border: rgba(168, 85, 247, .5); --kpi-glow: rgba(168, 85, 247, .13); }
.ag-kpi-cyan { --kpi-accent: #00D5FF; --kpi-bg: rgba(0, 203, 214, .18); --kpi-border: rgba(0, 213, 255, .48); --kpi-glow: rgba(0, 213, 255, .13); }
.ag-kpi-teal { --kpi-accent: #00BFA5; --kpi-bg: rgba(0, 191, 165, .18); --kpi-border: rgba(0, 191, 165, .48); --kpi-glow: rgba(0, 191, 165, .13); }
.ag-kpi-heading { display: flex; align-items: center; gap: 0.45rem; min-height: 1.3rem; }
.ag-kpi-icon { color: var(--kpi-accent, #087BFF); font-size: 1.2rem; line-height: 1; text-shadow: 0 0 12px currentColor; }
.ag-kpi-label { color: #D9E9FF; font-size: 0.775rem; font-weight: 650; line-height: 1.2; }
.ag-kpi-value { margin: 0.25rem 0 0.1rem; color: #F7FBFF; font-size: clamp(1.4rem, 2vw, 2rem); font-weight: 760; line-height: 1.1; }
.ag-kpi-trend { color: var(--kpi-accent, #00EBA0); font-size: 0.7rem; font-weight: 600; display: flex; align-items: center; gap: 0.2rem; }

.ag-panel {
    min-width: 0;
    height: 100%;
    overflow: hidden;
    border: 1px solid rgba(8, 123, 255, .5);
    border-radius: 14px;
    background: linear-gradient(145deg, rgba(3, 11, 24, .96), rgba(2, 13, 30, .98));
    box-shadow: inset 0 0 28px rgba(8, 123, 255, .08), 0 0 12px rgba(8, 123, 255, .08);
    padding: 0.75rem 0.875rem;
}
.ag-panel-title {
    display: flex;
    align-items: center;
    gap: 0.5rem;
    margin: 0 0 0.5rem;
    color: #F5F8FF;
    font-size: 0.975rem;
    line-height: 1.2;
    font-weight: 700;
}
.ag-panel-title .ag-title-icon { color: var(--ag-cyan); font-size: 1.05rem; text-shadow: 0 0 10px currentColor; }
.ag-panel-link { margin-left: auto; color: var(--ag-cyan); font-size: 0.75rem; font-weight: 600; text-decoration: none; }
.ag-panel-link:hover { text-decoration: underline; }

.ag-sidebar-brand {
    min-height: 68px;
    margin: -0.25rem -0.25rem 1rem;
    padding: 0.75rem 0.625rem;
    display: flex;
    align-items: center;
    gap: 0.625rem;
    border: 1px solid rgba(8, 123, 255, .34);
    border-radius: 12px;
    background: linear-gradient(135deg, rgba(8, 123, 255, .18), rgba(3, 11, 24, .95));
    box-shadow: inset 0 0 20px rgba(8, 123, 255, .1);
}
.ag-sidebar-brand svg { filter: drop-shadow(0 0 6px #087BFF); }
.ag-sidebar-brand-text { display: flex; flex-direction: column; }
.ag-sidebar-brand-title { font-weight: 700; font-size: 1.075rem; color: #F5F8FF; line-height: 1.2; }
.ag-sidebar-brand-subtitle { font-size: 0.7rem; color: #8FA7C4; line-height: 1.1; }

section[data-testid="stSidebar"] [data-testid="stRadio"] label {
    min-height: 38px;
    margin: 0.1rem 0;
    padding: 0.3rem 0.5rem;
    border-radius: 8px;
    color: #BED0E9;
    font-size: 0.875rem;
    transition: all 0.15s ease;
}
section[data-testid="stSidebar"] [data-testid="stRadio"] label > div:first-child { display: flex; }
section[data-testid="stSidebar"] [data-testid="stRadio"] label > div:last-child { width: 100%; }
section[data-testid="stSidebar"] [data-testid="stRadioOption"] > div > div:first-child { display: none !important; }
section[data-testid="stSidebar"] [data-testid="stRadioOption"] > div {
    width: 100%;
    min-height: 38px;
    padding: 0.325rem 0.55rem;
    border-radius: 8px;
    color: #BED0E9;
}
section[data-testid="stSidebar"] [data-testid="stRadioOption"][data-selected="true"] > div {
    border-left: 3px solid var(--ag-blue);
    background: linear-gradient(90deg, rgba(8, 123, 255, .4), rgba(8, 123, 255, .12));
    color: #F5F8FF;
    box-shadow: inset 0 0 16px rgba(8, 123, 255, .15);
}
section[data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
    background: rgba(8, 123, 255, .15);
    color: #F5F8FF;
}
section[data-testid="stSidebar"] [data-testid="stRadio"] > label:first-child { display: none; }
section[data-testid="stSidebar"] hr { margin: 0.75rem 0; border-color: rgba(8, 123, 255, .3); }

.ag-sidebar-status {
    margin-top: 0.75rem;
    padding: 0.625rem 0.75rem;
    border: 1px solid rgba(8, 123, 255, .48);
    border-radius: 10px;
    background: rgba(8, 123, 255, .12);
    color: #B7C9E2;
    font-size: 0.7rem;
    line-height: 1.5;
}
.ag-sidebar-status strong { color: var(--ag-green); font-size: 0.75rem; }
.ag-sidebar-status span { color: #8CA5C5; overflow-wrap: anywhere; }

div[data-testid="stDataFrame"], div[data-testid="stTable"] { max-width: 100%; overflow-x: auto; }

.stButton > button, .stDownloadButton > button {
    min-height: 2.1rem;
    padding: 0.25rem 0.75rem;
    border: 1px solid rgba(8, 123, 255, .55);
    border-radius: 9px;
    background: linear-gradient(135deg, rgba(7, 45, 93, .95), rgba(4, 26, 56, .96));
    color: #E9F5FF;
    font-size: 0.825rem;
    font-weight: 650;
    white-space: nowrap;
    box-shadow: 0 0 8px rgba(8, 123, 255, .12);
    transition: all 0.15s ease;
}
.stButton > button:hover { border-color: #00D5FF; color: #FFF; box-shadow: 0 0 16px rgba(0, 213, 255, .3); }
.stButton > button:active { transform: scale(0.98); }
.st-key-hdr_btn_refresh button {
    border: 1px solid rgba(8, 123, 255, .55) !important;
    background: linear-gradient(135deg, rgba(7, 45, 93, .95), rgba(4, 26, 56, .96)) !important;
    color: #E9F5FF !important;
}
.st-key-hdr_btn_add_external button {
    border: 1px solid rgba(0, 235, 160, .6) !important;
    background: linear-gradient(135deg, rgba(0, 180, 120, .35), rgba(0, 120, 80, .4)) !important;
    color: #F5F8FF !important;
    box-shadow: 0 0 12px rgba(0, 235, 160, .25) !important;
}
.st-key-hdr_btn_add_external button:hover {
    box-shadow: 0 0 20px rgba(0, 235, 160, .4) !important;
    border-color: #00EBA0 !important;
}

div[data-testid="stRadio"] > label, div[data-testid="stSelectbox"] label { color: #BCD1EC; font-size: 0.725rem; }
div[data-testid="stCaptionContainer"] { color: #91A9C9; }
div[data-testid="stAlert"] { padding: 0.5rem 0.75rem; }
div[data-testid="stAlertContainer"] {
    border: 1px solid rgba(255, 170, 0, .48);
    border-radius: 10px;
    background: linear-gradient(135deg, rgba(65, 43, 9, .92), rgba(20, 25, 39, .96));
    color: #FFE3A3;
}
div[data-testid="stAlertContainer"] p { color: #FFE3A3; }

.ag-monitor-row {
    display: grid;
    grid-template-columns: 3.5rem minmax(0, 1fr) auto;
    align-items: center;
    gap: 0.4rem;
    min-height: 26px;
    padding: 0.25rem 0;
    border-bottom: 1px solid rgba(80, 130, 190, .12);
    color: #DCEAFF;
    font-size: 0.775rem;
}
.ag-monitor-row:last-child { border-bottom: 0; }
.ag-monitor-time { color: #A9BED9; font-size: 0.7rem; white-space: nowrap; }
.ag-monitor-action { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ag-monitor-action strong { color: #EEF6FF; font-weight: 600; }
.ag-monitor-action code, .ag-audit-action code {
    color: #9DCAFF;
    background: transparent;
    font-size: 0.7rem;
    padding: 0.1rem 0.3rem;
    border-radius: 4px;
}

.ag-audit-row {
    display: grid;
    grid-template-columns: 3.25rem minmax(4.5rem, .9fr) minmax(4.5rem, 1fr) auto auto;
    align-items: center;
    gap: 0.375rem;
    min-height: 24px;
    padding: 0.25rem 0;
    border-bottom: 1px solid rgba(80, 130, 190, .12);
    color: #DCEAFF;
    font-size: 0.75rem;
}
.ag-audit-row:last-child { border-bottom: 0; }
.ag-audit-time { color: #A9BED9; font-size: 0.675rem; white-space: nowrap; }
.ag-audit-agent, .ag-audit-action { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ag-audit-reason { color: #8FA7C4; font-size: 0.675rem; max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ag-audit-row .ag-badge, .ag-monitor-row .ag-badge { padding: 0.1rem 0.375rem; font-size: 0.575rem; }

.ag-alert-row {
    display: grid;
    grid-template-columns: minmax(4.5rem, auto) minmax(0, 1fr) auto;
    align-items: start;
    gap: 0.425rem;
    padding: 0.35rem 0;
    border-bottom: 1px solid rgba(80, 130, 190, .12);
    color: #DCEAFF;
    font-size: 0.725rem;
    line-height: 1.3;
}
.ag-alert-row:last-child { border-bottom: 0; }
.ag-alert-decision { min-width: 0; }
.ag-alert-message { min-width: 0; overflow-wrap: anywhere; }
.ag-alert-message strong { color: #F5F8FF; font-weight: 650; }
.ag-alert-agent { color: #8FA7C4; font-size: 0.675rem; }

.ag-card {
    background: linear-gradient(145deg, rgba(5, 24, 50, .96), rgba(3, 16, 35, .97));
    border: 1px solid var(--ag-border);
    border-radius: 10px;
    padding: 0.875rem 1rem;
    margin-bottom: 0.625rem;
    overflow-wrap: anywhere;
}
.ag-card-title { margin: 0 0 0.425rem; color: #E8F3FF; font-size: 0.9rem; font-weight: 650; }
.ag-agent-card {
    background: var(--ag-surface);
    border: 1px solid var(--ag-border);
    border-radius: 10px;
    padding: 0.75rem 0.875rem;
    min-height: 130px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 0.4rem;
    margin-bottom: 0.75rem;
    overflow-wrap: anywhere;
    transition: all 0.2s ease;
}
.ag-agent-card:hover {
    border-color: var(--ag-blue);
    box-shadow: 0 0 20px rgba(8, 123, 255, .15);
}
.ag-agent-name { color: #F5F8FF; font-size: 1rem; font-weight: 700; overflow-wrap: anywhere; }
.ag-agent-meta { color: var(--ag-muted); font-size: 0.775rem; overflow-wrap: anywhere; }

.ag-dashboard-top-gap { height: 3.5rem; }
.ag-dashboard-lower-gap { height: 0.5rem; }

/* Agent ecosystem node styles for custom HTML/SVG rendering */
.ag-ecosystem-node {
    transition: all 0.2s ease;
}
.ag-ecosystem-node:hover {
    transform: scale(1.05);
    z-index: 10;
}

/* Responsive */
@media (max-width: 1100px) {
    section[data-testid="stSidebar"], section[data-testid="stSidebar"] > div:first-child {
        width: 190px !important;
        min-width: 190px !important;
    }
    .block-container { padding-left: 0.625rem; padding-right: 0.625rem; }
    .ag-audit-row { grid-template-columns: 3rem minmax(3.5rem, .8fr) minmax(3.5rem, 1fr) auto auto; }
}
@media (max-width: 860px) {
    .ag-header-bar { align-items: flex-start; flex-direction: column; }
    div.stHorizontalBlock:has(.st-key-hdr_btn_refresh) {
        display: grid !important;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        align-items: start;
        gap: 0.5rem;
    }
    div.stHorizontalBlock:has(.st-key-hdr_btn_refresh) > div.stColumn {
        align-self: start !important;
        flex: none !important;
        height: auto !important;
        min-width: 0 !important;
        width: auto !important;
    }
    div.stHorizontalBlock:has(.st-key-hdr_btn_refresh) > div.stColumn:first-child {
        grid-column: 1 / -1;
    }
    .st-key-hdr_btn_refresh { max-width: 2.5rem; }
    .st-key-hdr_btn_refresh button { width: 2.5rem !important; }
    div[data-testid="stHorizontalBlock"]:has(.st-key-dashboard_ecosystem_panel),
    div[data-testid="stHorizontalBlock"]:has(.st-key-dashboard_analytics_panel) {
        flex-direction: column !important;
    }
    div[data-testid="stHorizontalBlock"]:has(.ag-kpi-card) {
        flex-wrap: wrap !important;
    }
    div[data-testid="stHorizontalBlock"]:has(.ag-kpi-card) > div[data-testid="column"] {
        flex: 1 1 calc(50% - 0.4rem) !important;
        min-width: calc(50% - 0.4rem) !important;
    }
    .ag-kpi-card { min-height: 90px; }
    .ag-kpi-value { font-size: 1.2rem; }
    .ag-kpi-trend { font-size: 0.625rem; }
    .ag-audit-row { grid-template-columns: 2.75rem minmax(3rem, .75fr) minmax(3.5rem, 1fr) auto auto; }
    .ag-alert-row { grid-template-columns: minmax(4rem, auto) minmax(0, 1fr) auto; }
    .ag-status-strip { justify-content: flex-start; }
    .ag-dashboard-top-gap { height: 0.5rem; }
    .st-key-dashboard_ecosystem_panel,
    .st-key-dashboard_live_panel,
    .st-key-dashboard_delegation_panel,
    .st-key-dashboard_analytics_panel,
    .st-key-dashboard_audit_panel,
    .st-key-dashboard_alerts_panel { min-height: 0; }
}
</style>
"""

def decision_badge_html(decision: Optional[str], status: Optional[str] = None) -> str:
    """Return a clean HTML pill badge matching AgentGuard decision color semantics."""
    dec = (decision or "").upper().strip()
    st = (status or "").lower().strip()
    if dec == "ALLOW" or st in {"allowed", "active", "executed", "complete", "ok"}:
        cls = "ag-badge-green"
        label = dec or st.upper() or "ALLOW"
    elif dec == "BLOCK" or st in {"blocked", "revoked", "error"}:
        cls = "ag-badge-red"
        label = dec or st.upper() or "BLOCK"
    elif dec == "REQUIRE_APPROVAL" or st in {"approval_required", "require_approval"}:
        cls = "ag-badge-amber"
        label = "REQ. APP"
    else:
        cls = "ag-badge-blue"
        label = (dec or st or "INFO").upper()
    return f'<span class="ag-badge {cls}">{html.escape(label)}</span>'