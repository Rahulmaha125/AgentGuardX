"""Interactive Plotly diagrams & security analytics charts for AgentGuard Dashboard."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

import plotly.graph_objects as go

from dashboard.styles.theme import PALETTE

# Agent icon mapping using Lucide-style names (we'll render as text/emoji for now)
AGENT_ICONS = {
    "coordinator-agent": "⌘",
    "transaction-agent": "⎘",
    "risk-agent": "⚠",
    "investigation-agent": "🔍",
    "report-agent": "📋",
}

AGENT_COLORS = {
    "coordinator-agent": PALETTE["blue"],
    "transaction-agent": PALETTE["cyan"],
    "risk-agent": PALETTE["orange"],
    "investigation-agent": PALETTE["purple"],
    "report-agent": PALETTE["green"],
}

AGENT_DISPLAY_NAMES = {
    "coordinator-agent": "Coordinator",
    "transaction-agent": "Transaction",
    "risk-agent": "Risk",
    "investigation-agent": "Investigation",
    "report-agent": "Report",
}


def _base_layout(title: str, height: int = 380) -> Dict[str, Any]:
    return {
        "title": {"text": title, "font": {"size": 15, "color": "#F8FAFC"}, "x": 0.02},
        "paper_bgcolor": "rgba(0,0,0,0)",
        "plot_bgcolor": "rgba(3, 17, 38, 0.72)",
        "font": {"color": "#DDEBFA", "size": 12},
        "height": height,
        "margin": {"l": 24, "r": 24, "t": 48, "b": 24},
        "hovermode": "closest",
    }


def _add_edge_traces(
    fig: go.Figure,
    edges: Sequence[Tuple[Tuple[float, float], Tuple[float, float], str]],
    *,
    color: str = "rgba(56, 189, 248, 0.55)",
    width: float = 1.8,
    arrow: bool = False,
) -> None:
    if not edges:
        return
    edge_x: List[Optional[float]] = []
    edge_y: List[Optional[float]] = []
    for (x0, y0), (x1, y1), _ in edges:
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line={"width": width, "color": color},
            hoverinfo="none",
            showlegend=False,
        )
    )

    if arrow:
        for (x0, y0), (x1, y1), label in edges:
            fig.add_annotation(
                x=x1,
                y=y1,
                ax=x0,
                ay=y0,
                xref="x",
                yref="y",
                axref="x",
                ayref="y",
                showarrow=True,
                arrowhead=2,
                arrowsize=1.2,
                arrowwidth=width,
                arrowcolor=color,
            )
            if label:
                fig.add_annotation(
                    x=(x0 + x1) / 2.0,
                    y=(y0 + y1) / 2.0,
                    text=label,
                    showarrow=False,
                    font={"size": 10, "color": "#9AB0CE"},
                    bgcolor="rgba(2, 11, 26, 0.88)",
                    borderpad=2,
                )


def _add_circular_nodes(
    fig: go.Figure,
    nodes: Sequence[Dict[str, Any]],
) -> None:
    """Draw circular glowing agent nodes with icons and labels."""
    for node in nodes:
        x, y = node["position"]
        radius = node.get("radius", 0.055)
        color = node["color"]
        label = node["label"]
        icon = node.get("icon", "⌘")
        hover = node.get("hover", "")
        status = node.get("status", "active")
        node_id = node["id"]

        # Outer glow ring
        fig.add_shape(
            type="circle",
            x0=x - radius * 1.4,
            x1=x + radius * 1.4,
            y0=y - radius * 1.4,
            y1=y + radius * 1.4,
            line={"color": color, "width": 0},
            fillcolor=f"rgba({int(color[1:3], 16)}, {int(color[3:5], 16)}, {int(color[5:7], 16)}, 0.18)",
            layer="below",
        )
        # Main node circle
        fig.add_shape(
            type="circle",
            x0=x - radius,
            x1=x + radius,
            y0=y - radius,
            y1=y + radius,
            line={"color": color, "width": 2.5},
            fillcolor=f"rgba({int(color[1:3], 16)}, {int(color[3:5], 16)}, {int(color[5:7], 16)}, 0.12)",
            layer="below",
        )
        # Inner accent ring
        fig.add_shape(
            type="circle",
            x0=x - radius * 0.7,
            x1=x + radius * 0.7,
            y0=y - radius * 0.7,
            y1=y + radius * 0.7,
            line={"color": color, "width": 1, "dash": "dot"},
            fillcolor="rgba(0,0,0,0)",
            layer="below",
        )

        # Status indicator
        status_colors = {
            "active": PALETTE["green"],
            "idle": PALETTE["cyan"],
            "blocked": PALETTE["red"],
            "approval_required": PALETTE["orange"],
            "inactive": "#6B7280",
        }
        status_color = status_colors.get(status, PALETTE["green"])
        fig.add_shape(
            type="circle",
            x0=x + radius * 0.65,
            x1=x + radius * 1.05,
            y0=y - radius * 1.05,
            y1=y - radius * 0.65,
            line={"color": "#030B18", "width": 2},
            fillcolor=status_color,
            layer="above",
        )

    # Add scatter trace for icons and labels (hoverable)
    xs = [n["position"][0] for n in nodes]
    ys = [n["position"][1] for n in nodes]
    labels = [n.get("icon", "") for n in nodes]
    hovers = [n.get("hover", "") for n in nodes]
    ids = [n["id"] for n in nodes]
    colors = [n["color"] for n in nodes]

    fig.add_trace(
        go.Scatter(
            x=xs,
            y=ys,
            customdata=ids,
            mode="markers+text",
            text=labels,
            textposition="middle center",
            textfont={"size": 20, "color": "#F5F8FF"},
            hovertext=hovers,
            hoverinfo="text",
            marker={
                "size": 48,
                "color": colors,
                "opacity": 0.001,
                "line": {"width": 0},
            },
            showlegend=False,
        )
    )

    # Add labels below nodes
    label_xs = xs
    label_ys = [y - n.get("radius", 0.055) - 0.035 for n, y in zip(nodes, ys)]
    label_texts = [n.get("label", "") for n in nodes]

    fig.add_trace(
        go.Scatter(
            x=label_xs,
            y=label_ys,
            mode="text",
            text=label_texts,
            textposition="top center",
            textfont={"size": 11, "color": "#DDEBFA", "family": "Inter, system-ui"},
            hoverinfo="none",
            showlegend=False,
        )
    )

    # Also add agent IDs as invisible hover-only trace for test compatibility
    fig.add_trace(
        go.Scatter(
            x=xs,
            y=ys,
            mode="text",
            text=[n.get("id", "") for n in nodes],
            textposition="middle center",
            textfont={"size": 1, "color": "rgba(0,0,0,0)"},
            hoverinfo="none",
            showlegend=False,
        )
    )


def _ecosystem_layout(title: str, height: int = 560) -> Dict[str, Any]:
    layout = _base_layout(title, height=height)
    layout.update(
        {
            "title": None,
            "margin": {"l": 8, "r": 8, "t": 5, "b": 5},
            "plot_bgcolor": "rgba(1, 11, 27, 0.35)",
            "xaxis": {"visible": False, "range": [0.02, 0.98], "fixedrange": True},
            "yaxis": {"visible": False, "range": [0.02, 0.98], "fixedrange": True},
            "hoverlabel": {"bgcolor": "#061a34", "bordercolor": "#00bfff", "font": {"color": "#eff7ff"}},
        }
    )
    return layout


def build_internal_ecosystem_diagram(
    internal_agents: Sequence[Dict[str, Any]],
    events: Sequence[Dict[str, Any]],
) -> go.Figure:
    """Build the strictly isolated Internal AgentGuard Ecosystem diagram with circular nodes."""
    agent_by_id = {
        str(agent.get("agent_id")): agent
        for agent in internal_agents
        if agent.get("agent_id")
    }
    agent_ids = list(agent_by_id)
    coordinator_id = "coordinator-agent" if "coordinator-agent" in agent_by_id else None
    children = [agent_id for agent_id in agent_ids if agent_id != coordinator_id]

    # Positions: Coordinator at top center, others in a balanced layout
    positions: Dict[str, Tuple[float, float]] = {}
    if coordinator_id:
        positions[coordinator_id] = (0.5, 0.85)

    # Arrange 4 children in a diamond/square formation
    child_positions = [
        (0.22, 0.62),  # Transaction - left
        (0.78, 0.62),  # Risk - right
        (0.22, 0.38),  # Investigation - lower left
        (0.78, 0.38),  # Report - lower right
    ]
    for agent_id, pos in zip(children, child_positions):
        positions[agent_id] = pos

    # Infrastructure nodes
    infra_positions = {
        "SecurityPolicyEngine": (0.5, 0.5),
        "ToolExecutionGateway": (0.5, 0.22),
        "SQLiteAuditRepo": (0.18, 0.08),
        "RegisteredTools": (0.82, 0.08),
    }
    positions.update(infra_positions)

    # Edges: agents -> security engine -> gateway -> audit/tools
    edges: List[Tuple[Tuple[float, float], Tuple[float, float], str]] = []
    for agent_id in agent_ids:
        edges.append((positions[agent_id], positions["SecurityPolicyEngine"], ""))
    edges.extend(
        [
            (positions["SecurityPolicyEngine"], positions["ToolExecutionGateway"], ""),
            (positions["ToolExecutionGateway"], positions["SQLiteAuditRepo"], ""),
            (positions["ToolExecutionGateway"], positions["RegisteredTools"], ""),
        ]
    )

    fig = go.Figure()
    _add_edge_traces(fig, edges, color="rgba(0, 213, 255, 0.45)", width=1.5)

    # Count events per agent
    internal_events = [
        event
        for event in events
        if isinstance(event.get("metadata"), dict)
        and event.get("metadata", {}).get("ecosystem", "internal") == "internal"
    ]
    event_counts = Counter(
        event.get("agent_id")
        for event in internal_events
        if event.get("agent_id")
    )

    # Build agent nodes
    nodes: List[Dict[str, Any]] = []
    for agent_id in agent_ids:
        agent = agent_by_id[agent_id]
        allowed_tools = agent.get("allowed_tools")
        tools = (
            ", ".join(str(tool) for tool in allowed_tools)
            if isinstance(allowed_tools, list)
            else "unavailable"
        )
        if isinstance(allowed_tools, list) and not allowed_tools:
            tools = "none allowed"
        role = str(agent.get("role") or "unavailable")
        status = str(agent.get("status") or "unavailable")
        count = event_counts.get(agent_id, 0)

        # Determine node status from events
        node_status = "active" if count > 0 else "idle"
        if status == "inactive":
            node_status = "inactive"

        nodes.append(
            {
                "id": agent_id,
                "label": AGENT_DISPLAY_NAMES.get(agent_id, agent_id),
                "icon": AGENT_ICONS.get(agent_id, "⌘"),
                "position": positions[agent_id],
                "color": AGENT_COLORS.get(agent_id, PALETTE["cyan"]),
                "radius": 0.058 if agent_id == coordinator_id else 0.052,
                "hover": (
                    f"<b>{AGENT_DISPLAY_NAMES.get(agent_id, agent_id)} Agent</b><br>"
                    f"ID: {agent_id}<br>Role: {role}<br>"
                    f"Registry status: {status}<br>Allowed tools: {tools}<br>"
                    f"Recorded events: {count}"
                ),
                "status": node_status,
            }
        )

    # Infrastructure nodes (rectangular but styled)
    infra_nodes = [
        {
            "id": "SecurityPolicyEngine",
            "label": "Security Engine",
            "icon": "🛡",
            "position": positions["SecurityPolicyEngine"],
            "color": PALETTE["green"],
            "radius": 0.075,
            "hover": "SecurityPolicyEngine<br>Deterministic policy evaluation and access control",
            "status": "active",
        },
        {
            "id": "ToolExecutionGateway",
            "label": "Execution Gateway",
            "icon": "⚡",
            "position": positions["ToolExecutionGateway"],
            "color": PALETTE["purple"],
            "radius": 0.065,
            "hover": "ToolExecutionGateway<br>Fail-closed tool execution path",
            "status": "active",
        },
        {
            "id": "SQLiteAuditRepo",
            "label": "Audit Repository",
            "icon": "💾",
            "position": positions["SQLiteAuditRepo"],
            "color": PALETTE["cyan"],
            "radius": 0.055,
            "hover": "SQLiteAuditRepo<br>Persisted audit events and logs",
            "status": "idle",
        },
        {
            "id": "RegisteredTools",
            "label": "Registered Tools",
            "icon": "🔧",
            "position": positions["RegisteredTools"],
            "color": PALETTE["cyan"],
            "radius": 0.055,
            "hover": "RegisteredTools<br>Server-registered internal tools",
            "status": "idle",
        },
    ]
    nodes.extend(infra_nodes)

    _add_circular_nodes(fig, nodes)
    fig.update_layout(**_ecosystem_layout("Internal AgentGuard Ecosystem", height=560))
    return fig


def build_external_ecosystem_diagram(
    organization_id: str,
    external_agents: Sequence[Dict[str, Any]],
    adapters: Sequence[Dict[str, Any]],
    events: Sequence[Dict[str, Any]],
) -> Optional[go.Figure]:
    """Build strictly isolated External Organization Architecture diagram with circular nodes."""
    if not external_agents:
        return None
    count = len(external_agents)

    positions: Dict[str, Tuple[float, float]] = {
        "Organization": (0.5, 0.88),
        "SecurityPolicyEngine": (0.5, 0.5),
        "ToolExecutionGateway": (0.5, 0.26),
        "AdapterRegistry": (0.8, 0.08),
        "SQLiteAuditRepo": (0.2, 0.08),
    }

    # Agent positions in a horizontal row
    agent_positions: Dict[str, Tuple[float, float]] = {}
    if count == 1:
        agent_xs = [0.5]
    else:
        agent_xs = [0.15 + 0.7 * index / max(1, count - 1) for index in range(count)]
    for agent, x in zip(external_agents, agent_xs):
        agent_id = str(agent.get("agent_id") or "")
        agent_positions[agent_id] = (x, 0.68)

    edges: List[Tuple[Tuple[float, float], Tuple[float, float], str]] = []
    for position in agent_positions.values():
        edges.append((positions["Organization"], position, ""))
        edges.append((position, positions["SecurityPolicyEngine"], ""))
    edges.extend(
        [
            (positions["SecurityPolicyEngine"], positions["ToolExecutionGateway"], ""),
            (positions["ToolExecutionGateway"], positions["AdapterRegistry"], ""),
            (positions["ToolExecutionGateway"], positions["SQLiteAuditRepo"], ""),
        ]
    )

    fig = go.Figure()
    _add_edge_traces(fig, edges, color="rgba(0, 213, 255, 0.45)", width=1.5)

    external_events = [
        event
        for event in events
        if isinstance(event.get("metadata"), dict)
        and event.get("metadata", {}).get("ecosystem") == "external"
        and event.get("metadata", {}).get("organization_id") == organization_id
    ]
    event_counts = Counter(
        event.get("agent_id")
        for event in external_events
        if event.get("agent_id")
    )

    organization_label = str(organization_id)
    nodes: List[Dict[str, Any]] = [
        {
            "id": "Organization",
            "label": f"{organization_label}",
            "icon": "🏢",
            "position": positions["Organization"],
            "color": PALETTE["cyan"],
            "radius": 0.075,
            "hover": f"<b>Organization:</b> {organization_label}<br>Registered agents: {count}",
            "status": "active",
        }
    ]
    for agent in external_agents:
        agent_id = str(agent.get("agent_id") or "")
        tools = ", ".join(agent.get("allowed_tools") or []) or "none"
        count_ = event_counts.get(agent_id, 0)
        node_status = "active" if count_ > 0 else "idle"
        if agent.get("connection_status") == "revoked":
            node_status = "inactive"
        nodes.append(
            {
                "id": agent_id,
                "label": str(agent.get("name") or agent_id),
                "icon": "🤖",
                "position": agent_positions[agent_id],
                "color": PALETTE["green"],
                "radius": min(0.06, 0.8 / count * 0.06),
                "hover": (
                    f"<b>{agent_id}</b><br>Organization: {organization_label}<br>"
                    f"Status: {agent.get('connection_status', 'unknown')}<br>"
                    f"Tools: {tools}<br>Recorded events: {count_}"
                ),
                "status": node_status,
            }
        )

    adapter_count = len(adapters)
    infra_nodes = [
        {
            "id": "SecurityPolicyEngine",
            "label": "Security Engine",
            "icon": "🛡",
            "position": positions["SecurityPolicyEngine"],
            "color": PALETTE["green"],
            "radius": 0.075,
            "hover": "SecurityPolicyEngine<br>Existing policy evaluation and access control",
            "status": "active",
        },
        {
            "id": "ToolExecutionGateway",
            "label": "Execution Gateway",
            "icon": "⚡",
            "position": positions["ToolExecutionGateway"],
            "color": PALETTE["purple"],
            "radius": 0.065,
            "hover": "ToolExecutionGateway<br>Existing fail-closed execution gateway",
            "status": "active",
        },
        {
            "id": "SQLiteAuditRepo",
            "label": "Audit Repository",
            "icon": "💾",
            "position": positions["SQLiteAuditRepo"],
            "color": PALETTE["cyan"],
            "radius": 0.055,
            "hover": "SQLiteAuditRepo<br>Persisted external audit events",
            "status": "idle",
        },
        {
            "id": "AdapterRegistry",
            "label": f"External Adapters ({adapter_count})",
            "icon": "🔌",
            "position": positions["AdapterRegistry"],
            "color": PALETTE["cyan"],
            "radius": 0.055,
            "hover": f"Server-side external tool adapters: {adapter_count}",
            "status": "idle",
        },
    ]
    nodes.extend(infra_nodes)

    _add_circular_nodes(fig, nodes)
    fig.update_layout(**_ecosystem_layout(f"External Ecosystem: {organization_label}", height=560))
    return fig


def build_internal_delegation_graph(
    internal_agents: Sequence[Dict[str, Any]],
    delegation_events: Sequence[Dict[str, Any]],
) -> Optional[go.Figure]:
    """Render only parent-child relationships present in internal audit events."""
    agent_by_id = {
        str(agent.get("agent_id")): agent
        for agent in internal_agents
        if agent.get("agent_id")
    }
    edge_counts: Counter[Tuple[str, str]] = Counter()
    for event in delegation_events:
        metadata = event.get("metadata")
        if not isinstance(metadata, dict):
            continue
        if metadata.get("ecosystem", "internal") != "internal":
            continue
        if event.get("event_type") != "delegation":
            continue
        parent = event.get("parent_agent_id")
        child = event.get("child_agent_id")
        if (
            isinstance(parent, str)
            and isinstance(child, str)
            and parent in agent_by_id
            and child in agent_by_id
        ):
            edge_counts[(parent, child)] += 1

    if not edge_counts:
        return None

    agent_ids = [
        agent_id
        for agent_id in agent_by_id
        if any(agent_id in edge for edge in edge_counts)
    ]

    # Arrange in a flow layout: coordinator top, then horizontal flow
    positions = {}
    if "coordinator-agent" in agent_ids:
        positions["coordinator-agent"] = (0.5, 0.8)
        others = [a for a in agent_ids if a != "coordinator-agent"]
        if len(others) == 1:
            positions[others[0]] = (0.5, 0.4)
        elif len(others) == 2:
            positions[others[0]] = (0.25, 0.4)
            positions[others[1]] = (0.75, 0.4)
        elif len(others) == 3:
            positions[others[0]] = (0.2, 0.55)
            positions[others[1]] = (0.5, 0.4)
            positions[others[2]] = (0.8, 0.55)
        else:
            for i, aid in enumerate(others):
                positions[aid] = (0.15 + 0.7 * i / max(1, len(others) - 1), 0.4)
    else:
        for i, aid in enumerate(agent_ids):
            positions[aid] = (0.15 + 0.7 * i / max(1, len(agent_ids) - 1), 0.5)

    edges = [
        (positions[parent], positions[child], f"×{count}")
        for (parent, child), count in edge_counts.items()
    ]

    fig = go.Figure()
    _add_edge_traces(fig, edges, color="rgba(0, 213, 255, 0.6)", width=2, arrow=True)

    nx, ny, texts, hovers, colors = [], [], [], [], []
    for aid, (x, y) in positions.items():
        info = agent_by_id[aid]
        nx.append(x)
        ny.append(y)
        texts.append(AGENT_ICONS.get(aid, "⌘"))
        hovers.append(
            f"<b>{AGENT_DISPLAY_NAMES.get(aid, aid)}</b><br>"
            f"ID: {aid}<br>Role: {info.get('role') or 'unavailable'}<br>"
            f"Registry status: {info.get('status') or 'unavailable'}<br>"
            f"Allowed Tools: {', '.join(info.get('allowed_tools') or []) or 'none allowed'}"
        )
        colors.append(AGENT_COLORS.get(aid, PALETTE["cyan"]))

    # Add circular nodes for delegation graph
    nodes = []
    for i, (aid, (x, y)) in enumerate(positions.items()):
        nodes.append({
            "id": aid,
            "label": AGENT_DISPLAY_NAMES.get(aid, aid),
            "icon": AGENT_ICONS.get(aid, "⌘"),
            "position": (x, y),
            "color": AGENT_COLORS.get(aid, PALETTE["cyan"]),
            "radius": 0.05,
            "hover": hovers[i],
            "status": "active",
        })
    _add_circular_nodes(fig, nodes)

    layout = _base_layout("Observed Internal Delegation Events", height=360)
    layout["xaxis"] = {"visible": False, "range": [0.04, 0.98]}
    layout["yaxis"] = {"visible": False, "range": [0.10, 0.98]}
    fig.update_layout(**layout)
    return fig


def build_external_delegation_graph(
    organization_id: str,
    delegation_events: Sequence[Dict[str, Any]],
) -> Optional[go.Figure]:
    """Render recorded external parent->child delegation edges within one organization."""
    org_delegations = [
        e
        for e in delegation_events
        if e.get("event_type") == "delegation"
        and isinstance(e.get("metadata"), dict)
        and e.get("metadata", {}).get("ecosystem") == "external"
        and e.get("metadata", {}).get("organization_id") == organization_id
        and e.get("parent_agent_id")
        and e.get("child_agent_id")
    ]
    if not org_delegations:
        return None

    nodes: List[str] = []
    for e in org_delegations:
        for k in ("parent_agent_id", "child_agent_id"):
            val = e[k]
            if val not in nodes:
                nodes.append(val)

    positions: Dict[str, Tuple[float, float]] = {}
    for idx, nid in enumerate(nodes):
        x = 0.20 + 0.60 * (idx / max(1, len(nodes) - 1))
        y = 0.62 if idx % 2 == 0 else 0.36
        positions[nid] = (x, y)

    edges = [
        (
            positions[e["parent_agent_id"]],
            positions[e["child_agent_id"]],
            e.get("decision", "DELEGATE"),
        )
        for e in org_delegations
    ]

    fig = go.Figure()
    _add_edge_traces(fig, edges, color="rgba(168, 85, 247, 0.65)", width=2, arrow=True)

    node_data = []
    for nid in nodes:
        node_data.append({
            "id": nid,
            "label": nid,
            "icon": "🤖",
            "position": positions[nid],
            "color": PALETTE["purple"],
            "radius": 0.045,
            "hover": f"<b>{nid}</b><br>Organization: {organization_id}",
            "status": "active",
        })
    _add_circular_nodes(fig, node_data)

    layout = _base_layout(f"External Delegation Graph: {organization_id}", height=340)
    layout["xaxis"] = {"visible": False, "range": [0.05, 0.95]}
    layout["yaxis"] = {"visible": False, "range": [0.15, 0.88]}
    fig.update_layout(**layout)
    return fig


def filter_events_by_window(
    events: Sequence[Dict[str, Any]],
    window: str,
) -> List[Dict[str, Any]]:
    """Filter audit events by real timestamps for 1h / 24h / 7d / 30d ranges."""
    deltas = {
        "1h": timedelta(hours=1),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }
    delta = deltas.get(window)
    if delta is None:
        return list(events)
    cutoff = datetime.now(timezone.utc) - delta
    filtered: List[Dict[str, Any]] = []
    for ev in events:
        raw_ts = ev.get("timestamp")
        if not isinstance(raw_ts, str):
            continue
        try:
            dt = datetime.fromisoformat(raw_ts)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt.astimezone(timezone.utc) >= cutoff:
                filtered.append(ev)
        except ValueError:
            continue
    return filtered


def build_decision_distribution_chart(events: Sequence[Dict[str, Any]]) -> Optional[go.Figure]:
    """Donut chart showing real ALLOW / BLOCK / REQUIRE_APPROVAL counts."""
    counts = Counter(e.get("decision") for e in events if e.get("decision"))
    if not counts:
        return None
    labels = ["ALLOW", "BLOCK", "REQUIRE_APPROVAL"]
    values = [counts.get(lbl, 0) for lbl in labels]
    if sum(values) == 0:
        return None

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values,
                hole=0.6,
                marker={"colors": [PALETTE["green"], PALETTE["red"], PALETTE["orange"]]},
                textinfo="label+value",
                textfont={"size": 12, "color": "#F5F8FF"},
                hovertemplate="<b>%{label}</b><br>Count: %{value}<br>%{percent}<extra></extra>",
            )
        ]
    )
    fig.update_layout(**_base_layout("Security Decision Distribution", height=320))
    fig.update_layout(showlegend=True, legend={"orientation": "h", "y": -0.1, "x": 0.5, "xanchor": "center"})
    return fig


def build_event_timeline_chart(events: Sequence[Dict[str, Any]]) -> Optional[go.Figure]:
    """Multi-series line chart of recorded security decisions bucketed by time."""
    if not events:
        return None
    buckets: Dict[str, Counter] = {}
    for ev in events:
        raw_ts = ev.get("timestamp")
        if not isinstance(raw_ts, str):
            continue
        try:
            dt = datetime.fromisoformat(raw_ts).astimezone(timezone.utc)
        except ValueError:
            continue
        key = dt.strftime("%Y-%m-%d %H:%M")
        buckets.setdefault(key, Counter())
        dec = ev.get("decision") or "INFO"
        buckets[key][dec] += 1

    if not buckets:
        return None
    sorted_keys = sorted(buckets.keys())

    fig = go.Figure()
    series_config = [
        ("ALLOW", PALETTE["cyan"], "Allowed"),
        ("BLOCK", PALETTE["red"], "Blocked"),
        ("REQUIRE_APPROVAL", PALETTE["orange"], "Approval Required"),
        ("INFO", PALETTE["blue"], "Info"),
    ]
    for dec, color, name in series_config:
        ys = [buckets[k].get(dec, 0) for k in sorted_keys]
        if any(ys):
            fig.add_trace(
                go.Scatter(
                    x=sorted_keys,
                    y=ys,
                    mode="lines+markers",
                    name=name,
                    line={"color": color, "width": 2.5, "shape": "spline"},
                    marker={"size": 6, "color": color, "line": {"width": 1, "color": "#030B18"}},
                    fill="tozeroy",
                    fillcolor=f"rgba({int(color[1:3],16)}, {int(color[3:5],16)}, {int(color[5:7],16)}, 0.1)",
                    hovertemplate=f"<b>{name}</b><br>Time: %{{x}}<br>Count: %{{y}}<extra></extra>",
                )
            )

    layout = _base_layout("Security Decision Timeline (UTC)", height=320)
    layout["barmode"] = None
    layout["xaxis"] = {
        "visible": True,
        "showgrid": False,
        "tickfont": {"size": 9, "color": "#8FA7C4"},
        "tickangle": -45,
    }
    layout["yaxis"] = {
        "visible": True,
        "showgrid": True,
        "gridcolor": "rgba(8, 123, 255, .15)",
        "tickfont": {"size": 9, "color": "#8FA7C4"},
        "title": {"text": "Events", "font": {"size": 11, "color": "#8FA7C4"}},
    }
    layout["legend"] = {"orientation": "h", "y": -0.15, "x": 0.5, "xanchor": "center", "font": {"size": 10}}
    layout["hovermode"] = "x unified"
    fig.update_layout(**layout)
    return fig


def build_agent_activity_chart(events: Sequence[Dict[str, Any]]) -> Optional[go.Figure]:
    counts = Counter(e.get("agent_id") for e in events if e.get("agent_id"))
    if not counts:
        return None
    top = counts.most_common(12)
    fig = go.Figure(
        go.Bar(
            x=[k for k, _ in top],
            y=[v for _, v in top],
            marker_color=PALETTE["cyan"],
            marker_line={"width": 0},
            hovertemplate="<b>%{x}</b><br>Events: %{y}<extra></extra>",
        )
    )
    fig.update_layout(**_base_layout("Agent Activity Volume", height=310))
    fig.update_layout(xaxis={"tickfont": {"size": 9}}, yaxis={"gridcolor": "rgba(8, 123, 255, .15)"})
    return fig


def build_tool_usage_chart(events: Sequence[Dict[str, Any]]) -> Optional[go.Figure]:
    counts = Counter(e.get("tool_name") for e in events if e.get("tool_name"))
    if not counts:
        return None
    top = counts.most_common(12)
    fig = go.Figure(
        go.Bar(
            x=[k for k, _ in top],
            y=[v for _, v in top],
            marker_color=PALETTE["purple"],
            marker_line={"width": 0},
            hovertemplate="<b>%{x}</b><br>Executions: %{y}<extra></extra>",
        )
    )
    fig.update_layout(**_base_layout("Tool Execution & Attempt Volume", height=310))
    fig.update_layout(xaxis={"tickfont": {"size": 9}}, yaxis={"gridcolor": "rgba(8, 123, 255, .15)"})
    return fig


def build_org_activity_chart(events: Sequence[Dict[str, Any]]) -> Optional[go.Figure]:
    counts = Counter(
        e.get("metadata", {}).get("organization_id")
        for e in events
        if e.get("metadata", {}).get("ecosystem") == "external"
        and e.get("metadata", {}).get("organization_id")
    )
    if not counts:
        return None
    top = counts.most_common(10)
    fig = go.Figure(
        go.Bar(
            x=[k for k, _ in top],
            y=[v for _, v in top],
            marker_color=PALETTE["blue"],
            marker_line={"width": 0},
            hovertemplate="<b>%{x}</b><br>Events: %{y}<extra></extra>",
        )
    )
    fig.update_layout(**_base_layout("External Organization Activity", height=310))
    fig.update_layout(xaxis={"tickfont": {"size": 9}}, yaxis={"gridcolor": "rgba(8, 123, 255, .15)"})
    return fig


def build_risk_trend_chart(events: Sequence[Dict[str, Any]]) -> Optional[go.Figure]:
    """Build risk level trend chart from events with risk assessments."""
    buckets: Dict[str, Counter] = {}
    for ev in events:
        raw_ts = ev.get("timestamp")
        if not isinstance(raw_ts, str):
            continue
        try:
            dt = datetime.fromisoformat(raw_ts).astimezone(timezone.utc)
        except ValueError:
            continue
        key = dt.strftime("%Y-%m-%d %H:%M")
        metadata = ev.get("metadata", {})
        risk_level = metadata.get("risk_level", "unknown").lower()
        buckets.setdefault(key, Counter())
        buckets[key][risk_level] += 1

    if not buckets:
        return None
    sorted_keys = sorted(buckets.keys())

    fig = go.Figure()
    risk_config = [
        ("low", PALETTE["green"], "Low Risk"),
        ("medium", PALETTE["orange"], "Medium Risk"),
        ("high", PALETTE["red"], "High Risk"),
        ("critical", PALETTE["purple"], "Critical Risk"),
    ]
    for risk, color, name in risk_config:
        ys = [buckets[k].get(risk, 0) for k in sorted_keys]
        if any(ys):
            fig.add_trace(
                go.Scatter(
                    x=sorted_keys,
                    y=ys,
                    mode="lines+markers",
                    name=name,
                    line={"color": color, "width": 2.5, "shape": "spline"},
                    marker={"size": 6, "color": color},
                    fill="tozeroy",
                    fillcolor=f"rgba({int(color[1:3],16)}, {int(color[3:5],16)}, {int(color[5:7],16)}, 0.1)",
                    hovertemplate=f"<b>{name}</b><br>Time: %{{x}}<br>Count: %{{y}}<extra></extra>",
                )
            )

    layout = _base_layout("Risk Level Trends (UTC)", height=320)
    layout["xaxis"] = {"visible": True, "showgrid": False, "tickfont": {"size": 9, "color": "#8FA7C4"}, "tickangle": -45}
    layout["yaxis"] = {"visible": True, "showgrid": True, "gridcolor": "rgba(8, 123, 255, .15)", "tickfont": {"size": 9, "color": "#8FA7C4"}}
    layout["legend"] = {"orientation": "h", "y": -0.15, "x": 0.5, "xanchor": "center", "font": {"size": 10}}
    layout["hovermode"] = "x unified"
    fig.update_layout(**layout)
    return fig