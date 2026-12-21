import { useMemo, useState } from 'react';
import {
  Activity,
  Bot,
  Building2,
  FileText,
  Maximize2,
  Minimize2,
  RotateCcw,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { aggregateDelegationEdges } from '../../lib/analytics';
import { formatAgentLabel, formatUtcDateTime } from '../../lib/format';
import type { AgentRecord, AuditEvent, EcosystemMode, ExternalOrganizationSummary } from '../../types/api';
import { DecisionBadge, PanelNotice } from '../ui/Badges';

interface PositionedNode {
  agent: AgentRecord;
  x: number;
  y: number;
  radius: number;
  eventCount: number;
  hasComm: boolean;
  lastSeen: string | null;
}

const VIEW_W = 860;
const VIEW_H = 420;
const CENTER_X = VIEW_W / 2;
const CENTER_Y = VIEW_H / 2;

function pickIcon(agent: AgentRecord) {
  const id = agent.agent_id.toLowerCase();
  const role = (agent.role ?? '').toLowerCase();
  if (agent.ecosystem === 'external') return Building2;
  if (id.includes('coord') || role.includes('coord')) return Settings;
  if (id.includes('trans') || role.includes('trans')) return Activity;
  if (id.includes('risk') || role.includes('risk')) return ShieldCheck;
  if (id.includes('invest') || role.includes('sanction')) return Search;
  if (id.includes('report') || role.includes('report')) return FileText;
  return Bot;
}

function nodeColors(agent: AgentRecord, isExternal: boolean): { ring: string; fill: string; statusDot: string; statusText: string } {
  const st = (agent.connection_status ?? agent.status ?? 'unknown').toLowerCase();
  const dot =
    st === 'active'
      ? '#00eba0'
      : st === 'revoked' || st === 'inactive' || st === 'suspended'
        ? '#ff3b5c'
        : st === 'registered'
          ? '#ffaa00'
          : '#00d5ff';

  if (isExternal) {
    return {
      ring: st === 'revoked' ? '#ff3b5c' : '#a855f7',
      fill: st === 'revoked' ? 'rgba(255,59,92,0.16)' : 'rgba(139,92,246,0.18)',
      statusDot: dot,
      statusText: st.charAt(0).toUpperCase() + st.slice(1),
    };
  }
  return {
    ring: st === 'revoked' || st === 'inactive' ? '#ff3b5c' : '#2f8cff',
    fill: 'rgba(22,119,255,0.18)',
    statusDot: dot,
    statusText: st.charAt(0).toUpperCase() + st.slice(1),
  };
}

/**
 * Dynamic layout supporting 1–50+ agents without hardcoded agent lists.
 */
function layoutNodes(
  agents: AgentRecord[],
  events: AuditEvent[],
  edges: ReturnType<typeof aggregateDelegationEdges>,
): PositionedNode[] {
  const countMap = new Map<string, number>();
  const lastSeenMap = new Map<string, string>();
  for (const ev of events) {
    countMap.set(ev.agent_id, (countMap.get(ev.agent_id) ?? 0) + 1);
    const prev = lastSeenMap.get(ev.agent_id);
    if (!prev || Date.parse(ev.timestamp) > Date.parse(prev)) {
      lastSeenMap.set(ev.agent_id, ev.timestamp);
    }
    if (ev.child_agent_id) {
      countMap.set(ev.child_agent_id, (countMap.get(ev.child_agent_id) ?? 0) + 1);
    }
  }
  const commIds = new Set<string>();
  for (const e of edges) {
    commIds.add(e.source);
    commIds.add(e.target);
  }

  const n = agents.length;
  if (n === 0) return [];

  const radius = n <= 6 ? 30 : n <= 12 ? 23 : n <= 24 ? 17 : 12;

  // For <= 6 agents: balanced left/right wings around AgentGuard Core (matching mockup aesthetic)
  if (n <= 6) {
    const leftCount = Math.ceil(n / 2);
    const rightCount = n - leftCount;
    const out: PositionedNode[] = [];

    agents.forEach((agent, idx) => {
      let x = CENTER_X;
      let y = CENTER_Y;
      if (idx < leftCount) {
        const span = leftCount === 1 ? 0 : Math.min(250, (leftCount - 1) * 118);
        const y0 = CENTER_Y - span / 2;
        const step = leftCount === 1 ? 0 : span / (leftCount - 1);
        y = y0 + idx * step;
        // Gentle arc outward
        const arc = leftCount >= 3 && idx === Math.floor(leftCount / 2) ? -42 : 0;
        x = 185 + arc;
      } else {
        const rIdx = idx - leftCount;
        const span = rightCount === 1 ? 0 : Math.min(210, (rightCount - 1) * 124);
        const y0 = CENTER_Y - span / 2;
        const step = rightCount === 1 ? 0 : span / (rightCount - 1);
        y = y0 + rIdx * step;
        x = VIEW_W - 185;
      }
      out.push({
        agent,
        x,
        y,
        radius,
        eventCount: countMap.get(agent.agent_id) ?? 0,
        hasComm: commIds.has(agent.agent_id),
        lastSeen: lastSeenMap.get(agent.agent_id) ?? null,
      });
    });
    return out;
  }

  // For 7–50+ agents: multi-ring elliptical distribution
  const ringCapacities = [12, 20, 28, 36];
  let remaining = n;
  let offset = 0;
  const out: PositionedNode[] = [];
  let ringIdx = 0;

  while (remaining > 0) {
    const cap = ringCapacities[ringIdx] ?? 40;
    const take = Math.min(remaining, cap);
    const rx = 215 + ringIdx * 82;
    const ry = 122 + ringIdx * 46;
    for (let i = 0; i < take; i++) {
      const angle = (2 * Math.PI * i) / take - Math.PI / 2 + ringIdx * 0.25;
      const agent = agents[offset + i];
      out.push({
        agent,
        x: CENTER_X + rx * Math.cos(angle),
        y: CENTER_Y + ry * Math.sin(angle),
        radius,
        eventCount: countMap.get(agent.agent_id) ?? 0,
        hasComm: commIds.has(agent.agent_id),
        lastSeen: lastSeenMap.get(agent.agent_id) ?? null,
      });
    }
    offset += take;
    remaining -= take;
    ringIdx += 1;
  }

  return out;
}

export function AgentEcosystemGraph({
  ecosystem,
  onChangeEcosystem,
  organizations,
  selectedOrgId,
  onSelectOrg,
  agents,
  events,
  loading,
  errorMessage,
  authRequired,
  onGoSettings,
}: {
  ecosystem: EcosystemMode;
  onChangeEcosystem: (mode: EcosystemMode) => void;
  organizations: ExternalOrganizationSummary[];
  selectedOrgId: string;
  onSelectOrg: (orgId: string) => void;
  agents: AgentRecord[];
  events: AuditEvent[];
  loading: boolean;
  errorMessage?: string | null;
  authRequired?: boolean;
  onGoSettings?: () => void;
}) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);
  const [zoom, setZoom] = useState(1);

  const isExternal = ecosystem === 'external';
  const edges = useMemo(() => aggregateDelegationEdges(events), [events]);
  const nodes = useMemo(() => layoutNodes(agents, events, edges), [agents, events, edges]);
  const nodeMap = useMemo(() => new Map(nodes.map((n) => [n.agent.agent_id, n])), [nodes]);
  const selectedNode = selectedId ? nodeMap.get(selectedId) ?? null : null;

  const validEdges = useMemo(
    () => edges.filter((e) => nodeMap.has(e.source) && nodeMap.has(e.target)),
    [edges, nodeMap],
  );

  const renderGraphSvg = (large: boolean) => {
    const scale = zoom;
    const vbW = VIEW_W / scale;
    const vbH = VIEW_H / scale;
    const vbX = (VIEW_W - vbW) / 2;
    const vbY = (VIEW_H - vbH) / 2;
    const compactLabels = agents.length > 14;

    return (
      <div
        className={`relative w-full overflow-hidden rounded-xl border ${
          isExternal
            ? 'ag-grid-bg-external border-[#a855f7]/25'
            : 'ag-grid-bg border-[#1982ff]/22'
        } ${large ? 'h-[68vh]' : 'h-[310px] sm:h-[340px]'}`}
      >
        <svg
          viewBox={`${vbX} ${vbY} ${vbW} ${vbH}`}
          className="h-full w-full"
          role="img"
          aria-label={
            isExternal
              ? `External Agent Ecosystem Graph for ${selectedOrgId || 'unselected organization'}`
              : 'Internal Agent Ecosystem Graph'
          }
        >
          <defs>
            <linearGradient id="ag-core-grad-int" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#00d5ff" stopOpacity="0.95" />
              <stop offset="55%" stopColor="#1677ff" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#0b3b8c" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="ag-core-grad-ext" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#c084fc" stopOpacity="0.95" />
              <stop offset="55%" stopColor="#7c3aed" stopOpacity="0.92" />
              <stop offset="100%" stopColor="#4c1d95" stopOpacity="0.95" />
            </linearGradient>
            <marker id="ag-arrow-allow" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#00eba0" />
            </marker>
            <marker id="ag-arrow-block" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#ff3b5c" />
            </marker>
            <marker id="ag-arrow-approval" markerWidth="7" markerHeight="7" refX="6" refY="3.5" orient="auto">
              <path d="M0,0 L7,3.5 L0,7 Z" fill="#ffaa00" />
            </marker>
          </defs>

          {/* Subtle connection lines from registered agents to AgentGuard Core */}
          {nodes.map((n) => {
            const color = isExternal
              ? n.hasComm
                ? 'rgba(192, 132, 252, 0.55)'
                : 'rgba(168, 85, 247, 0.28)'
              : n.eventCount > 0
                ? 'rgba(0, 235, 160, 0.45)'
                : 'rgba(90, 155, 235, 0.26)';
            return (
              <line
                key={`core-${n.agent.agent_id}`}
                x1={n.x}
                y1={n.y}
                x2={CENTER_X}
                y2={CENTER_Y}
                stroke={color}
                strokeWidth={n.eventCount > 0 ? 1.8 : 1.2}
                strokeDasharray={n.eventCount > 0 ? undefined : '4 5'}
              />
            );
          })}

          {/* Verified Delegation / Communication Edges strictly from backend audit_events */}
          {validEdges.map((edge) => {
            const s = nodeMap.get(edge.source)!;
            const t = nodeMap.get(edge.target)!;
            const dx = t.x - s.x;
            const dy = t.y - s.y;
            const dist = Math.hypot(dx, dy) || 1;
            const ux = dx / dist;
            const uy = dy / dist;
            const x1 = s.x + ux * (s.radius + 4);
            const y1 = s.y + uy * (s.radius + 4);
            const x2 = t.x - ux * (t.radius + 8);
            const y2 = t.y - uy * (t.radius + 8);
            const stroke =
              edge.dominantDecision === 'BLOCK'
                ? '#ff3b5c'
                : edge.dominantDecision === 'REQUIRE_APPROVAL'
                  ? '#ffaa00'
                  : '#00eba0';
            const marker =
              edge.dominantDecision === 'BLOCK'
                ? 'url(#ag-arrow-block)'
                : edge.dominantDecision === 'REQUIRE_APPROVAL'
                  ? 'url(#ag-arrow-approval)'
                  : 'url(#ag-arrow-allow)';
            // Slight curve so edge doesn't hide behind core shield
            const mx = (x1 + x2) / 2 + (y1 - y2) * 0.14;
            const my = (y1 + y2) / 2 + (x2 - x1) * 0.14;
            return (
              <g key={`edge-${edge.source}-${edge.target}`}>
                <path
                  d={`M ${x1} ${y1} Q ${mx} ${my} ${x2} ${y2}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={2}
                  strokeOpacity={0.78}
                  markerEnd={marker}
                />
                <title>
                  {edge.source} → {edge.target} ({edge.count} delegation event{edge.count === 1 ? '' : 's'}, {edge.dominantDecision})
                </title>
              </g>
            );
          })}

          {/* Central AgentGuard Core Shield */}
          <g
            transform={`translate(${CENTER_X}, ${CENTER_Y})`}
            className={isExternal ? 'ag-core-glow-external' : 'ag-core-glow'}
          >
            <circle
              r="72"
              fill={isExternal ? 'rgba(168, 85, 247, 0.08)' : 'rgba(0, 213, 255, 0.08)'}
              stroke={isExternal ? 'rgba(192, 132, 252, 0.25)' : 'rgba(0, 213, 255, 0.25)'}
              strokeDasharray="3 5"
            />
            <path
              d="M0 -62 L52 -42 L52 6 C52 38 28 56 0 68 C-28 56 -52 38 -52 6 L-52 -42 Z"
              fill={isExternal ? 'url(#ag-core-grad-ext)' : 'url(#ag-core-grad-int)'}
              stroke={isExternal ? '#e9d5ff' : '#a5f3fc'}
              strokeWidth="2"
            />
            <path
              d="M0 -44 L36 -30 L36 4 C36 27 19 40 0 49 C-19 40 -36 27 -36 4 L-36 -30 Z"
              fill="rgba(3, 14, 30, 0.62)"
              stroke={isExternal ? 'rgba(216,180,254,0.45)' : 'rgba(0,213,255,0.45)'}
              strokeWidth="1.2"
            />
            <foreignObject x="-12" y="-33" width="24" height="24">
              <div className="flex h-full w-full items-center justify-center text-white">
                <Shield className="h-5 w-5" />
              </div>
            </foreignObject>
            <text y="6" textAnchor="middle" fill="#f8fbff" fontSize="11.5" fontWeight="700">
              AgentGuard
            </text>
            <text y="21" textAnchor="middle" fill={isExternal ? '#e9d5ff' : '#7ce8ff'} fontSize="10.5" fontWeight="600">
              Core
            </text>
            <title>AgentGuard Core — SecurityPolicyEngine & ToolExecutionGateway</title>
          </g>

          {/* Dynamic Agent Nodes */}
          {nodes.map((n) => {
            const Icon = pickIcon(n.agent);
            const colors = nodeColors(n.agent, isExternal);
            const isSelected = selectedId === n.agent.agent_id;
            const label = formatAgentLabel(n.agent.agent_id, n.agent.name);
            const placeLabelRight = agents.length <= 6 && n.x >= CENTER_X;
            const placeLabelLeft = agents.length <= 6 && n.x < CENTER_X;

            return (
              <g
                key={n.agent.agent_id}
                transform={`translate(${n.x}, ${n.y})`}
                onClick={() => setSelectedId(isSelected ? null : n.agent.agent_id)}
                className="cursor-pointer"
                role="button"
                tabIndex={0}
                aria-label={`Agent ${n.agent.agent_id} (${colors.statusText})`}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedId(isSelected ? null : n.agent.agent_id);
                  }
                }}
              >
                {/* Outer glow ring */}
                <circle
                  r={n.radius + (isSelected ? 9 : 5)}
                  fill={isSelected ? `${colors.ring}30` : 'transparent'}
                  stroke={colors.ring}
                  strokeWidth={isSelected ? 2 : 1}
                  strokeOpacity={isSelected ? 0.9 : 0.35}
                />
                {/* Main node circle */}
                <circle
                  r={n.radius}
                  fill={colors.fill}
                  stroke={colors.ring}
                  strokeWidth={2}
                />
                {/* Inner dark circle */}
                <circle
                  r={n.radius - 5}
                  fill="#061428"
                />
                {/* Lucide icon */}
                <foreignObject
                  x={-n.radius * 0.45}
                  y={-n.radius * 0.45}
                  width={n.radius * 0.9}
                  height={n.radius * 0.9}
                >
                  <div className="flex h-full w-full items-center justify-center">
                    <Icon
                      style={{ color: isExternal ? '#d8b4fe' : '#a8d5ff' }}
                      className={n.radius >= 22 ? 'h-5 w-5' : 'h-3 w-3'}
                    />
                  </div>
                </foreignObject>
                {/* Status dot */}
                <circle
                  cx={n.radius * 0.68}
                  cy={n.radius * 0.68}
                  r={n.radius >= 22 ? 5.5 : 3.5}
                  fill={colors.statusDot}
                  stroke="#041022"
                  strokeWidth="1.5"
                />

                {/* Label */}
                {!compactLabels && (
                  <g
                    transform={
                      placeLabelRight
                        ? `translate(${n.radius + 10}, -2)`
                        : placeLabelLeft
                          ? `translate(${-n.radius - 10}, -2)`
                          : `translate(0, ${n.radius + 14})`
                    }
                  >
                    <text
                      textAnchor={placeLabelRight ? 'start' : placeLabelLeft ? 'end' : 'middle'}
                      fill="#f3f7ff"
                      fontSize={agents.length <= 6 ? '12.5' : '9.5'}
                      fontWeight="650"
                    >
                      {label.length > 18 ? `${label.slice(0, 17)}…` : label}
                    </text>
                    <text
                      y={14}
                      textAnchor={placeLabelRight ? 'start' : placeLabelLeft ? 'end' : 'middle'}
                      fill={colors.statusDot}
                      fontSize={agents.length <= 6 ? '10.5' : '8.5'}
                      fontWeight="500"
                    >
                      ({colors.statusText})
                    </text>
                  </g>
                )}

                <title>
                  {`${n.agent.name || n.agent.agent_id} (${n.agent.agent_id})\nStatus: ${colors.statusText}\nEvents: ${n.eventCount}\n${n.hasComm ? 'Verified delegation activity' : 'Registered (no recorded communication edges)'}`}
                </title>
              </g>
            );
          })}
        </svg>

        {/* Zoom Controls */}
        <div className="absolute right-2.5 top-2.5 flex items-center gap-1 rounded-lg border border-white/12 bg-[#041022]/85 p-1 backdrop-blur-xs">
          <button
            type="button"
            onClick={() => setZoom((z) => Math.max(0.6, Number((z - 0.15).toFixed(2))))}
            aria-label="Zoom out graph"
            className="rounded p-1 text-[#9fb7d6] hover:bg-white/10 hover:text-white"
          >
            <ZoomOut className="h-3.5 w-3.5" />
          </button>
          <span className="px-1 font-mono text-[10px] text-[#8ca5c7]">{Math.round(zoom * 100)}%</span>
          <button
            type="button"
            onClick={() => setZoom((z) => Math.min(2.2, Number((z + 0.15).toFixed(2))))}
            aria-label="Zoom in graph"
            className="rounded p-1 text-[#9fb7d6] hover:bg-white/10 hover:text-white"
          >
            <ZoomIn className="h-3.5 w-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setZoom(1)}
            aria-label="Reset graph zoom"
            className="rounded p-1 text-[#9fb7d6] hover:bg-white/10 hover:text-white"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>
        </div>

        {/* Selected Node Inspector */}
        {selectedNode && (
          <div className="absolute bottom-2.5 left-2.5 z-10 w-[260px] max-w-[calc(100%-20px)] rounded-xl border border-[#00d5ff]/35 bg-[#051428]/96 p-3 text-[11px] shadow-2xl backdrop-blur-md">
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate font-bold text-white">
                  {selectedNode.agent.name || selectedNode.agent.agent_id}
                </div>
                <div className="truncate font-mono text-[10px] text-[#7ca4d4]">{selectedNode.agent.agent_id}</div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedId(null)}
                aria-label="Close agent inspector"
                className="rounded p-0.5 text-[#8ca5c7] hover:bg-white/10 hover:text-white"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="mt-2 space-y-1 text-[#c4d6ef]">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[#7c99be]">Status:</span>
                <DecisionBadge
                  compact
                  status={selectedNode.agent.connection_status ?? selectedNode.agent.status}
                />
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#7c99be]">Ecosystem:</span>
                <span className={isExternal ? 'text-[#d8b4fe]' : 'text-[#67e8f9]'}>
                  {isExternal ? `external:${selectedNode.agent.organization_id || selectedOrgId}` : 'internal'}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#7c99be]">Role:</span>
                <span className="truncate">{selectedNode.agent.role || 'Unavailable'}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#7c99be]">Framework:</span>
                <span className="text-[#6f89ab]">Unavailable</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#7c99be]">Events:</span>
                <span className="tabular-nums font-semibold">{selectedNode.eventCount}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-[#7c99be]">Last Seen:</span>
                <span className="truncate">{selectedNode.lastSeen ? formatUtcDateTime(selectedNode.lastSeen) : 'No events'}</span>
              </div>
              <div>
                <span className="text-[#7c99be]">Allowed Tools:</span>
                <div className="mt-1 flex flex-wrap gap-1">
                  {(selectedNode.agent.allowed_tools ?? []).length > 0 ? (
                    (selectedNode.agent.allowed_tools ?? []).map((t) => (
                      <span key={t} className="rounded bg-[#1677ff]/20 px-1.5 py-0.5 font-mono text-[9.5px] text-[#9ad0ff]">
                        {t}
                      </span>
                    ))
                  ) : (
                    <span className="text-[#6f89ab]">None allowed</span>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  };

  const body = () => {
    if (authRequired) {
      return (
        <PanelNotice
          kind="auth"
          title="External Ecosystem Authentication Required"
          message="External organizations and agents require X-AgentGuard-Admin-Key. Internal agents are never mixed into this view."
          action={
            onGoSettings && (
              <button
                type="button"
                onClick={onGoSettings}
                className="rounded-lg border border-[#ffaa00]/50 bg-[#ffaa00]/18 px-3 py-1.5 text-xs font-semibold text-[#ffe3a3] hover:bg-[#ffaa00]/28"
              >
                Configure Session Key
              </button>
            )
          }
        />
      );
    }
    if (errorMessage) {
      return <PanelNotice kind="error" title="Ecosystem Data Unavailable" message={errorMessage} />;
    }
    if (loading && agents.length === 0) {
      return <PanelNotice kind="loading" title="Loading agent registry…" />;
    }
    if (isExternal && organizations.length === 0) {
      return (
        <PanelNotice
          kind="empty"
          title="No External Organizations Registered"
          message="No active external organizations exist in the backend registry."
        />
      );
    }
    if (agents.length === 0) {
      return (
        <PanelNotice
          kind="empty"
          title={isExternal ? 'No Agents Registered for Selected Organization' : 'No Internal Agents Registered'}
          message={
            isExternal
              ? `Organization '${selectedOrgId}' has no registered agents.`
              : 'The backend returned an empty internal agent registry.'
          }
        />
      );
    }
    return renderGraphSvg(fullscreen);
  };

  return (
    <>
      <section className="ag-panel flex flex-col p-4" data-testid="ecosystem-graph-panel">
        {/* Header */}
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-2">
            <Activity className={`h-4.5 w-4.5 ${isExternal ? 'text-[#c084fc]' : 'text-[#00d5ff]'}`} />
            <h2 className="text-[15px] font-bold text-white">Agent Ecosystem Graph</h2>
            <span className="rounded-full border border-[#00d5ff]/35 bg-[#00d5ff]/12 px-2 py-0.5 text-[10px] font-semibold text-[#70e6ff]">
              Persisted · Polling
            </span>
          </div>

          <div className="ml-auto flex flex-wrap items-center gap-2">
            {isExternal && organizations.length > 0 && (
              <select
                aria-label="Select external organization"
                value={selectedOrgId}
                onChange={(e) => {
                  setSelectedId(null);
                  onSelectOrg(e.target.value);
                }}
                className="rounded-lg border border-[#a855f7]/45 bg-[#120b28] px-2.5 py-1 text-xs font-medium text-[#e9d5ff] focus:border-[#c084fc] focus:outline-none"
              >
                {organizations.map((org) => (
                  <option key={org.organization_id} value={org.organization_id}>
                    {org.name} ({org.organization_id})
                  </option>
                ))}
              </select>
            )}

            {/* Internal / External Segmented Toggle */}
            <div className="inline-flex rounded-lg border border-white/12 bg-[#041022] p-0.5">
              <button
                type="button"
                data-testid="ecosystem-toggle-internal"
                onClick={() => {
                  setSelectedId(null);
                  onChangeEcosystem('internal');
                }}
                aria-pressed={!isExternal}
                className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
                  !isExternal
                    ? 'bg-[#1677ff] text-white shadow-[0_0_12px_rgba(22,119,255,0.45)]'
                    : 'text-[#8ca5c7] hover:text-white'
                }`}
              >
                Internal
              </button>
              <button
                type="button"
                data-testid="ecosystem-toggle-external"
                onClick={() => {
                  setSelectedId(null);
                  onChangeEcosystem('external');
                }}
                aria-pressed={isExternal}
                className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
                  isExternal
                    ? 'bg-[#7c3aed] text-white shadow-[0_0_12px_rgba(168,85,247,0.45)]'
                    : 'text-[#8ca5c7] hover:text-white'
                }`}
              >
                External
              </button>
            </div>

            <button
              type="button"
              onClick={() => setFullscreen(true)}
              aria-label="Expand ecosystem graph"
              title="Fullscreen view"
              className="rounded-lg border border-white/12 bg-[#071832] p-1.5 text-[#9fb7d6] hover:border-[#00d5ff]/50 hover:text-white"
            >
              <Maximize2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* Graph */}
        {!fullscreen && body()}

        {/* Legend */}
        <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[#8ca5c7]">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#00eba0]" /> Allowed
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#ffaa00]" /> Approval Required
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2 w-2 rounded-full bg-[#ff3b5c]" /> Blocked
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="inline-block h-0.5 w-4 border-t border-dashed border-[#6b93c9]" /> Registered (no edge)
            </span>
          </div>
          <div className="text-[10px] text-[#6f89ab] tabular-nums">
            {agents.length} registered · {validEdges.length} verified edge{validEdges.length === 1 ? '' : 's'}
          </div>
        </div>
      </section>

      {/* Fullscreen Modal */}
      {fullscreen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#020812]/90 p-4 backdrop-blur-md">
          <div className="ag-panel flex w-full max-w-7xl flex-col p-4">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Activity className="h-4.5 w-4.5 text-[#00d5ff]" />
                <h2 className="text-base font-bold text-white">
                  Agent Ecosystem Graph — {isExternal ? `External (${selectedOrgId || 'No Org'})` : 'Internal'}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setFullscreen(false)}
                aria-label="Exit fullscreen graph"
                className="inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-[#0a1d39] px-3 py-1.5 text-xs font-medium text-white hover:border-[#00d5ff]"
              >
                <Minimize2 className="h-3.5 w-3.5" /> Close
              </button>
            </div>
            {body()}
          </div>
        </div>
      )}
    </>
  );
}
