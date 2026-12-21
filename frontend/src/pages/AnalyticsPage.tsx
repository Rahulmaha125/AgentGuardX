import { useMemo } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { PanelNotice } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import {
  buildAgentActivity,
  buildDecisionDistribution,
  buildEventTypeBreakdown,
  buildRiskDistribution,
  buildTimelineBuckets,
  filterEventsByWindow,
} from '../lib/analytics';
import type { TimeWindow } from '../types/api';

const WINDOWS: Array<{ id: TimeWindow; label: string }> = [
  { id: '1h', label: '1h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
  { id: 'all', label: 'All' },
];

export function AnalyticsPage() {
  const { ecosystem, scopedEvents, timeWindow, setTimeWindow, scopeData, setActivePage } = useDashboard();
  const authError = scopeData.audit?.kind === 'auth';

  const filtered = useMemo(() => filterEventsByWindow(scopedEvents, timeWindow), [scopedEvents, timeWindow]);
  const buckets = useMemo(() => buildTimelineBuckets(filtered, timeWindow), [filtered, timeWindow]);
  const decisionDist = useMemo(() => buildDecisionDistribution(filtered), [filtered]);
  const riskDist = useMemo(() => buildRiskDistribution(filtered), [filtered]);
  const agentActivity = useMemo(() => buildAgentActivity(filtered), [filtered]);
  const eventTypes = useMemo(() => buildEventTypeBreakdown(filtered), [filtered]);

  const allow = filtered.filter((e) => e.decision === 'ALLOW').length;
  const block = filtered.filter((e) => e.decision === 'BLOCK').length;
  const approval = filtered.filter((e) => e.decision === 'REQUIRE_APPROVAL').length;
  const decisionTotal = allow + block + approval;
  const uniqueAgents = new Set(filtered.map((e) => e.agent_id)).size;
  const uniqueTools = new Set(filtered.map((e) => e.tool_name).filter(Boolean)).size;

  const tooltipStyle = {
    background: '#06152c',
    border: '1px solid rgba(0,213,255,0.35)',
    borderRadius: 8,
    fontSize: 12,
  };

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Security Analytics"
        subtitle="Client-side aggregations computed strictly from persisted SQLite audit events fetched in batches ≤500."
        extra={
          <div className="inline-flex rounded-lg border border-white/12 bg-[#041022] p-0.5">
            {WINDOWS.map((w) => (
              <button
                key={w.id}
                type="button"
                onClick={() => setTimeWindow(w.id)}
                aria-pressed={timeWindow === w.id}
                className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
                  timeWindow === w.id ? 'bg-[#1677ff] text-white' : 'text-[#8ca5c7] hover:text-white'
                }`}
              >
                {w.label}
              </button>
            ))}
          </div>
        }
      />

      {authError ? (
        <PanelNotice
          kind="auth"
          title="Session Key Required"
          message={`Provide ${ecosystem === 'internal' ? 'a Demo or Admin Key' : 'an Admin Key'} in Settings to run analytics over audit data.`}
          action={
            <button
              type="button"
              onClick={() => setActivePage('settings')}
              className="rounded-lg border border-[#ffaa00]/50 bg-[#ffaa00]/18 px-3 py-1.5 text-xs font-semibold text-[#ffe3a3]"
            >
              Open Settings
            </button>
          }
        />
      ) : (
        <>
          {/* Summary Stats */}
          <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
            {[
              { label: 'Window Events', val: filtered.length.toLocaleString(), color: 'text-white' },
              { label: 'Unique Agents', val: uniqueAgents, color: 'text-[#70e6ff]' },
              { label: 'Unique Tools', val: uniqueTools, color: 'text-[#c4b5fd]' },
              { label: 'ALLOW Share', val: decisionTotal ? `${((allow / decisionTotal) * 100).toFixed(1)}%` : 'Unavailable', color: 'text-[#4ef7bf]' },
              { label: 'BLOCK Share', val: decisionTotal ? `${((block / decisionTotal) * 100).toFixed(1)}%` : 'Unavailable', color: 'text-[#ff7c94]' },
              { label: 'APPROVAL Share', val: decisionTotal ? `${((approval / decisionTotal) * 100).toFixed(1)}%` : 'Unavailable', color: 'text-[#ffd075]' },
            ].map((item) => (
              <div key={item.label} className="ag-panel px-4 py-3">
                <div className="text-[10px] uppercase tracking-wider text-[#7ca4d4]">{item.label}</div>
                <div className={`mt-1 text-lg font-bold tabular-nums ${item.color}`}>{item.val}</div>
              </div>
            ))}
          </div>

          {filtered.length === 0 ? (
            <PanelNotice
              kind="empty"
              title={`No Events Found in '${timeWindow}' Window`}
              message={`Total loaded events in scope: ${scopedEvents.length}. Try selecting '7d', '30d', or 'All' if historical records fall outside the selected range.`}
            />
          ) : (
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* 1. Security Events Trend */}
              <section className="ag-panel p-4">
                <h3 className="mb-3 text-sm font-bold text-white">Security Events Trend (ALLOW / BLOCK / APPROVAL)</h3>
                <div className="h-[260px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={buckets}>
                      <CartesianGrid stroke="rgba(56,189,248,0.1)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fill: '#8ca5c7', fontSize: 11 }} />
                      <YAxis tick={{ fill: '#8ca5c7', fontSize: 11 }} allowDecimals={false} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Area type="monotone" dataKey="allow" name="Allow" stroke="#00eba0" fill="#00eba028" strokeWidth={2} isAnimationActive={false} />
                      <Area type="monotone" dataKey="block" name="Block" stroke="#ff3b5c" fill="#ff3b5c28" strokeWidth={2} isAnimationActive={false} />
                      <Area type="monotone" dataKey="approval" name="Approval" stroke="#ffaa00" fill="#ffaa0028" strokeWidth={2} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </section>

              {/* 2. Decision Distribution */}
              <section className="ag-panel p-4">
                <h3 className="mb-3 text-sm font-bold text-white">Decision Distribution</h3>
                <div className="h-[260px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={decisionDist}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={58}
                        outerRadius={92}
                        paddingAngle={3}
                        label={({ name, value }) => `${name}: ${value}`}
                        isAnimationActive={false}
                      >
                        {decisionDist.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} stroke="none" />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={tooltipStyle} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </section>

              {/* 3. Tool Execution Allowed vs Denied */}
              <section className="ag-panel p-4">
                <h3 className="mb-3 text-sm font-bold text-white">Tool Execution Trend (Allowed vs Denied)</h3>
                <div className="h-[260px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={buckets}>
                      <CartesianGrid stroke="rgba(56,189,248,0.1)" vertical={false} />
                      <XAxis dataKey="label" tick={{ fill: '#8ca5c7', fontSize: 11 }} />
                      <YAxis tick={{ fill: '#8ca5c7', fontSize: 11 }} allowDecimals={false} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Line type="monotone" dataKey="toolAllowed" name="Allowed" stroke="#00eba0" strokeWidth={2.5} dot={{ r: 3.5 }} isAnimationActive={false} />
                      <Line type="monotone" dataKey="toolDenied" name="Denied" stroke="#ff3b5c" strokeWidth={2.5} dot={{ r: 3.5 }} isAnimationActive={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              </section>

              {/* 4. Risk Distribution (Honest Empty State) */}
              <section className="ag-panel p-4">
                <h3 className="mb-3 text-sm font-bold text-white">Risk Distribution</h3>
                {!riskDist.hasData ? (
                  <div className="flex h-[260px] items-center justify-center">
                    <PanelNotice
                      kind="empty"
                      title="Risk Scores Unavailable in Audit Records"
                      message="Zero persisted audit_events in this window contain metadata.risk_score or metadata.risk_level. No distribution is fabricated."
                    />
                  </div>
                ) : (
                  <div className="h-[260px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie data={riskDist.items} dataKey="value" nameKey="name" innerRadius={58} outerRadius={92} isAnimationActive={false}>
                          {riskDist.items.map((e) => (
                            <Cell key={e.name} fill={e.color} stroke="none" />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={tooltipStyle} />
                        <Legend wrapperStyle={{ fontSize: 11 }} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                )}
              </section>

              {/* 5. Agent Activity */}
              <section className="ag-panel p-4">
                <h3 className="mb-3 text-sm font-bold text-white">Agent Activity Volume</h3>
                <div className="h-[260px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={agentActivity}>
                      <CartesianGrid stroke="rgba(56,189,248,0.1)" vertical={false} />
                      <XAxis dataKey="agent" tick={{ fill: '#8ca5c7', fontSize: 10 }} />
                      <YAxis tick={{ fill: '#8ca5c7', fontSize: 11 }} allowDecimals={false} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Legend wrapperStyle={{ fontSize: 11 }} />
                      <Bar dataKey="allow" stackId="a" name="Allow" fill="#00eba0" isAnimationActive={false} />
                      <Bar dataKey="approval" stackId="a" name="Approval" fill="#ffaa00" isAnimationActive={false} />
                      <Bar dataKey="block" stackId="a" name="Block" fill="#ff3b5c" isAnimationActive={false} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </section>

              {/* 6. Event Type Breakdown */}
              <section className="ag-panel p-4">
                <h3 className="mb-3 text-sm font-bold text-white">Event Type Breakdown</h3>
                <div className="h-[260px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={eventTypes} layout="vertical" margin={{ left: 24 }}>
                      <CartesianGrid stroke="rgba(56,189,248,0.1)" horizontal={false} />
                      <XAxis type="number" tick={{ fill: '#8ca5c7', fontSize: 11 }} allowDecimals={false} />
                      <YAxis type="category" dataKey="type" tick={{ fill: '#cfe2ff', fontSize: 10.5 }} width={135} />
                      <Tooltip contentStyle={tooltipStyle} />
                      <Bar dataKey="count" name="Events" fill="#1677ff" radius={[0, 6, 6, 0]} isAnimationActive={false} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </section>
            </div>
          )}
        </>
      )}
    </div>
  );
}
