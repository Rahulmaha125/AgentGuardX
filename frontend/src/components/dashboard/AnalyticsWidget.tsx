import { useMemo, useState } from 'react';
import { BarChart3 } from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  buildDecisionDistribution,
  buildRiskDistribution,
  buildTimelineBuckets,
  filterEventsByWindow,
} from '../../lib/analytics';
import type { AuditEvent, TimeWindow } from '../../types/api';
import { PanelNotice } from '../ui/Badges';

const WINDOWS: Array<{ id: TimeWindow; label: string }> = [
  { id: '1h', label: '1h' },
  { id: '24h', label: '24h' },
  { id: '7d', label: '7d' },
  { id: '30d', label: '30d' },
];

export function AnalyticsWidget({
  events,
  timeWindow,
  onChangeWindow,
  authRequired,
  onViewAll,
}: {
  events: AuditEvent[];
  timeWindow: TimeWindow;
  onChangeWindow: (w: TimeWindow) => void;
  authRequired?: boolean;
  onViewAll: () => void;
}) {
  const [donutMode, setDonutMode] = useState<'risk' | 'decision'>('risk');

  const filtered = useMemo(() => filterEventsByWindow(events, timeWindow), [events, timeWindow]);
  const buckets = useMemo(() => buildTimelineBuckets(filtered, timeWindow), [filtered, timeWindow]);
  const riskDist = useMemo(() => buildRiskDistribution(filtered), [filtered]);
  const decisionDist = useMemo(() => buildDecisionDistribution(filtered), [filtered]);

  const showDecisionFallback = donutMode === 'decision';
  const activeDonut = showDecisionFallback ? decisionDist : riskDist.items;
  const donutTotal = activeDonut.reduce((acc, i) => acc + i.value, 0);

  return (
    <section className="ag-panel flex min-w-0 flex-col overflow-hidden p-4" data-testid="analytics-widget">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <BarChart3 className="h-4 w-4 text-[#00d5ff]" />
          <h2 className="text-[14px] font-bold text-white">Security Analytics</h2>
          <button
            type="button"
            onClick={onViewAll}
            className="text-[10.5px] font-medium text-[#70e6ff] hover:underline"
          >
            Expand
          </button>
        </div>
        <div className="inline-flex rounded-lg border border-white/10 bg-[#041022] p-0.5">
          {WINDOWS.map((w) => (
            <button
              key={w.id}
              type="button"
              onClick={() => onChangeWindow(w.id)}
              aria-pressed={timeWindow === w.id}
              className={`rounded-md px-2 py-0.5 text-[10.5px] font-semibold transition ${
                timeWindow === w.id
                  ? 'bg-[#1677ff] text-white'
                  : 'text-[#8ca5c7] hover:text-white'
              }`}
            >
              {w.label}
            </button>
          ))}
        </div>
      </div>

      {authRequired ? (
        <PanelNotice
          kind="auth"
          title="Analytics Unavailable"
          message="Enter session credentials in Settings to query scoped audit records."
        />
      ) : (
        <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-2">
          {/* 1. Security Events Trend */}
          <div className="rounded-xl border border-white/8 bg-[#031024]/65 p-2.5">
            <div className="mb-1 flex items-center justify-between gap-1 text-[11px]">
              <span className="font-semibold text-[#e2edff]">Security Events Trend</span>
              <span className="text-[9.5px] text-[#7ca4d4] tabular-nums">{filtered.length} in {timeWindow}</span>
            </div>
            {buckets.length === 0 ? (
              <div className="flex h-[108px] items-center justify-center text-center text-[10.5px] text-[#7391b8]">
                No events recorded in the last {timeWindow}.
              </div>
            ) : (
              <div className="h-[108px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={buckets} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                    <CartesianGrid stroke="rgba(56,189,248,0.08)" vertical={false} />
                    <XAxis dataKey="label" tick={{ fill: '#7ca4d4', fontSize: 9 }} tickLine={false} axisLine={false} />
                    <YAxis tick={{ fill: '#7ca4d4', fontSize: 9 }} tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ background: '#06152c', border: '1px solid rgba(0,213,255,0.35)', borderRadius: 8, fontSize: 11 }}
                    />
                    <Area type="monotone" dataKey="allow" name="Allow" stroke="#00eba0" fill="#00eba022" strokeWidth={1.8} isAnimationActive={false} />
                    <Area type="monotone" dataKey="block" name="Block" stroke="#ff3b5c" fill="#ff3b5c22" strokeWidth={1.8} isAnimationActive={false} />
                    <Area type="monotone" dataKey="approval" name="Approval" stroke="#ffaa00" fill="#ffaa0022" strokeWidth={1.8} isAnimationActive={false} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          {/* 2. Risk Distribution (with honest unavailable state + toggle to Decision Dist) */}
          <div className="rounded-xl border border-white/8 bg-[#031024]/65 p-2.5">
            <div className="mb-1 flex items-center justify-between gap-1 text-[11px]">
              <span className="font-semibold text-[#e2edff]">
                {showDecisionFallback ? 'Decision Distribution' : 'Risk Distribution'}
              </span>
              <button
                type="button"
                onClick={() => setDonutMode(showDecisionFallback ? 'risk' : 'decision')}
                className="rounded border border-white/12 px-1.5 py-0.5 text-[9px] text-[#86c5ff] hover:border-[#00d5ff]"
              >
                {showDecisionFallback ? 'View Risk' : 'View Decisions'}
              </button>
            </div>
            {!showDecisionFallback && !riskDist.hasData ? (
              <div className="flex h-[108px] flex-col items-center justify-center gap-1 text-center text-[10px] text-[#7391b8]">
                <div className="h-12 w-12 rounded-full border-4 border-dashed border-slate-600/55" />
                <div>Unavailable — no risk scores in audit rows</div>
              </div>
            ) : donutTotal === 0 ? (
              <div className="flex h-[108px] items-center justify-center text-[10.5px] text-[#7391b8]">
                No decision records in {timeWindow}.
              </div>
            ) : (
              <div className="flex h-[108px] items-center gap-2">
                <div className="h-full w-[96px] shrink-0">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={activeDonut}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={24}
                        outerRadius={40}
                        paddingAngle={2}
                        isAnimationActive={false}
                      >
                        {activeDonut.map((entry) => (
                          <Cell key={entry.name} fill={entry.color} stroke="none" />
                        ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{ background: '#06152c', border: '1px solid rgba(0,213,255,0.35)', borderRadius: 8, fontSize: 11 }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
                <div className="flex-1 space-y-1 text-[10px]">
                  {activeDonut.map((entry) => (
                    <div key={entry.name} className="flex items-center justify-between gap-1">
                      <span className="inline-flex items-center gap-1.5 truncate text-[#c4d6ef]">
                        <span className="h-2 w-2 rounded-full" style={{ background: entry.color }} />
                        {entry.name}
                      </span>
                      <span className="tabular-nums font-semibold text-white">
                        {Math.round((entry.value / donutTotal) * 100)}%
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* 3. Agent Behavior (honest unsupported time-series state) */}
          <div className="rounded-xl border border-white/8 bg-[#031024]/65 p-2.5">
            <div className="mb-1 text-[11px] font-semibold text-[#e2edff]">Agent Behavior</div>
            <div className="flex h-[96px] flex-col items-center justify-center gap-1 text-center text-[10px] text-[#7391b8]">
              <span className="rounded border border-slate-600/40 px-2 py-0.5 text-[9.5px] uppercase tracking-wide text-[#94a8c4]">
                No Baseline Stream
              </span>
              <span className="leading-snug">
                Backend exposes per-agent in-memory baselines only, not historical anomaly series.
              </span>
            </div>
          </div>

          {/* 4. Tool Execution (Allowed vs Denied) */}
          <div className="rounded-xl border border-white/8 bg-[#031024]/65 p-2.5">
            <div className="mb-1 flex items-center justify-between text-[11px]">
              <span className="font-semibold text-[#e2edff]">Tool Execution</span>
              <span className="text-[9.5px] text-[#7ca4d4]">Allowed / Denied</span>
            </div>
            {buckets.every((b) => b.toolAllowed === 0 && b.toolDenied === 0) ? (
              <div className="flex h-[96px] items-center justify-center text-center text-[10.5px] text-[#7391b8]">
                No tool executions in {timeWindow}.
              </div>
            ) : (
              <div className="h-[96px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={buckets} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                    <CartesianGrid stroke="rgba(56,189,248,0.08)" vertical={false} />
                    <XAxis dataKey="label" tick={{ fill: '#7ca4d4', fontSize: 9 }} tickLine={false} axisLine={false} />
                    <YAxis tick={{ fill: '#7ca4d4', fontSize: 9 }} tickLine={false} axisLine={false} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{ background: '#06152c', border: '1px solid rgba(0,213,255,0.35)', borderRadius: 8, fontSize: 11 }}
                    />
                    <Line type="monotone" dataKey="toolAllowed" name="Allowed" stroke="#00eba0" strokeWidth={2} dot={{ r: 2.5 }} isAnimationActive={false} />
                    <Line type="monotone" dataKey="toolDenied" name="Denied" stroke="#ff3b5c" strokeWidth={2} dot={{ r: 2.5 }} isAnimationActive={false} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
