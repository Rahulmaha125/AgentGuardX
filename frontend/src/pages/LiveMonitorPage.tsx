import { useState } from 'react';
import { Activity, Pause, Play, X } from 'lucide-react';
import { DecisionBadge, PanelNotice } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { getEventOrg } from '../lib/analytics';
import { formatShortId, formatUtcDateTime, formatUtcTime } from '../lib/format';
import type { AuditEvent } from '../types/api';

const POLL_OPTIONS = [
  { label: 'Paused', ms: 0 },
  { label: '5s', ms: 5000 },
  { label: '15s', ms: 15000 },
  { label: '30s', ms: 30000 },
];

export function LiveMonitorPage() {
  const {
    ecosystem,
    scopedEvents,
    scopedMetrics,
    scopeData,
    pollIntervalMs,
    setPollIntervalMs,
    lastUpdated,
    setActivePage,
    navigateToAudit,
  } = useDashboard();

  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>('ALL');

  const authError = scopeData.audit?.kind === 'auth';
  const eventTypes = Array.from(new Set(scopedEvents.map((e) => e.event_type))).sort();
  const visible = scopedEvents
    .filter((e) => typeFilter === 'ALL' || e.event_type === typeFilter)
    .slice(0, 60);

  return (
    <div>
      <ScopeBar
        title="Live Activity Monitor"
        subtitle="Auto-polling feed backed by SQLite audit events (HTTP polling — backend exposes no WebSocket or SSE stream)."
        extra={
          <div className="flex items-center gap-1.5 rounded-lg border border-white/12 bg-[#041022] px-2 py-1 text-[11px]">
            {pollIntervalMs > 0 ? (
              <Play className="h-3 w-3 text-[#00eba0]" />
            ) : (
              <Pause className="h-3 w-3 text-[#ffaa00]" />
            )}
            <span className="text-[#8ca5c7]">Polling:</span>
            {POLL_OPTIONS.map((opt) => (
              <button
                key={opt.ms}
                type="button"
                onClick={() => setPollIntervalMs(opt.ms)}
                className={`rounded px-1.5 py-0.5 font-semibold ${
                  pollIntervalMs === opt.ms
                    ? 'bg-[#1677ff] text-white'
                    : 'text-[#9fb7d6] hover:text-white'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        }
      />

      {/* Polling summary bar */}
      <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4">
        <div className="ag-panel px-4 py-3">
          <div className="text-[10px] uppercase tracking-wider text-[#7ca4d4]">Feed Mode</div>
          <div className="mt-1 flex items-center gap-2 text-sm font-bold text-white">
            <Activity className="h-4 w-4 text-[#00d5ff]" />
            {pollIntervalMs > 0 ? `HTTP Poll (${Math.round(pollIntervalMs / 1000)}s)` : 'Paused'}
          </div>
        </div>
        <div className="ag-panel px-4 py-3">
          <div className="text-[10px] uppercase tracking-wider text-[#7ca4d4]">Total Scoped Events</div>
          <div className="mt-1 text-xl font-bold text-white tabular-nums">
            {scopedMetrics ? scopedMetrics.total_events.toLocaleString() : 'Unavailable'}
          </div>
        </div>
        <div className="ag-panel px-4 py-3">
          <div className="text-[10px] uppercase tracking-wider text-[#7ca4d4]">Blocked / Approval</div>
          <div className="mt-1 text-xl font-bold text-[#ff7c94] tabular-nums">
            {scopedMetrics
              ? (scopedMetrics.blocked_count + scopedMetrics.approval_required_count).toLocaleString()
              : 'Unavailable'}
          </div>
        </div>
        <div className="ag-panel px-4 py-3">
          <div className="text-[10px] uppercase tracking-wider text-[#7ca4d4]">Last Poll (UTC)</div>
          <div className="mt-1 font-mono text-xs font-semibold text-[#cfe2ff]">
            {lastUpdated ? formatUtcTime(lastUpdated) : '—'}
          </div>
        </div>
      </div>

      {authError ? (
        <PanelNotice
          kind="auth"
          title="Authentication Required"
          message={`Provide ${ecosystem === 'internal' ? 'a Demo or Admin Key' : 'an Admin Key'} in Settings to poll audit activity.`}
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
      ) : scopeData.audit && !scopeData.audit.ok ? (
        <PanelNotice kind="error" title="Failed to Load Activity Feed" message={scopeData.audit.error ?? 'Backend error'} />
      ) : (
        <div className="ag-panel p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="text-sm font-bold text-white">Recent Persisted Security Events</div>
            <select
              aria-label="Filter by event type"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1 text-xs text-[#cfe2ff]"
            >
              <option value="ALL">All Event Types</option>
              {eventTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </div>

          {visible.length === 0 ? (
            <PanelNotice kind="empty" title="No Events Observed" message="No persisted events match the current scope and filter." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                    <th className="py-2 pr-3">Timestamp (UTC)</th>
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Event Type</th>
                    <th className="py-2 pr-3">Action / Tool</th>
                    <th className="py-2 pr-3">Decision</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Org</th>
                    <th className="py-2">Request</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/6">
                  {visible.map((ev) => (
                    <tr
                      key={ev.event_id}
                      onClick={() => setSelectedEvent(ev)}
                      className="cursor-pointer transition hover:bg-[#1677ff]/10"
                    >
                      <td className="py-2 pr-3 font-mono text-[11px] text-[#a6bddb] whitespace-nowrap">
                        {formatUtcTime(ev.timestamp)}
                      </td>
                      <td className="py-2 pr-3 font-semibold text-white">{ev.agent_id}</td>
                      <td className="py-2 pr-3 text-[#b4c8e2]">{ev.event_type}</td>
                      <td className="py-2 pr-3 font-mono text-[11px] text-[#9ad0ff]">
                        {ev.tool_name || ev.action || '—'}
                      </td>
                      <td className="py-2 pr-3">
                        <DecisionBadge compact decision={ev.decision} status={ev.status} />
                      </td>
                      <td className="py-2 pr-3 text-[#a6bddb]">{ev.status}</td>
                      <td className="py-2 pr-3 text-[#c4b5fd]">{getEventOrg(ev) || 'internal'}</td>
                      <td className="py-2 font-mono text-[10.5px] text-[#70e6ff]">
                        {formatShortId(ev.request_id, 8)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Event Detail Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-xs">
          <div className="h-full w-full max-w-lg overflow-y-auto border-l border-[#1982ff]/35 bg-[#051327] p-5 shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-base font-bold text-white">Event Detail</h3>
                <p className="font-mono text-[11px] text-[#7ca4d4]">{selectedEvent.event_id}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                aria-label="Close event drawer"
                className="rounded-md p-1 text-[#8ca5c7] hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-4 space-y-2 text-xs">
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Timestamp:</span><span>{formatUtcDateTime(selectedEvent.timestamp)}</span></div>
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Decision:</span><DecisionBadge compact decision={selectedEvent.decision} status={selectedEvent.status} /></div>
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Agent:</span><span className="font-mono text-white">{selectedEvent.agent_id}</span></div>
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Request ID:</span><button type="button" onClick={() => navigateToAudit(selectedEvent.request_id)} className="font-mono text-[#70e6ff] hover:underline">{selectedEvent.request_id}</button></div>
              {selectedEvent.reason && (
                <div className="rounded-lg border border-white/10 bg-[#030d1d] p-2.5 text-[#dce8f8]">
                  <div className="text-[10px] uppercase text-[#7ca4d4]">Reason</div>
                  <div className="mt-0.5">{selectedEvent.reason}</div>
                </div>
              )}
              <div className="mt-3">
                <div className="mb-1 text-[10px] uppercase text-[#7ca4d4]">Sanitized Payload (Read-Only)</div>
                <pre className="max-h-[420px] overflow-auto rounded-lg border border-white/10 bg-[#020914] p-3 font-mono text-[10.5px] text-[#bfe0ff]">
                  {JSON.stringify(selectedEvent, null, 2)}
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
