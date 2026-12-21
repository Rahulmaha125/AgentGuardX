import { useCallback, useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Download, Search, X } from 'lucide-react';
import { AUDIT_API_MAX_LIMIT } from '../api/client';
import { DecisionBadge, PanelNotice } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { getEventOrg, getEventRisk } from '../lib/analytics';
import { csvEscape, downloadTextFile, formatShortId, formatUtcDateTime } from '../lib/format';
import type { AuditEvent, AuditEventsPageResponse } from '../types/api';

export function AuditLogsPage() {
  const {
    client,
    ecosystem,
    selectedOrgId,
    pendingAuditRequestId,
    clearPendingAuditRequestId,
    refreshCount,
    setActivePage,
  } = useDashboard();

  const [decision, setDecision] = useState<string>('ALL');
  const [agentId, setAgentId] = useState<string>('');
  const [requestId, setRequestId] = useState<string>('');
  const [pageSize, setPageSize] = useState<number>(50);
  const [offset, setOffset] = useState<number>(0);
  const [descending, setDescending] = useState<boolean>(true);
  const [searchLocal, setSearchLocal] = useState<string>('');

  const [data, setData] = useState<AuditEventsPageResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<{ status: number | null; kind?: string; message: string } | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);

  // Consume deep-link request_id filter once
  useEffect(() => {
    if (pendingAuditRequestId) {
      setRequestId(pendingAuditRequestId);
      setOffset(0);
      clearPendingAuditRequestId();
    }
  }, [pendingAuditRequestId, clearPendingAuditRequestId]);

  // Reset pagination when ecosystem/org changes
  useEffect(() => {
    setOffset(0);
  }, [ecosystem, selectedOrgId]);

  const loadPage = useCallback(
    async (signal: AbortSignal) => {
      if (ecosystem === 'external' && !selectedOrgId) {
        setData(null);
        setError({ status: 401, kind: 'auth', message: 'Configure X-AgentGuard-Admin-Key in Settings and select an active external organization.' });
        return;
      }
      setLoading(true);
      setError(null);
      const res = await client.listAuditEvents(
        {
          ecosystem,
          organizationId: ecosystem === 'external' ? selectedOrgId : undefined,
          decision,
          agentId,
          requestId,
          limit: Math.min(AUDIT_API_MAX_LIMIT, pageSize),
          offset,
          descending,
        },
        signal,
      );
      if (signal.aborted) return;
      if (res.ok && res.data) {
        setData(res.data);
      } else {
        setData(null);
        setError({ status: res.status, kind: res.kind, message: res.error ?? 'Failed to fetch audit logs.' });
      }
      setLoading(false);
    },
    [client, ecosystem, selectedOrgId, decision, agentId, requestId, pageSize, offset, descending],
  );

  useEffect(() => {
    const ac = new AbortController();
    void loadPage(ac.signal);
    return () => ac.abort();
  }, [loadPage, refreshCount]);

  const events = data?.events ?? [];
  const filteredRows = searchLocal.trim()
    ? events.filter((e) => {
        const q = searchLocal.trim().toLowerCase();
        return (
          e.agent_id.toLowerCase().includes(q) ||
          (e.tool_name ?? '').toLowerCase().includes(q) ||
          (e.action ?? '').toLowerCase().includes(q) ||
          (e.reason ?? '').toLowerCase().includes(q) ||
          e.event_type.toLowerCase().includes(q) ||
          e.request_id.toLowerCase().includes(q)
        );
      })
    : events;

  const handleExportCsv = () => {
    if (filteredRows.length === 0) return;
    const headers = [
      'timestamp',
      'event_id',
      'request_id',
      'agent_id',
      'organization_id',
      'ecosystem',
      'event_type',
      'action',
      'tool_name',
      'policy_id',
      'decision',
      'risk_score',
      'status',
      'reason',
    ];
    const lines = [
      headers.map(csvEscape).join(','),
      ...filteredRows.map((ev) => {
        const risk = getEventRisk(ev);
        return [
          ev.timestamp,
          ev.event_id,
          ev.request_id,
          ev.agent_id,
          getEventOrg(ev) ?? '',
          String(ev.metadata?.ecosystem ?? 'internal'),
          ev.event_type,
          ev.action ?? '',
          ev.tool_name ?? '',
          ev.policy_id ?? '',
          ev.decision ?? '',
          risk.score ?? '',
          ev.status,
          ev.reason ?? ev.error_message ?? '',
        ]
          .map(csvEscape)
          .join(',');
      }),
    ];
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    downloadTextFile(`agentguard_audit_${ecosystem}_${stamp}.csv`, lines.join('\n'));
  };

  const totalCount = data?.total_count ?? 0;
  const pageStart = totalCount === 0 ? 0 : offset + 1;
  const pageEnd = Math.min(offset + events.length, totalCount);

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Audit Logs"
        subtitle="Paginated, scoped security event records queried directly from SQLite via GET /api/v1/audit/events (max 500/page)."
        extra={
          <button
            type="button"
            onClick={handleExportCsv}
            disabled={filteredRows.length === 0}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#00eba0]/40 bg-[#00eba0]/14 px-3 py-1.5 text-xs font-semibold text-[#6ff7c9] hover:bg-[#00eba0]/22 disabled:opacity-40"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        }
      />

      {/* Server-side filter controls */}
      <section className="ag-panel grid grid-cols-1 gap-3 p-4 sm:grid-cols-2 lg:grid-cols-6">
        <div>
          <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#7ca4d4]">Decision</label>
          <select
            aria-label="Filter by policy decision"
            value={decision}
            onChange={(e) => {
              setDecision(e.target.value);
              setOffset(0);
            }}
            className="w-full rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1.5 text-xs text-white"
          >
            <option value="ALL">All Decisions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REQUIRE_APPROVAL">REQUIRE_APPROVAL</option>
          </select>
        </div>
        <div>
          <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#7ca4d4]">Agent ID</label>
          <input
            type="text"
            value={agentId}
            onChange={(e) => {
              setAgentId(e.target.value);
              setOffset(0);
            }}
            placeholder="Exact agent_id"
            className="w-full rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1.5 text-xs text-white placeholder-[#5d789e]"
          />
        </div>
        <div>
          <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#7ca4d4]">Request ID</label>
          <input
            type="text"
            value={requestId}
            onChange={(e) => {
              setRequestId(e.target.value);
              setOffset(0);
            }}
            placeholder="Exact request_id"
            className="w-full rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1.5 font-mono text-xs text-white placeholder-[#5d789e]"
          />
        </div>
        <div>
          <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#7ca4d4]">Page Search</label>
          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-2 h-3.5 w-3.5 text-[#5d789e]" />
            <input
              type="search"
              value={searchLocal}
              onChange={(e) => setSearchLocal(e.target.value)}
              placeholder="Filter current page"
              className="w-full rounded-lg border border-white/15 bg-[#061428] py-1.5 pl-7 pr-2 text-xs text-white placeholder-[#5d789e]"
            />
          </div>
        </div>
        <div>
          <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#7ca4d4]">Page Size</label>
          <select
            aria-label="Audit log page size"
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              setOffset(0);
            }}
            className="w-full rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1.5 text-xs text-white"
          >
            <option value={25}>25 rows</option>
            <option value={50}>50 rows</option>
            <option value={100}>100 rows</option>
            <option value={250}>250 rows</option>
            <option value={500}>500 rows (API max)</option>
          </select>
        </div>
        <div>
          <label className="mb-1 block text-[10px] uppercase tracking-wider text-[#7ca4d4]">Sort Order</label>
          <button
            type="button"
            onClick={() => {
              setDescending((d) => !d);
              setOffset(0);
            }}
            className="w-full rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1.5 text-xs font-medium text-[#cfe2ff] hover:border-[#00d5ff]"
          >
            {descending ? 'Newest First' : 'Oldest First'}
          </button>
        </div>
      </section>

      {/* Table */}
      <section className="ag-panel p-4">
        {error ? (
          <PanelNotice
            kind={error.kind === 'auth' ? 'auth' : 'error'}
            title={error.kind === 'auth' ? 'Audit Access Requires Authentication' : 'Unable to Query Audit Logs'}
            message={error.message}
            action={
              error.kind === 'auth' && (
                <button
                  type="button"
                  onClick={() => setActivePage('settings')}
                  className="rounded-lg border border-[#ffaa00]/50 bg-[#ffaa00]/18 px-3 py-1.5 text-xs font-semibold text-[#ffe3a3]"
                >
                  Open Settings
                </button>
              )
            }
          />
        ) : loading && !data ? (
          <PanelNotice kind="loading" title="Loading audit logs…" />
        ) : filteredRows.length === 0 ? (
          <PanelNotice kind="empty" title="No Audit Records Found" message="Adjust filters or ecosystem scope to see persisted events." />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[920px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                    <th className="py-2 pr-3">Timestamp (UTC)</th>
                    <th className="py-2 pr-3">Agent</th>
                    <th className="py-2 pr-3">Org</th>
                    <th className="py-2 pr-3">Action / Tool</th>
                    <th className="py-2 pr-3">Resource</th>
                    <th className="py-2 pr-3">Decision</th>
                    <th className="py-2 pr-3 text-right">Risk</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Request ID</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/6">
                  {filteredRows.map((ev) => {
                    const risk = getEventRisk(ev);
                    return (
                      <tr
                        key={ev.event_id}
                        onClick={() => setSelectedEvent(ev)}
                        className="cursor-pointer transition hover:bg-[#1677ff]/10"
                      >
                        <td className="py-2 pr-3 font-mono text-[10.5px] text-[#a6bddb] whitespace-nowrap">
                          {formatUtcDateTime(ev.timestamp)}
                        </td>
                        <td className="py-2 pr-3 font-semibold text-white">{ev.agent_id}</td>
                        <td className="py-2 pr-3 text-[#c4b5fd]">{getEventOrg(ev) ?? 'internal'}</td>
                        <td className="py-2 pr-3 text-[#cfe2ff]">{ev.action || ev.event_type}</td>
                        <td className="py-2 pr-3 font-mono text-[10.5px] text-[#9ad0ff]">{ev.tool_name || ev.child_agent_id || '—'}</td>
                        <td className="py-2 pr-3"><DecisionBadge compact decision={ev.decision} status={ev.status} /></td>
                        <td className="py-2 pr-3 text-right font-mono text-[10.5px] text-[#7ca4d4]">
                          {risk.score !== null ? risk.score.toFixed(2) : '—'}
                        </td>
                        <td className="py-2 pr-3 text-[#a6bddb]">{ev.status}</td>
                        <td className="py-2 font-mono text-[10.5px] text-[#70e6ff]">{formatShortId(ev.request_id, 10)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination Footer */}
            <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-white/10 pt-3 text-xs text-[#8ca5c7]">
              <div className="tabular-nums">
                Showing <strong className="text-white">{pageStart}–{pageEnd}</strong> of{' '}
                <strong className="text-white">{totalCount.toLocaleString()}</strong> events
                {searchLocal.trim() && ` (${filteredRows.length} match page search)`}
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={offset === 0 || loading}
                  onClick={() => setOffset(Math.max(0, offset - pageSize))}
                  className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1 text-xs text-white hover:border-[#00d5ff] disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" /> Prev
                </button>
                <button
                  type="button"
                  disabled={offset + pageSize >= totalCount || loading}
                  onClick={() => setOffset(offset + pageSize)}
                  className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1 text-xs text-white hover:border-[#00d5ff] disabled:opacity-40"
                >
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </>
        )}
      </section>

      {/* Detail Modal Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/55 backdrop-blur-xs">
          <div className="h-full w-full max-w-lg overflow-y-auto border-l border-[#1982ff]/35 bg-[#051327] p-5 shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-base font-bold text-white">Audit Event Inspector</h3>
                <p className="font-mono text-[10.5px] text-[#7ca4d4]">{selectedEvent.event_id}</p>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                aria-label="Close audit detail drawer"
                className="rounded-md p-1 text-[#8ca5c7] hover:bg-white/10 hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="mt-4 space-y-2 text-xs">
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Decision</span><DecisionBadge compact decision={selectedEvent.decision} status={selectedEvent.status} /></div>
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Policy ID</span><span className="font-mono text-[#70e6ff]">{selectedEvent.policy_id || '—'}</span></div>
              <div className="flex justify-between"><span className="text-[#7ca4d4]">Request ID</span><span className="font-mono text-white">{selectedEvent.request_id}</span></div>
              <button
                type="button"
                onClick={() => {
                  setRequestId(selectedEvent.request_id);
                  setOffset(0);
                  setSelectedEvent(null);
                }}
                className="mt-1 rounded-lg border border-[#00d5ff]/40 bg-[#00d5ff]/12 px-2.5 py-1 text-[11px] font-semibold text-[#70e6ff] hover:bg-[#00d5ff]/20"
              >
                Filter Table by This Request ID
              </button>
              <pre className="mt-3 max-h-[480px] overflow-auto rounded-lg border border-white/10 bg-[#020914] p-3 font-mono text-[10.5px] text-[#bfe0ff]">
                {JSON.stringify(selectedEvent, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
