import { useMemo, useState } from 'react';
import { AgentEcosystemGraph } from '../components/dashboard/AgentEcosystemGraph';
import { DecisionBadge, PanelNotice } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { aggregateDelegationEdges, buildDelegationTraces } from '../lib/analytics';
import { formatDurationSpan, formatShortId, formatUtcDateTime } from '../lib/format';

export function DelegationGraphPage() {
  const {
    ecosystem,
    setEcosystem,
    selectedOrgId,
    setSelectedOrgId,
    organizations,
    scopedAgents,
    scopedEvents,
    scopeData,
    refreshing,
    setActivePage,
    navigateToAudit,
  } = useDashboard();
  const [reqFilter, setReqFilter] = useState<string>('ALL');

  const traces = useMemo(() => buildDelegationTraces(scopedEvents), [scopedEvents]);
  const filteredEvents = useMemo(
    () => (reqFilter === 'ALL' ? scopedEvents : scopedEvents.filter((e) => e.request_id === reqFilter)),
    [scopedEvents, reqFilter],
  );
  const edges = useMemo(() => aggregateDelegationEdges(filteredEvents), [filteredEvents]);

  const authError = scopeData.audit?.kind === 'auth';
  const activeOrgs = organizations?.ok && organizations.data ? organizations.data.filter((o) => o.active) : [];

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Delegation Graph"
        subtitle="Verified parent → child agent delegation edges reconstructed strictly from persisted audit_events."
        extra={
          traces.length > 0 && (
            <select
              aria-label="Filter graph by request trace"
              value={reqFilter}
              onChange={(e) => setReqFilter(e.target.value)}
              className="rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1.5 font-mono text-[11px] text-[#cfe2ff]"
            >
              <option value="ALL">All Traces ({traces.length})</option>
              {traces.slice(0, 50).map((t) => (
                <option key={t.requestId} value={t.requestId}>
                  {formatShortId(t.requestId, 10)} ({t.children.length} del.)
                </option>
              ))}
            </select>
          )
        }
      />

      <AgentEcosystemGraph
        ecosystem={ecosystem}
        onChangeEcosystem={(mode) => {
          setReqFilter('ALL');
          setEcosystem(mode);
        }}
        organizations={activeOrgs}
        selectedOrgId={selectedOrgId}
        onSelectOrg={(org) => {
          setReqFilter('ALL');
          setSelectedOrgId(org);
        }}
        agents={scopedAgents}
        events={filteredEvents}
        loading={refreshing}
        authRequired={ecosystem === 'external' && (organizations?.kind === 'auth' || scopeData.overview?.kind === 'auth')}
        errorMessage={
          scopeData.overview && !scopeData.overview.ok && scopeData.overview.kind !== 'auth'
            ? scopeData.overview.error
            : null
        }
        onGoSettings={() => setActivePage('settings')}
      />

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Observed Edge Table */}
        <section className="ag-panel p-4">
          <h3 className="mb-3 text-sm font-bold text-white">
            Observed Delegation Edges ({edges.length})
          </h3>
          {authError ? (
            <PanelNotice kind="auth" title="Session Key Required" message="Configure credentials in Settings to load delegation edges." />
          ) : edges.length === 0 ? (
            <PanelNotice kind="empty" title="No Delegation Edges Recorded" message="No parent-child delegation events exist for the selected scope." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[460px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                    <th className="py-2 pr-2">Parent</th>
                    <th className="py-2 pr-2">Child</th>
                    <th className="py-2 pr-2">Count</th>
                    <th className="py-2 pr-2">Depth</th>
                    <th className="py-2 pr-2">Outcome</th>
                    <th className="py-2">Effective Resources</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/6">
                  {edges.map((e) => (
                    <tr key={`${e.source}-${e.target}`}>
                      <td className="py-2 pr-2 font-mono text-[11px] text-white">{e.source}</td>
                      <td className="py-2 pr-2 font-mono text-[11px] text-[#9ad0ff]">{e.target}</td>
                      <td className="py-2 pr-2 tabular-nums font-semibold">{e.count}</td>
                      <td className="py-2 pr-2 tabular-nums text-[#8ca5c7]">{e.maxDepth ?? '—'}</td>
                      <td className="py-2 pr-2">
                        <DecisionBadge compact decision={e.dominantDecision} />
                      </td>
                      <td className="py-2 font-mono text-[10px] text-[#b4c8e2]">
                        {e.effectiveResources.length > 0 ? e.effectiveResources.join(', ') : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Recent Traces List */}
        <section className="ag-panel p-4">
          <h3 className="mb-3 text-sm font-bold text-white">
            Recorded Traces ({traces.length})
          </h3>
          {authError ? (
            <PanelNotice kind="auth" title="Session Key Required" message="Configure credentials in Settings to load trace history." />
          ) : traces.length === 0 ? (
            <PanelNotice kind="empty" title="No Multi-Agent Traces" message="No delegation traces found in this scope." />
          ) : (
            <div className="max-h-[340px] space-y-2 overflow-y-auto pr-1">
              {traces.slice(0, 30).map((t) => (
                <div
                  key={t.requestId}
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/8 bg-[#031024]/70 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <button
                      type="button"
                      onClick={() => navigateToAudit(t.requestId)}
                      className="font-mono text-[11px] font-semibold text-[#70e6ff] hover:underline"
                    >
                      {t.requestId}
                    </button>
                    <div className="mt-0.5 text-[10.5px] text-[#8ca5c7]">
                      {t.parentAgentId} → {t.children.map((c) => c.agentId).join(', ')}
                    </div>
                    <div className="mt-0.5 text-[10px] text-[#6f89ab]">
                      {formatUtcDateTime(t.lastTimestamp)} · Span: {formatDurationSpan(t.spanSeconds)}
                    </div>
                  </div>
                  <DecisionBadge compact decision={t.overallDecision} />
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
