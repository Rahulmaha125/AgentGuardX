import { useEffect, useMemo, useState } from 'react';
import { SlidersHorizontal } from 'lucide-react';
import { DecisionBadge, PanelNotice, ReadOnlyBadge } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { summarizePolicyDecisions } from '../lib/analytics';
import { formatUtcDateTime } from '../lib/format';
import type {
  ExecutionHistoryResponse,
  Phase3PolicyRecord,
  PolicyConflictRecord,
} from '../types/api';

export function PolicyEnginePage() {
  const { client, ecosystem, selectedOrgId, scopedAgents, scopedEvents, scopeData, setActivePage } = useDashboard();
  const [tab, setTab] = useState<'decisions' | 'phase3'>('decisions');
  const [policies, setPolicies] = useState<Phase3PolicyRecord[] | null>(null);
  const [conflicts, setConflicts] = useState<PolicyConflictRecord[] | null>(null);
  const [runtimeHistory, setRuntimeHistory] = useState<ExecutionHistoryResponse | null>(null);
  const [selectedAgentId, setSelectedAgentId] = useState('');
  const [loadingP3, setLoadingP3] = useState(false);

  const orgId = ecosystem === 'external' ? selectedOrgId : 'internal';
  const effectiveAgentId =
    scopedAgents.some((a) => a.agent_id === selectedAgentId)
      ? selectedAgentId
      : scopedAgents[0]?.agent_id ?? '';

  const summaries = useMemo(() => summarizePolicyDecisions(scopedEvents), [scopedEvents]);
  const authError = scopeData.audit?.kind === 'auth';

  useEffect(() => {
    if (tab !== 'phase3' || !orgId) return;
    const ac = new AbortController();
    setLoadingP3(true);
    Promise.all([
      client.listPhase3Policies(orgId, ac.signal),
      client.listPolicyConflicts(orgId, ac.signal),
      effectiveAgentId
        ? client.getRuntimeHistory(orgId, effectiveAgentId, ac.signal)
        : Promise.resolve(null),
    ])
      .then(([polR, confR, rtR]) => {
        if (ac.signal.aborted) return;
        setPolicies(polR.ok ? polR.data : null);
        setConflicts(confR.ok ? confR.data : null);
        setRuntimeHistory(rtR && rtR.ok ? rtR.data : null);
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoadingP3(false);
      });
    return () => ac.abort();
  }, [tab, client, orgId, effectiveAgentId]);

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Policy Engine & Decisions"
        subtitle="Deterministic policy outcomes observed in SQLite audit logs and read-only Phase 3 policy intelligence."
        extra={<ReadOnlyBadge label="Read-Only · Deterministic" />}
      />

      <div className="rounded-xl border border-[#1982ff]/30 bg-[#1677ff]/10 px-4 py-2.5 text-xs text-[#cfe2ff]">
        <strong>Backend Rule Visibility Note:</strong> Phase 1 baseline rules in <code className="font-mono text-[#70e6ff]">SecurityBaseline.policy_registry</code> (e.g., <code className="font-mono">block-sanctions-match</code>, <code className="font-mono">require-approval-structuring</code>) and <code className="font-mono">ExternalAgentRecord.policies</code> are not exposed by any HTTP GET endpoint. Below you can inspect every <code className="font-mono">policy_id</code> observed in persisted audit decisions and read-only Phase 3 in-memory policies. Policy creation/mutation is disabled.
      </div>

      {/* Tabs */}
      <div className="inline-flex rounded-lg border border-white/12 bg-[#041022] p-0.5">
        <button
          type="button"
          onClick={() => setTab('decisions')}
          className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
            tab === 'decisions' ? 'bg-[#1677ff] text-white' : 'text-[#8ca5c7] hover:text-white'
          }`}
        >
          Observed Policy Decisions ({summaries.length})
        </button>
        <button
          type="button"
          onClick={() => setTab('phase3')}
          className={`rounded-md px-3 py-1.5 text-xs font-semibold ${
            tab === 'phase3' ? 'bg-[#1677ff] text-white' : 'text-[#8ca5c7] hover:text-white'
          }`}
        >
          Phase 3 Policies & Runtime History
        </button>
      </div>

      {tab === 'decisions' ? (
        <section className="ag-panel p-4">
          <div className="mb-3 flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-[#00d5ff]" />
            <h3 className="text-sm font-bold text-white">Policy Decisions Recorded in SQLite Audit Logs</h3>
          </div>
          {authError ? (
            <PanelNotice
              kind="auth"
              title="Session Key Required"
              message="Configure Demo or Admin Key in Settings to inspect observed policy decisions."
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
          ) : summaries.length === 0 ? (
            <PanelNotice kind="empty" title="No Policy Decisions Recorded" message="No audit records exist for the current scope." />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                    <th className="py-2 pr-3">Policy ID</th>
                    <th className="py-2 pr-3">Decision</th>
                    <th className="py-2 pr-3">Hits</th>
                    <th className="py-2 pr-3">Resources</th>
                    <th className="py-2 pr-3">Agents</th>
                    <th className="py-2 pr-3">Last Seen (UTC)</th>
                    <th className="py-2">Sample Reason</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/6">
                  {summaries.map((s) => (
                    <tr key={`${s.policyId}-${s.decision}`} className="hover:bg-[#1677ff]/8">
                      <td className="py-2.5 pr-3 font-mono text-[11px] font-semibold text-[#70e6ff]">{s.policyId}</td>
                      <td className="py-2.5 pr-3"><DecisionBadge compact decision={s.decision} /></td>
                      <td className="py-2.5 pr-3 tabular-nums font-bold text-white">{s.count}</td>
                      <td className="py-2.5 pr-3 font-mono text-[10.5px] text-[#b4c8e2]">{s.resources.join(', ') || '—'}</td>
                      <td className="py-2.5 pr-3 font-mono text-[10.5px] text-[#a6bddb]">{s.agents.join(', ') || '—'}</td>
                      <td className="py-2.5 pr-3 text-[10.5px] text-[#9eb6d6] whitespace-nowrap">{formatUtcDateTime(s.lastSeen)}</td>
                      <td className="py-2.5 text-[11px] text-[#c4d6ef] max-w-[260px] truncate" title={s.sampleReason ?? ''}>
                        {s.sampleReason ?? '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : (
        <div className="space-y-4">
          {loadingP3 ? (
            <PanelNotice kind="loading" title="Loading Phase 3 policy intelligence…" />
          ) : (
            <>
              <section className="ag-panel p-4">
                <h3 className="mb-2 text-sm font-bold text-white">
                  Phase 3 Policy Intelligence Rules — <code className="font-mono text-[#70e6ff]">{orgId || 'none'}</code>
                </h3>
                {!policies || policies.length === 0 ? (
                  <PanelNotice
                    kind="empty"
                    title="No Phase 3 Policies Registered in Memory"
                    message="SecurityPolicyIntelligenceEngine starts empty on backend startup and is separate from Phase 1 SecurityBaseline policies."
                  />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[600px] text-left text-xs">
                      <thead>
                        <tr className="border-b border-white/10 text-[10px] uppercase text-[#7ca4d4]">
                          <th className="py-2 pr-2">Name</th>
                          <th className="py-2 pr-2">Scope</th>
                          <th className="py-2 pr-2">Resource Pattern</th>
                          <th className="py-2 pr-2">Decision</th>
                          <th className="py-2 pr-2">Priority</th>
                          <th className="py-2">Active</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {policies.map((p) => (
                          <tr key={p.policy_id}>
                            <td className="py-2 pr-2 font-semibold text-white">{p.name}</td>
                            <td className="py-2 pr-2 font-mono text-[11px]">{p.scope}</td>
                            <td className="py-2 pr-2 font-mono text-[11px] text-[#9ad0ff]">{p.resource_pattern}</td>
                            <td className="py-2 pr-2"><DecisionBadge compact decision={p.decision} /></td>
                            <td className="py-2 pr-2 tabular-nums">{p.priority}</td>
                            <td className="py-2">{p.is_active ? 'Yes' : 'No'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section className="ag-panel p-4">
                <h3 className="mb-2 text-sm font-bold text-white">Detected Policy Conflicts</h3>
                {!conflicts || conflicts.length === 0 ? (
                  <PanelNotice kind="ok" title="No Phase 3 Conflicts Detected" message="Zero conflicts reported by GET /api/v1/security/policy/conflicts." />
                ) : (
                  <ul className="space-y-2 text-xs">
                    {conflicts.map((c) => (
                      <li key={c.conflict_id} className="rounded-lg border border-[#ffaa00]/35 bg-[#ffaa00]/10 p-2.5 text-[#ffe3a3]">
                        <strong>{c.severity}</strong>: {c.policy_a_id} ↔ {c.policy_b_id} — {c.reason}
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="ag-panel p-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <h3 className="text-sm font-bold text-white">Runtime Protection History</h3>
                  {scopedAgents.length > 0 && (
                    <select
                      aria-label="Select agent for runtime history"
                      value={effectiveAgentId}
                      onChange={(e) => setSelectedAgentId(e.target.value)}
                      className="rounded-lg border border-white/15 bg-[#061428] px-2.5 py-1 text-xs text-white"
                    >
                      {scopedAgents.map((a) => (
                        <option key={a.agent_id} value={a.agent_id}>{a.agent_id}</option>
                      ))}
                    </select>
                  )}
                </div>
                {!runtimeHistory || runtimeHistory.decisions.length === 0 ? (
                  <PanelNotice kind="empty" title="No Runtime Protection Decisions in Memory" message="No /runtime/evaluate history recorded in memory for the selected agent." />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[540px] text-left text-xs">
                      <thead>
                        <tr className="border-b border-white/10 text-[10px] uppercase text-[#7ca4d4]">
                          <th className="py-1.5 pr-2">Time</th>
                          <th className="py-1.5 pr-2">Tool</th>
                          <th className="py-1.5 pr-2">Decision</th>
                          <th className="py-1.5">Reason</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-white/6">
                        {runtimeHistory.decisions.map((d) => (
                          <tr key={d.request_id}>
                            <td className="py-1.5 pr-2 text-[#a6bddb]">{formatUtcDateTime(d.evaluated_at)}</td>
                            <td className="py-1.5 pr-2 font-mono text-[#9ad0ff]">{d.tool_name}</td>
                            <td className="py-1.5 pr-2"><DecisionBadge compact decision={d.decision} /></td>
                            <td className="py-1.5 text-[#c4d6ef]">{d.reason}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      )}
    </div>
  );
}
