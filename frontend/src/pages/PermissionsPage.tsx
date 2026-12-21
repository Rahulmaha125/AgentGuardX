import { useMemo } from 'react';
import { Check, Lock, Minus } from 'lucide-react';
import { DecisionBadge, PanelNotice, ReadOnlyBadge } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';

export function PermissionsPage() {
  const { ecosystem, selectedOrgId, scopedAgents, scopedEvents, organizations, scopeData, setActivePage } = useDashboard();

  const isExternal = ecosystem === 'external';
  const authRequired = isExternal && (organizations?.kind === 'auth' || scopeData.overview?.kind === 'auth');

  // Union of all tools exposed on registered agents in the active scope
  const allTools = useMemo(() => {
    const set = new Set<string>();
    for (const a of scopedAgents) {
      for (const t of a.allowed_tools ?? []) set.add(t);
    }
    return Array.from(set).sort();
  }, [scopedAgents]);

  // Observed delegated effective resources strictly from scoped delegation audit events
  const observedDelegated = useMemo(() => {
    const map = new Map<string, Set<string>>();
    for (const ev of scopedEvents) {
      if (ev.event_type !== 'delegation' || !ev.child_agent_id) continue;
      const eff = ev.metadata?.effective_resources;
      if (!Array.isArray(eff)) continue;
      let set = map.get(ev.child_agent_id);
      if (!set) {
        set = new Set();
        map.set(ev.child_agent_id, set);
      }
      for (const r of eff) if (typeof r === 'string') set.add(r);
    }
    return map;
  }, [scopedEvents]);

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Permissions & Tool Access Matrix"
        subtitle={
          isExternal
            ? `Read-only tool allow-lists for external organization '${selectedOrgId || 'none'}'.`
            : 'Read-only tool allow-lists for internal AgentGuard agents.'
        }
        extra={<ReadOnlyBadge label="Read-Only · No Editor API" />}
      />

      {/* Explicit Backend Limitation Notice */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#1982ff]/30 bg-[#1677ff]/10 px-4 py-3 text-xs text-[#cfe2ff]">
        <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00d5ff]" />
        <div>
          <strong>API Scope Limitation:</strong> Existing backend APIs expose each agent&apos;s <code className="font-mono text-[#70e6ff]">allowed_tools</code> array only. Full <code className="font-mono text-[#70e6ff]">PermissionRegistry</code> grants, scopes (<code className="font-mono">tool:execute</code>, <code className="font-mono">agent:delegate</code>), parameter constraints, and mutation endpoints are not exposed. Editing is intentionally disabled.
        </div>
      </div>

      {authRequired ? (
        <PanelNotice
          kind="auth"
          title="Admin Key Required"
          message="External agent permission lists require X-AgentGuard-Admin-Key in Settings."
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
      ) : scopedAgents.length === 0 ? (
        <PanelNotice kind="empty" title="No Agents Available" message="No registered agents found in the active ecosystem scope." />
      ) : (
        <>
          {/* Matrix Table */}
          <section className="ag-panel p-4">
            <h3 className="mb-3 text-sm font-bold text-white">Allowed Tools Matrix ({scopedAgents.length} agents × {allTools.length} tools)</h3>
            {allTools.length === 0 ? (
              <PanelNotice kind="empty" title="No Allowed Tools Declared" message="All agents in this scope declare empty allowed_tools lists." />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[600px] border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                      <th className="py-2 pr-3 sticky left-0 bg-[#07162b]">Agent</th>
                      <th className="py-2 pr-3">Status</th>
                      {allTools.map((tool) => (
                        <th key={tool} className="px-2 py-2 text-center font-mono normal-case text-[#9ad0ff]">
                          {tool}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/6">
                    {scopedAgents.map((agent) => {
                      const allowedSet = new Set(agent.allowed_tools ?? []);
                      return (
                        <tr key={agent.agent_id} className="hover:bg-[#1677ff]/8">
                          <td className="py-2.5 pr-3 font-mono text-[11px] font-semibold text-white whitespace-nowrap sticky left-0 bg-[#07162b]">
                            {agent.agent_id}
                          </td>
                          <td className="py-2.5 pr-3">
                            <DecisionBadge compact status={agent.connection_status ?? agent.status} />
                          </td>
                          {allTools.map((tool) => (
                            <td key={tool} className="px-2 py-2.5 text-center">
                              {allowedSet.has(tool) ? (
                                <span
                                  className="inline-flex h-6 w-6 items-center justify-center rounded-md border border-[#00eba0]/40 bg-[#00eba0]/14 text-[#00eba0]"
                                  title={`${agent.agent_id} declares '${tool}' in allowed_tools`}
                                >
                                  <Check className="h-3.5 w-3.5" />
                                </span>
                              ) : (
                                <span
                                  className="inline-flex h-6 w-6 items-center justify-center rounded-md text-slate-600"
                                  title={`Not in allowed_tools (default-deny)`}
                                >
                                  <Minus className="h-3.5 w-3.5" />
                                </span>
                              )}
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {/* Observed Delegated Resources */}
          <section className="ag-panel p-4">
            <h3 className="mb-1 text-sm font-bold text-white">Observed Delegated Effective Resources</h3>
            <p className="mb-3 text-[11px] text-[#8ca5c7]">
              Extracted from persisted <code className="font-mono">delegation</code> audit records (<code className="font-mono">metadata.effective_resources</code>).
            </p>
            {observedDelegated.size === 0 ? (
              <PanelNotice kind="empty" title="No Delegated Grants Observed" message="No delegation audit events with effective_resources exist in the current scope." />
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
                {Array.from(observedDelegated.entries()).map(([agentId, resources]) => (
                  <div key={agentId} className="rounded-xl border border-white/10 bg-[#031024]/70 p-3">
                    <div className="font-mono text-xs font-bold text-white">{agentId}</div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {Array.from(resources).sort().map((r) => (
                        <span key={r} className="rounded bg-[#00eba0]/14 border border-[#00eba0]/30 px-1.5 py-0.5 font-mono text-[10px] text-[#6ff7c9]">
                          {r}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
