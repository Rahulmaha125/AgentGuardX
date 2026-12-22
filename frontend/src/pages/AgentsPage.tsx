import { useEffect, useMemo, useState } from 'react';
import { Bot, Building2, Plug, Search, Settings2 } from 'lucide-react';
import { ManageExternalAgentsPanel } from '../components/agents/ManageExternalAgentsPanel';
import { DecisionBadge, PanelNotice, ReadOnlyBadge } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { formatUtcDateTime } from '../lib/format';

export function AgentsPage() {
  const {
    ecosystem,
    selectedOrgId,
    setSelectedOrgId,
    organizations,
    adapters,
    scopedAgents,
    scopedEvents,
    scopeData,
    setActivePage,
    client,
    adminKey,
    refreshAll,
  } = useDashboard();
  const [tab, setTab] = useState<'registry' | 'adapters' | 'manage'>('registry');
  const [query, setQuery] = useState('');

  const isExternal = ecosystem === 'external';
  useEffect(() => {
    if (!isExternal && tab === 'manage') {
      setTab('registry');
    }
  }, [isExternal, tab]);

  const eventCounts = useMemo(() => {
    const m = new Map<string, number>();
    for (const ev of scopedEvents) {
      m.set(ev.agent_id, (m.get(ev.agent_id) ?? 0) + 1);
    }
    return m;
  }, [scopedEvents]);

  const filteredAgents = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return scopedAgents;
    return scopedAgents.filter(
      (a) =>
        a.agent_id.toLowerCase().includes(q) ||
        (a.name ?? '').toLowerCase().includes(q) ||
        (a.role ?? '').toLowerCase().includes(q),
    );
  }, [scopedAgents, query]);

  const authRequired = isExternal && (organizations?.kind === 'auth' || scopeData.overview?.kind === 'auth');
  const activeOrgs = organizations?.ok && organizations.data ? organizations.data : [];
  const adapterList = adapters?.ok && adapters.data ? adapters.data : [];
  const adminKeySet = Boolean(adminKey.trim());

  return (
    <div>
      <ScopeBar
        title="Agent Registry & Status"
        subtitle={
          isExternal
            ? `Isolated external organization agents${selectedOrgId ? ` for '${selectedOrgId}'` : ''}. Never mixed with internal agents.`
            : 'Core internal agents from SecurityBaseline.agent_registry (strictly read-only).'
        }
        extra={isExternal && tab === 'manage' ? undefined : <ReadOnlyBadge />}
      />

      {/* Tabs */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex flex-wrap rounded-lg border border-white/12 bg-[#041022] p-0.5">
          <button
            type="button"
            onClick={() => setTab('registry')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === 'registry' ? 'bg-[#1677ff] text-white' : 'text-[#8ca5c7] hover:text-white'
            }`}
          >
            {isExternal ? <Building2 className="h-3.5 w-3.5" /> : <Bot className="h-3.5 w-3.5" />}
            {isExternal ? 'External Agents' : 'Internal Agents'} ({scopedAgents.length})
          </button>
          <button
            type="button"
            onClick={() => setTab('adapters')}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
              tab === 'adapters' ? 'bg-[#1677ff] text-white' : 'text-[#8ca5c7] hover:text-white'
            }`}
          >
            <Plug className="h-3.5 w-3.5" />
            Server Tool Adapters ({adapterList.length})
          </button>
          {isExternal && (
            <button
              type="button"
              onClick={() => setTab('manage')}
              className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-semibold ${
                tab === 'manage' ? 'bg-[#7c3aed] text-white' : 'text-[#c4b5fd] hover:text-white'
              }`}
            >
              <Settings2 className="h-3.5 w-3.5" />
              Manage AI Agents
            </button>
          )}
        </div>

        {tab === 'registry' && (
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#7ca4d4]" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search agent ID, name, role…"
              className="w-64 rounded-lg border border-white/15 bg-[#061428] py-1.5 pl-8 pr-3 text-xs text-white placeholder-[#6f89ab] focus:border-[#00d5ff] focus:outline-none"
            />
          </div>
        )}
      </div>

      {tab === 'manage' && isExternal ? (
        <ManageExternalAgentsPanel
          client={client}
          adminKeySet={adminKeySet}
          selectedOrgId={selectedOrgId}
          organizations={activeOrgs}
          adapters={adapterList}
          onOpenSettings={() => setActivePage('settings')}
          onSelectOrg={setSelectedOrgId}
          onRefresh={refreshAll}
        />
      ) : tab === 'registry' ? (
        authRequired ? (
          <PanelNotice
            kind="auth"
            title="Admin Key Required"
            message="External organizations and agent registries require X-AgentGuard-Admin-Key configured in Settings."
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
        ) : scopeData.overview && !scopeData.overview.ok ? (
          <PanelNotice kind="error" title="Registry Unavailable" message={scopeData.overview.error ?? 'Failed to load agents'} />
        ) : (
          <div className="space-y-4">
            {/* External org summary strip */}
            {isExternal && activeOrgs.length > 0 && (
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {activeOrgs.map((org) => (
                  <div
                    key={org.organization_id}
                    className={`rounded-xl border px-4 py-3 text-xs ${
                      org.organization_id === selectedOrgId
                        ? 'border-[#a855f7]/60 bg-[#a855f7]/14'
                        : 'border-white/10 bg-[#071529]/80'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-bold text-white">{org.name}</span>
                      <DecisionBadge compact status={org.active ? 'active' : 'revoked'} />
                    </div>
                    <div className="mt-0.5 font-mono text-[10.5px] text-[#c4b5fd]">{org.organization_id}</div>
                    <div className="mt-2 flex gap-4 text-[11px] text-[#b4c8e2]">
                      <span>Total: <strong className="text-white">{org.total_agents}</strong></span>
                      <span>Active: <strong className="text-[#4ef7bf]">{org.active_agents}</strong></span>
                    </div>
                  </div>
                ))}
              </div>
            )}

            {filteredAgents.length === 0 ? (
              <PanelNotice kind="empty" title="No Agents Found" message="No registered agents match the active scope or search query." />
            ) : (
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
                {filteredAgents.map((agent) => {
                  const status = agent.connection_status ?? agent.status ?? 'unknown';
                  const tools = agent.allowed_tools ?? [];
                  return (
                    <article
                      key={`${agent.organization_id ?? 'internal'}:${agent.agent_id}`}
                      className={`ag-panel flex flex-col justify-between p-4 ${
                        isExternal ? 'border-[#a855f7]/35' : ''
                      }`}
                    >
                      <div>
                        <div className="flex items-start justify-between gap-2">
                          <div className="min-w-0">
                            <h3 className="truncate text-sm font-bold text-white">
                              {agent.name || agent.agent_id}
                            </h3>
                            <p className="truncate font-mono text-[11px] text-[#7ca4d4]">{agent.agent_id}</p>
                          </div>
                          <DecisionBadge compact status={status} />
                        </div>

                        <dl className="mt-3 space-y-1 text-[11.5px] text-[#c4d6ef]">
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#7ca4d4]">Role</dt>
                            <dd className="truncate">{agent.role || 'Unavailable'}</dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#7ca4d4]">Ecosystem</dt>
                            <dd className={isExternal ? 'text-[#d8b4fe]' : 'text-[#67e8f9]'}>
                              {isExternal ? `external:${agent.organization_id || selectedOrgId}` : 'internal'}
                            </dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#7ca4d4]">Framework</dt>
                            <dd className="text-[#6f89ab]">Unavailable</dd>
                          </div>
                          <div className="flex justify-between gap-2">
                            <dt className="text-[#7ca4d4]">Recorded Events</dt>
                            <dd className="tabular-nums font-semibold">
                              {scopeData.audit?.ok ? (eventCounts.get(agent.agent_id) ?? 0) : 'Unavailable'}
                            </dd>
                          </div>
                          {isExternal && (
                            <>
                              <div className="flex justify-between gap-2">
                                <dt className="text-[#7ca4d4]">Registered</dt>
                                <dd className="truncate">{formatUtcDateTime(agent.registered_at)}</dd>
                              </div>
                              <div className="flex justify-between gap-2">
                                <dt className="text-[#7ca4d4]">Last Auth</dt>
                                <dd className="truncate">{formatUtcDateTime(agent.last_authenticated_at)}</dd>
                              </div>
                              {agent.revoked_at && (
                                <div className="flex justify-between gap-2">
                                  <dt className="text-[#ff7c94]">Revoked At</dt>
                                  <dd className="truncate text-[#ff9db0]">{formatUtcDateTime(agent.revoked_at)}</dd>
                                </div>
                              )}
                            </>
                          )}
                        </dl>
                      </div>

                      <div className="mt-3 border-t border-white/8 pt-2.5">
                        <div className="mb-1 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                          Allowed Tools ({tools.length})
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {tools.length > 0 ? (
                            tools.map((t) => (
                              <span
                                key={t}
                                className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                                  isExternal
                                    ? 'bg-[#a855f7]/18 text-[#e2c6ff]'
                                    : 'bg-[#1677ff]/20 text-[#9ad0ff]'
                                }`}
                              >
                                {t}
                              </span>
                            ))
                          ) : (
                            <span className="text-[11px] text-[#6f89ab]">None allowed</span>
                          )}
                        </div>
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </div>
        )
      ) : (
        /* Registered Server-Side External Tool Adapters */
        <div className="space-y-3">
          {!adapters?.ok || !adapters.data ? (
            <PanelNotice kind="error" title="Adapters Unavailable" message={adapters?.error ?? 'Could not fetch /api/v1/external/adapters.'} />
          ) : adapters.data.length === 0 ? (
            <PanelNotice kind="empty" title="No Tool Adapters Registered" />
          ) : (
            adapters.data.map((ad) => (
              <div key={ad.tool_name} className="ag-panel p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-mono text-sm font-bold text-[#70e6ff]">{ad.tool_name}</div>
                  <DecisionBadge compact status="active" decision={ad.execution_status.toUpperCase()} />
                </div>
                <p className="mt-1 text-xs text-[#c4d6ef]">{ad.description}</p>
                <div className="mt-2 text-[11px] text-[#8ca5c7]">
                  Allowed Organizations:{' '}
                  <strong className="text-white">
                    {ad.allowed_organizations && ad.allowed_organizations.length > 0
                      ? ad.allowed_organizations.join(', ')
                      : 'Any authorized organization'}
                  </strong>
                </div>
                <details className="mt-3">
                  <summary className="cursor-pointer text-[11px] font-semibold text-[#70e6ff] hover:underline">
                    View Input JSON Schema
                  </summary>
                  <pre className="mt-2 overflow-auto rounded-lg border border-white/10 bg-[#020914] p-3 font-mono text-[10.5px] text-[#bfe0ff]">
                    {JSON.stringify(ad.input_schema, null, 2)}
                  </pre>
                </details>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
