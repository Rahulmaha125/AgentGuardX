import { AlertTriangle, ServerOff } from 'lucide-react';
import { AgentEcosystemGraph } from '../components/dashboard/AgentEcosystemGraph';
import { AnalyticsWidget } from '../components/dashboard/AnalyticsWidget';
import { CommunicationPanel } from '../components/dashboard/CommunicationPanel';
import { KpiRow } from '../components/dashboard/KpiRow';
import { RecentAuditWidget } from '../components/dashboard/RecentAuditWidget';
import { SecurityAlertsWidget } from '../components/dashboard/SecurityAlertsWidget';
import { useDashboard } from '../context/DashboardContext';

export function DashboardPage() {
  const {
    ecosystem,
    setEcosystem,
    selectedOrgId,
    setSelectedOrgId,
    organizations,
    timeWindow,
    setTimeWindow,
    health,
    scopeData,
    scopedAgents,
    scopedEvents,
    scopedMetrics,
    scopedAlerts,
    refreshing,
    adminKey,
    demoKey,
    setActivePage,
    navigateToAudit,
  } = useDashboard();

  const backendOffline = health !== null && !health.ok;
  const internalBffUnconfigured =
    ecosystem === 'internal' && scopeData.audit?.status === 503;
  const auditAuthError = scopeData.audit?.kind === 'auth';
  const overviewAuthError =
    ecosystem === 'external' &&
    (organizations?.kind === 'auth' || scopeData.overview?.kind === 'auth');
  const externalAdminKeyLocked = ecosystem === 'external' && overviewAuthError;
  const panelAuthRequired = auditAuthError || externalAdminKeyLocked;
  const hasManualInternalKey =
    ecosystem === 'internal' && Boolean(adminKey.trim() || demoKey.trim());

  const activeOrgs =
    organizations?.ok && organizations.data
      ? organizations.data.filter((o) => o.active)
      : [];

  return (
    <div className="space-y-4">
      {/* Backend Offline / Auth Notices */}
      {backendOffline && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#ff3b5c]/45 bg-[#ff3b5c]/12 px-4 py-2.5 text-xs text-[#ffd1da]">
          <div className="flex items-center gap-2">
            <ServerOff className="h-4 w-4 text-[#ff5c77]" />
            <span>
              <strong>Backend Disconnected:</strong> {health?.error || 'FastAPI backend is unreachable.'}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setActivePage('settings')}
            className="rounded-md border border-[#ff3b5c]/50 px-2.5 py-1 text-[11px] font-semibold hover:bg-[#ff3b5c]/20"
          >
            Check Settings
          </button>
        </div>
      )}

      {!backendOffline && internalBffUnconfigured && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#00d5ff]/40 bg-[#00d5ff]/10 px-4 py-2.5 text-xs text-[#c7f2ff]">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-[#00d5ff]" />
            <span>
              <strong>Server-Side Credential Missing:</strong> Set{' '}
              <code className="font-mono text-[#70e6ff]">AGENTGUARD_DEMO_EXECUTION_KEY</code>{' '}
              in Vercel Environment Variables (no <code className="font-mono">VITE_</code> prefix) to enable keyless public read-only internal audit logs.
            </span>
          </div>
        </div>
      )}

      {!backendOffline && !internalBffUnconfigured && auditAuthError && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#ffaa00]/40 bg-[#ffaa00]/10 px-4 py-2.5 text-xs text-[#ffe3a3]">
          <div className="flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-[#ffaa00]" />
            <span>
              {ecosystem === 'internal'
                ? hasManualInternalKey
                  ? 'Manual internal credential override failed authentication (HTTP 401). Clear the Demo/Admin Key in Settings to use server-side read-only access.'
                  : 'Internal read authentication failed (HTTP 401). Open https://agent-guard-x.vercel.app directly (not an SSO-protected preview URL) and check server-side config.'
                : 'External ecosystem organizations, agents, and audit records require X-AgentGuard-Admin-Key in Settings.'}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setActivePage('settings')}
            className="rounded-md border border-[#ffaa00]/50 px-2.5 py-1 text-[11px] font-semibold text-[#ffe3a3] hover:bg-[#ffaa00]/20"
          >
            Open Settings
          </button>
        </div>
      )}

      {/* Row 1: 6 KPI Cards */}
      <KpiRow
        metrics={scopedMetrics}
        events={scopedEvents}
        timeWindow={timeWindow}
        loading={refreshing && scopedMetrics === null}
        errorLabel={
          internalBffUnconfigured
            ? 'Server env not configured'
            : externalAdminKeyLocked || (auditAuthError && ecosystem === 'external')
              ? 'Admin key required'
              : auditAuthError
                ? hasManualInternalKey
                  ? 'Key override rejected'
                  : 'Auth blocked (check URL)'
                : backendOffline
                  ? 'Backend offline'
                  : scopeData.audit?.error
        }
      />

      {/* Row 2: Agent Ecosystem Graph (~64%) + Communication & Delegation (~36%) */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1.68fr_1fr]">
        <AgentEcosystemGraph
          ecosystem={ecosystem}
          onChangeEcosystem={setEcosystem}
          organizations={activeOrgs}
          selectedOrgId={selectedOrgId}
          onSelectOrg={setSelectedOrgId}
          agents={scopedAgents}
          events={scopedEvents}
          loading={refreshing}
          authRequired={overviewAuthError}
          errorMessage={
            scopeData.overview && !scopeData.overview.ok && scopeData.overview.kind !== 'auth'
              ? scopeData.overview.error
              : null
          }
          onGoSettings={() => setActivePage('settings')}
        />
        <CommunicationPanel
          events={scopedEvents}
          loading={refreshing}
          authRequired={panelAuthRequired}
          onInspectRequest={(rid) => navigateToAudit(rid)}
        />
      </div>

      {/* Row 3: Security Analytics | Recent Audit Logs | Security Alerts */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 2xl:grid-cols-[minmax(0,1.2fr)_minmax(0,1.1fr)_minmax(0,0.95fr)]">
        <div className="min-w-0">
          <AnalyticsWidget
            events={scopedEvents}
            timeWindow={timeWindow}
            onChangeWindow={setTimeWindow}
            authRequired={panelAuthRequired}
            onViewAll={() => setActivePage('analytics')}
          />
        </div>
        <div className="min-w-0">
          <RecentAuditWidget
            events={scopedEvents}
            ecosystem={ecosystem}
            authRequired={panelAuthRequired}
            onViewAll={() => setActivePage('audit-logs')}
            onSelectRequest={(rid) => navigateToAudit(rid)}
          />
        </div>
        <div className="min-w-0 lg:col-span-2 2xl:col-span-1">
          <SecurityAlertsWidget
            alerts={scopedAlerts}
            authRequired={panelAuthRequired}
            onViewAll={() => setActivePage('security-alerts')}
            onSelectRequest={(rid) => navigateToAudit(rid)}
          />
        </div>
      </div>

      {/* Transparency footnote when audit window is truncated */}
      {scopeData.audit?.ok && scopeData.audit.data?.truncated && (
        <div className="text-right text-[10.5px] text-[#7391b8]">
          Showing latest {scopedEvents.length.toLocaleString()} of {scopeData.audit.data.total_count.toLocaleString()} scoped audit events for client-side charts; KPI totals reflect all persisted scoped events returned by the backend.
        </div>
      )}
    </div>
  );
}
