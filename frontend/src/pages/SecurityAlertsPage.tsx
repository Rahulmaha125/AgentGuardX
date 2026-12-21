import { useEffect, useState } from 'react';
import { AlertTriangle, Info, ShieldAlert } from 'lucide-react';
import { DecisionBadge, PanelNotice, ReadOnlyBadge, SeverityBadge } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { formatUtcDateTime } from '../lib/format';
import type { ThreatDetection } from '../types/api';

export function SecurityAlertsPage() {
  const { client, ecosystem, selectedOrgId, scopedAgents, scopedAlerts, scopeData, setActivePage, navigateToAudit } = useDashboard();
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'HIGH' | 'MEDIUM' | 'INFO'>('ALL');
  const [threatDetections, setThreatDetections] = useState<ThreatDetection[]>([]);

  const orgId = ecosystem === 'external' ? selectedOrgId : 'internal';
  const authError = scopeData.audit?.kind === 'auth';

  // Read-only poll of cached Phase 3 threat detections for agents in active scope
  useEffect(() => {
    if (scopedAgents.length === 0 || !orgId) {
      setThreatDetections([]);
      return;
    }
    const ac = new AbortController();
    Promise.all(
      scopedAgents.slice(0, 15).map((a) => client.getThreatDetections(orgId, a.agent_id, ac.signal)),
    ).then((results) => {
      if (ac.signal.aborted) return;
      const merged: ThreatDetection[] = [];
      for (const r of results) {
        if (r.ok && r.data) merged.push(...r.data.detections);
      }
      setThreatDetections(merged);
    });
    return () => ac.abort();
  }, [client, orgId, scopedAgents]);

  const high = scopedAlerts.filter((a) => a.severity === 'HIGH').length;
  const medium = scopedAlerts.filter((a) => a.severity === 'MEDIUM').length;
  const info = scopedAlerts.filter((a) => a.severity === 'INFO').length;

  const visible = scopedAlerts.filter(
    (a) => severityFilter === 'ALL' || a.severity === severityFilter,
  );

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Security Alerts & Threat Events"
        subtitle="Alerts derived deterministically from real SQLite audit records (no persisted alert lifecycle/acknowledge endpoint exists)."
        extra={<ReadOnlyBadge label="Derived · Read-Only" />}
      />

      {/* Severity Counters */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div className="ag-panel border-[#ff3b5c]/35 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#ff9db0]">
            <ShieldAlert className="h-4 w-4 text-[#ff3b5c]" /> HIGH Severity
          </div>
          <div className="mt-1 text-2xl font-bold text-white tabular-nums">
            {authError ? 'Unavailable' : high}
          </div>
        </div>
        <div className="ag-panel border-[#ffaa00]/35 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#ffd075]">
            <AlertTriangle className="h-4 w-4 text-[#ffaa00]" /> MEDIUM Severity
          </div>
          <div className="mt-1 text-2xl font-bold text-white tabular-nums">
            {authError ? 'Unavailable' : medium}
          </div>
        </div>
        <div className="ag-panel border-[#00d5ff]/35 p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-[#70e6ff]">
            <Info className="h-4 w-4 text-[#00d5ff]" /> INFO / System Errors
          </div>
          <div className="mt-1 text-2xl font-bold text-white tabular-nums">
            {authError ? 'Unavailable' : info}
          </div>
        </div>
      </div>

      {/* Audit-Derived Alerts Table */}
      <section className="ag-panel p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-bold text-white">Classified Audit Alerts ({visible.length})</h3>
          <div className="inline-flex rounded-lg border border-white/12 bg-[#041022] p-0.5 text-[11px]">
            {(['ALL', 'HIGH', 'MEDIUM', 'INFO'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`rounded-md px-2.5 py-1 font-semibold ${
                  severityFilter === sev ? 'bg-[#1677ff] text-white' : 'text-[#8ca5c7] hover:text-white'
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
        </div>

        {authError ? (
          <PanelNotice
            kind="auth"
            title="Session Key Required"
            message={`Provide ${ecosystem === 'internal' ? 'a Demo or Admin Key' : 'an Admin Key'} in Settings to inspect alerts.`}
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
        ) : visible.length === 0 ? (
          <PanelNotice
            kind="ok"
            title="No Security Alerts Found"
            message="Zero matching BLOCK, REQUIRE_APPROVAL, revoked, or error events exist in this scope."
          />
        ) : (
          <div className="space-y-2">
            {visible.map((al) => (
              <div
                key={al.id}
                className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-white/10 bg-[#031024]/70 p-3 text-xs"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={al.severity} />
                    <span className="font-bold text-white">{al.title}</span>
                    <span className="font-mono text-[10.5px] text-[#7ca4d4]">({al.type})</span>
                  </div>
                  <p className="text-[#c4d6ef]">{al.description}</p>
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[10.5px] text-[#8ca5c7]">
                    <span>Agent: <strong className="font-mono text-white">{al.agentId}</strong></span>
                    <span>Tool/Action: <code className="font-mono text-[#9ad0ff]">{al.toolOrAction}</code></span>
                    <span>Timestamp: {formatUtcDateTime(al.timestamp)}</span>
                    <button
                      type="button"
                      onClick={() => navigateToAudit(al.requestId)}
                      className="font-mono text-[#70e6ff] hover:underline"
                    >
                      Trace: {al.requestId}
                    </button>
                  </div>
                </div>
                <DecisionBadge compact decision={al.decision} status={al.status} />
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Phase 3 In-Memory Threat Detections */}
      <section className="ag-panel p-4">
        <h3 className="mb-1 text-sm font-bold text-white">Phase 3 Cached Threat Detections</h3>
        <p className="mb-3 text-[11px] text-[#8ca5c7]">
          Read-only view of <code className="font-mono">GET /api/v1/security/threat/detections</code> (in-memory only; populated only after anomaly detection runs).
        </p>
        {threatDetections.length === 0 ? (
          <PanelNotice kind="empty" title="No Cached Threat Detections" message="Zero threat detections are currently stored in memory for agents in this scope." />
        ) : (
          <div className="space-y-2">
            {threatDetections.map((d) => (
              <div key={d.detection_id} className="rounded-xl border border-[#ff3b5c]/30 bg-[#ff3b5c]/10 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-white">{d.threat_type}</span>
                  <SeverityBadge severity={d.severity} />
                </div>
                <p className="mt-1 text-[#ffd1da]">{d.reason}</p>
                <div className="mt-1 text-[10.5px] text-[#b4c8e2]">
                  Agent: {d.agent_id} · Confidence: {(d.confidence * 100).toFixed(0)}% · {formatUtcDateTime(d.detected_at)}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
