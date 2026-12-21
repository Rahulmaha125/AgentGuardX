import { useEffect, useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { DecisionBadge, PanelNotice, ReadOnlyBadge } from '../components/ui/Badges';
import { ScopeBar } from '../components/ui/ScopeBar';
import { useDashboard } from '../context/DashboardContext';
import { formatUtcDateTime } from '../lib/format';
import type {
  BehavioralBaselineResponse,
  RiskLevelResponse,
  ThreatAnalysisResponse,
  TrustEvaluationResponse,
  TrustHistoryResponse,
  TrustScoreResponse,
  TrustThresholdResponse,
} from '../types/api';

export function IdentityTrustPage() {
  const { client, ecosystem, selectedOrgId, scopedAgents } = useDashboard();
  const orgId = ecosystem === 'external' ? selectedOrgId : 'internal';
  const [selectedAgentId, setSelectedAgentId] = useState<string>('');
  const [thresholds, setThresholds] = useState<TrustThresholdResponse | null>(null);
  const [trustScore, setTrustScore] = useState<{ status: number | null; data: TrustScoreResponse | null; error: string | null } | null>(null);
  const [trustEval, setTrustEval] = useState<TrustEvaluationResponse | null>(null);
  const [trustHistory, setTrustHistory] = useState<TrustHistoryResponse | null>(null);
  const [riskLevel, setRiskLevel] = useState<RiskLevelResponse | null>(null);
  const [baseline, setBaseline] = useState<BehavioralBaselineResponse | null>(null);
  const [threats, setThreats] = useState<ThreatAnalysisResponse | null>(null);
  const [loading, setLoading] = useState(false);

  const effectiveAgentId =
    scopedAgents.some((a) => a.agent_id === selectedAgentId)
      ? selectedAgentId
      : scopedAgents[0]?.agent_id ?? '';

  useEffect(() => {
    const ac = new AbortController();
    void client.getTrustThresholds(ac.signal).then((res) => {
      if (res.ok && res.data) setThresholds(res.data);
    });
    return () => ac.abort();
  }, [client]);

  useEffect(() => {
    if (!effectiveAgentId || !orgId) {
      setTrustScore(null);
      setTrustEval(null);
      setTrustHistory(null);
      setRiskLevel(null);
      setBaseline(null);
      setThreats(null);
      return;
    }
    const ac = new AbortController();
    setLoading(true);
    // Strictly side-effect-free GET endpoints only (/risk/assess is omitted because it writes to SQLite).
    Promise.all([
      client.getTrustScore(orgId, effectiveAgentId, ac.signal),
      client.evaluateTrust(orgId, effectiveAgentId, ac.signal),
      client.getTrustHistory(orgId, effectiveAgentId, ac.signal),
      client.getRiskLevel(orgId, effectiveAgentId, ac.signal),
      client.getBehavioralBaseline(orgId, effectiveAgentId, ac.signal),
      client.getThreatDetections(orgId, effectiveAgentId, ac.signal),
    ])
      .then(([scoreR, evalR, histR, riskR, baseR, threatR]) => {
        if (ac.signal.aborted) return;
        setTrustScore({ status: scoreR.status, data: scoreR.data, error: scoreR.error });
        setTrustEval(evalR.ok ? evalR.data : null);
        setTrustHistory(histR.ok ? histR.data : null);
        setRiskLevel(riskR.ok ? riskR.data : null);
        setBaseline(baseR.ok ? baseR.data : null);
        setThreats(threatR.ok ? threatR.data : null);
      })
      .finally(() => {
        if (!ac.signal.aborted) setLoading(false);
      });
    return () => ac.abort();
  }, [client, orgId, effectiveAgentId]);

  return (
    <div className="space-y-4">
      <ScopeBar
        title="Identity & Trust Intelligence"
        subtitle="Read-only inspection of Phase 3 trust thresholds, trust context, behavioral baselines, and risk level."
        extra={<ReadOnlyBadge label="Read-Only · In-Memory State" />}
      />

      {/* Transparency Banner */}
      <div className="rounded-xl border border-[#00d5ff]/30 bg-[#00d5ff]/8 px-4 py-2.5 text-xs text-[#c7f2ff]">
        <strong>Informational Only:</strong> Per backend security design, trust never independently authorizes or blocks execution.
        Phase 3 trust, behavior, risk, and threat stores are held <strong>in memory</strong> (not persisted across restarts and not auto-seeded with registered agents). Mutating Phase 3 actions are disabled in this dashboard because <code className="font-mono text-[#70e6ff]">/api/v1/security/*</code> endpoints have no authentication checks.
      </div>

      {/* Trust Thresholds */}
      <section className="ag-panel p-4">
        <div className="mb-3 flex items-center gap-2">
          <ShieldCheck className="h-4.5 w-4.5 text-[#00d5ff]" />
          <h3 className="text-sm font-bold text-white">Configured Trust Score Thresholds</h3>
        </div>
        {!thresholds ? (
          <PanelNotice kind="empty" title="Thresholds Unavailable" message="Unable to reach GET /api/v1/security/trust/thresholds." />
        ) : (
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <div className="rounded-xl border border-[#00eba0]/35 bg-[#00eba0]/10 p-3">
              <div className="text-[10px] uppercase tracking-wider text-[#6ff7c9]">Trusted Min</div>
              <div className="mt-1 text-xl font-bold text-white tabular-nums">{thresholds.trusted_min.toFixed(2)}</div>
            </div>
            <div className="rounded-xl border border-[#00d5ff]/35 bg-[#00d5ff]/10 p-3">
              <div className="text-[10px] uppercase tracking-wider text-[#70e6ff]">Normal Min</div>
              <div className="mt-1 text-xl font-bold text-white tabular-nums">{thresholds.normal_min.toFixed(2)}</div>
            </div>
            <div className="rounded-xl border border-[#ffaa00]/35 bg-[#ffaa00]/10 p-3">
              <div className="text-[10px] uppercase tracking-wider text-[#ffd075]">Restricted Min</div>
              <div className="mt-1 text-xl font-bold text-white tabular-nums">{thresholds.restricted_min.toFixed(2)}</div>
            </div>
            <div className="rounded-xl border border-[#ff3b5c]/35 bg-[#ff3b5c]/10 p-3">
              <div className="text-[10px] uppercase tracking-wider text-[#ff9db0]">Suspicious Min</div>
              <div className="mt-1 text-xl font-bold text-white tabular-nums">{thresholds.suspicious_min.toFixed(2)}</div>
            </div>
          </div>
        )}
      </section>

      {/* Per-Agent Read-Only Inspector */}
      <section className="ag-panel p-4">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-white">Agent Identity & Trust Context Inspector</h3>
            <p className="text-[11px] text-[#8ca5c7]">
              Scope org key: <code className="font-mono text-[#70e6ff]">{orgId || 'none'}</code>
            </p>
          </div>
          {scopedAgents.length > 0 && (
            <select
              aria-label="Select agent to inspect"
              value={effectiveAgentId}
              onChange={(e) => setSelectedAgentId(e.target.value)}
              className="rounded-lg border border-white/15 bg-[#061428] px-3 py-1.5 text-xs text-white"
            >
              {scopedAgents.map((a) => (
                <option key={a.agent_id} value={a.agent_id}>
                  {a.name || a.agent_id} ({a.agent_id})
                </option>
              ))}
            </select>
          )}
        </div>

        {scopedAgents.length === 0 ? (
          <PanelNotice kind="empty" title="No Registered Agents in Scope" message="Select an authenticated ecosystem scope with registered agents to inspect." />
        ) : loading ? (
          <PanelNotice kind="loading" title="Querying read-only Phase 3 state…" />
        ) : (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {/* Trust Score */}
            <div className="rounded-xl border border-white/10 bg-[#031024]/70 p-4">
              <div className="mb-2 text-xs font-bold text-[#e2edff]">Trust Record</div>
              {trustScore?.data ? (
                <dl className="space-y-1.5 text-xs">
                  <div className="flex justify-between"><dt className="text-[#7ca4d4]">Score</dt><dd className="font-bold text-white tabular-nums">{trustScore.data.score.toFixed(3)}</dd></div>
                  <div className="flex justify-between"><dt className="text-[#7ca4d4]">Level</dt><dd><DecisionBadge compact status={trustScore.data.level} /></dd></div>
                  <div className="flex justify-between"><dt className="text-[#7ca4d4]">Change Reason</dt><dd>{trustScore.data.change_reason}</dd></div>
                  <div className="flex justify-between"><dt className="text-[#7ca4d4]">Updated By</dt><dd>{trustScore.data.updated_by}</dd></div>
                  <div className="flex justify-between"><dt className="text-[#7ca4d4]">Updated At</dt><dd>{formatUtcDateTime(trustScore.data.updated_at)}</dd></div>
                  <div className="pt-1 text-[11px] text-[#9fb7d6]">{trustScore.data.reason}</div>
                </dl>
              ) : (
                <p className="text-xs text-[#8ca5c7]">
                  {trustScore?.status === 404
                    ? `No trust record initialized in memory for '${effectiveAgentId}' in '${orgId}'.`
                    : trustScore?.error || 'Trust record unavailable.'}
                </p>
              )}

              {trustEval && (
                <div className="mt-3 border-t border-white/8 pt-2.5 text-[11px] text-[#a6bddb]">
                  Eval context: <strong>{trustEval.level}</strong> (score {trustEval.score.toFixed(2)}, history {trustEval.history_count}, degradations {trustEval.degradation_count}, recoveries {trustEval.recovery_count})
                </div>
              )}
            </div>

            {/* Risk Level & Behavioral Baseline */}
            <div className="space-y-4">
              <div className="rounded-xl border border-white/10 bg-[#031024]/70 p-4">
                <div className="mb-2 text-xs font-bold text-[#e2edff]">Dynamic Risk Level (GET /risk/level)</div>
                {riskLevel ? (
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="text-[#a6bddb]">
                      Level: <strong className="text-white uppercase">{riskLevel.level ?? 'Not assessed'}</strong>
                    </span>
                    <span className={`rounded px-2 py-0.5 text-[10px] font-semibold ${riskLevel.cold_start ? 'bg-[#ffaa00]/16 text-[#ffd075]' : 'bg-[#00eba0]/16 text-[#4ef7bf]'}`}>
                      {riskLevel.cold_start ? 'Cold Start' : 'Assessed'}
                    </span>
                  </div>
                ) : (
                  <p className="text-xs text-[#8ca5c7]">Unavailable</p>
                )}
                <p className="mt-1.5 text-[10px] text-[#6f89ab]">
                  Note: <code>/risk/assess</code> is intentionally not invoked automatically because that GET handler writes an audit event to SQLite.
                </p>
              </div>

              <div className="rounded-xl border border-white/10 bg-[#031024]/70 p-4">
                <div className="mb-2 text-xs font-bold text-[#e2edff]">Behavioral Baseline</div>
                {baseline ? (
                  <dl className="space-y-1 text-xs">
                    <div className="flex justify-between"><dt className="text-[#7ca4d4]">Total Events</dt><dd className="tabular-nums font-semibold">{baseline.total_events}</dd></div>
                    <div className="flex justify-between"><dt className="text-[#7ca4d4]">Tools Tracked</dt><dd>{Object.keys(baseline.tool_baselines).length}</dd></div>
                    <div className="flex justify-between"><dt className="text-[#7ca4d4]">Delegations Tracked</dt><dd>{Object.keys(baseline.delegation_baselines).length}</dd></div>
                    <div className="flex justify-between"><dt className="text-[#7ca4d4]">Updated</dt><dd>{formatUtcDateTime(baseline.updated_at)}</dd></div>
                  </dl>
                ) : (
                  <p className="text-xs text-[#8ca5c7]">No in-memory behavioral baseline recorded for this agent.</p>
                )}
              </div>

              <div className="rounded-xl border border-white/10 bg-[#031024]/70 p-4">
                <div className="mb-2 text-xs font-bold text-[#e2edff]">Cached Threat Detections</div>
                {threats && threats.detections.length > 0 ? (
                  <ul className="space-y-1 text-xs text-[#ffd1da]">
                    {threats.detections.map((d) => (
                      <li key={d.detection_id}>{d.threat_type} ({d.severity}) — {d.reason}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-[#8ca5c7]">Zero cached threat detections in memory for this agent.</p>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Trust History */}
        {trustHistory && trustHistory.history.length > 0 && (
          <div className="mt-4 overflow-x-auto border-t border-white/10 pt-3">
            <div className="mb-2 text-xs font-bold text-white">Trust Score History</div>
            <table className="w-full min-w-[460px] text-left text-xs">
              <thead>
                <tr className="border-b border-white/10 text-[10px] uppercase text-[#7ca4d4]">
                  <th className="py-1.5 pr-2">Updated</th>
                  <th className="py-1.5 pr-2">Score</th>
                  <th className="py-1.5 pr-2">Level</th>
                  <th className="py-1.5 pr-2">Reason</th>
                  <th className="py-1.5">By</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/6">
                {trustHistory.history.map((h, i) => (
                  <tr key={`${h.updated_at}-${i}`}>
                    <td className="py-1.5 pr-2 text-[#a6bddb]">{formatUtcDateTime(h.updated_at)}</td>
                    <td className="py-1.5 pr-2 font-mono font-semibold text-white">{h.score.toFixed(3)}</td>
                    <td className="py-1.5 pr-2">{h.level}</td>
                    <td className="py-1.5 pr-2 text-[#c4d6ef]">{h.reason}</td>
                    <td className="py-1.5 text-[#8ca5c7]">{h.updated_by}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
