import { useMemo, useState } from 'react';
import { ArrowDown, GitBranch } from 'lucide-react';
import { buildDelegationTraces } from '../../lib/analytics';
import { formatAgentLabel, formatDurationSpan, formatShortId, formatUtcTime } from '../../lib/format';
import type { AuditEvent } from '../../types/api';
import { DecisionBadge, PanelNotice } from '../ui/Badges';

export function CommunicationPanel({
  events,
  loading,
  authRequired,
  onInspectRequest,
}: {
  events: AuditEvent[];
  loading: boolean;
  authRequired?: boolean;
  onInspectRequest: (requestId: string) => void;
}) {
  const traces = useMemo(() => buildDelegationTraces(events), [events]);
  const [selectedReqId, setSelectedReqId] = useState<string>('');

  const activeTrace =
    traces.find((t) => t.requestId === selectedReqId) ?? traces[0] ?? null;

  return (
    <section className="ag-panel flex flex-col p-4" data-testid="communication-panel">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <GitBranch className="h-4.5 w-4.5 shrink-0 text-[#00d5ff]" />
          <h2 className="truncate text-[15px] font-bold text-white">Agent Communication & Delegation</h2>
        </div>

        {traces.length > 0 && (
          <select
            aria-label="Select delegation trace"
            value={activeTrace?.requestId ?? ''}
            onChange={(e) => setSelectedReqId(e.target.value)}
            className="max-w-[140px] rounded-lg border border-white/15 bg-[#061428] px-2 py-1 font-mono text-[10.5px] text-[#cfe2ff] focus:border-[#00d5ff] focus:outline-none"
          >
            {traces.slice(0, 20).map((t) => (
              <option key={t.requestId} value={t.requestId}>
                {formatShortId(t.requestId, 6)} · {formatUtcTime(t.lastTimestamp, false)}
              </option>
            ))}
          </select>
        )}
      </div>

      {authRequired ? (
        <PanelNotice
          kind="auth"
          title="Audit Credentials Required"
          message="Delegation traces are reconstructed from persisted /api/v1/audit/events records."
        />
      ) : loading && events.length === 0 ? (
        <PanelNotice kind="loading" title="Loading delegation traces…" />
      ) : !activeTrace ? (
        <PanelNotice
          kind="empty"
          title="No Delegation Traces Recorded"
          message="No parent-child delegation events exist in the current ecosystem scope."
        />
      ) : (
        <div className="grid flex-1 grid-cols-1 gap-3 sm:grid-cols-[1.55fr_1fr]">
          {/* Visual Flow Diagram */}
          <div className="flex flex-col items-center justify-center rounded-xl border border-[#1982ff]/20 bg-[#031024]/70 px-3 py-3">
            {/* Top Request Box */}
            <button
              type="button"
              onClick={() => onInspectRequest(activeTrace.requestId)}
              title="Open this request trace in Audit Logs"
              className="w-full max-w-[210px] rounded-lg border border-[#1677ff]/55 bg-[#0b2a5b]/80 px-3 py-1.5 text-center transition hover:border-[#00d5ff]"
            >
              <div className="text-[11px] font-bold text-white">Trace Request</div>
              <div className="font-mono text-[9.5px] text-[#9ad0ff]">
                {formatShortId(activeTrace.requestId, 10)}
              </div>
            </button>

            <ArrowDown className="my-1 h-3.5 w-3.5 text-[#00d5ff]" />

            {/* Initiating Parent Agent */}
            <div className="w-full max-w-[210px] rounded-lg border border-[#00d5ff]/45 bg-[#092247] px-3 py-1.5 text-center">
              <div className="text-[9px] uppercase tracking-wider text-[#7ca4d4]">Initiating Agent</div>
              <div className="truncate text-[11.5px] font-semibold text-white">
                {formatAgentLabel(activeTrace.parentAgentId)}
              </div>
            </div>

            <ArrowDown className="my-1 h-3.5 w-3.5 text-[#00d5ff]" />

            {/* Delegated Child Agents */}
            <div className="flex w-full flex-wrap items-stretch justify-center gap-1.5">
              {activeTrace.children.slice(0, 4).map((child, idx) => {
                const borderColor =
                  child.decision === 'BLOCK'
                    ? 'border-[#ff3b5c]/55'
                    : child.decision === 'REQUIRE_APPROVAL'
                      ? 'border-[#ffaa00]/55'
                      : 'border-[#00eba0]/40';
                return (
                  <div
                    key={`${child.agentId}-${idx}`}
                    className={`flex min-w-[74px] flex-1 flex-col items-center justify-center rounded-lg border bg-[#061830] px-1.5 py-1.5 text-center ${borderColor}`}
                    title={
                      child.effectiveResources.length > 0
                        ? `Delegated tools: ${child.effectiveResources.join(', ')}`
                        : 'No effective resources listed'
                    }
                  >
                    <div className="truncate text-[10px] font-semibold text-[#e6f0ff] max-w-full">
                      {formatAgentLabel(child.agentId)}
                    </div>
                    <div className="mt-0.5 text-[9px] text-[#7ca4d4]">
                      {child.decision === 'REQUIRE_APPROVAL' ? 'APPROVAL' : child.decision}
                    </div>
                  </div>
                );
              })}
              {activeTrace.children.length > 4 && (
                <div className="flex items-center rounded-lg border border-white/15 bg-[#061830] px-2 text-[10px] text-[#9fb7d6]">
                  +{activeTrace.children.length - 4} more
                </div>
              )}
            </div>

            <ArrowDown className="my-1 h-3.5 w-3.5 text-[#00eba0]" />

            {/* Overall Policy Decision */}
            <div
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-[11px] font-bold tracking-wide ${
                activeTrace.overallDecision === 'BLOCK'
                  ? 'border-[#ff3b5c]/55 bg-[#ff3b5c]/16 text-[#ff7c94]'
                  : activeTrace.overallDecision === 'REQUIRE_APPROVAL'
                    ? 'border-[#ffaa00]/55 bg-[#ffaa00]/16 text-[#ffc857]'
                    : 'border-[#00eba0]/50 bg-[#00eba0]/16 text-[#4ef7bf]'
              }`}
            >
              Policy Decision: {activeTrace.overallDecision}
            </div>
          </div>

          {/* Trace Telemetry Stats (Strict Real Values) */}
          <div className="flex flex-col justify-center gap-3 rounded-xl border border-white/8 bg-[#041022]/65 p-3">
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[#7391b8]">Request ID</div>
              <button
                type="button"
                onClick={() => onInspectRequest(activeTrace.requestId)}
                className="mt-0.5 font-mono text-[11px] font-semibold text-[#70e6ff] hover:underline text-left break-all"
              >
                #{formatShortId(activeTrace.requestId, 12)}
              </button>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[#7391b8]">Trace Span</div>
              <div className="mt-0.5 text-[14px] font-bold text-white tabular-nums">
                {formatDurationSpan(activeTrace.spanSeconds)}
              </div>
              <div className="text-[9.5px] text-[#5e799d]">First → last event (not server latency)</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[#7391b8]">Risk Score</div>
              <div className="mt-0.5 text-[12px] font-semibold text-[#8ca5c7]">Unavailable</div>
              <div className="text-[9.5px] text-[#5e799d]">Not stored in AuditEvent rows</div>
            </div>
            <div>
              <div className="text-[10px] uppercase tracking-wider text-[#7391b8]">Recorded Events</div>
              <div className="mt-0.5 text-[13px] font-bold text-white tabular-nums">
                {activeTrace.events.length} events · {activeTrace.children.length} delegations
              </div>
            </div>
            <div>
              <div className="mb-1 text-[10px] uppercase tracking-wider text-[#7391b8]">Outcome</div>
              <DecisionBadge decision={activeTrace.overallDecision} />
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
