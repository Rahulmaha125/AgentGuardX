import { ArrowRight, FileText } from 'lucide-react';
import { getEventRisk } from '../../lib/analytics';
import { formatAgentLabel, formatUtcTime } from '../../lib/format';
import type { AuditEvent, EcosystemMode } from '../../types/api';
import { DecisionBadge, PanelNotice } from '../ui/Badges';

export function RecentAuditWidget({
  events,
  ecosystem,
  authRequired,
  onViewAll,
  onSelectRequest,
}: {
  events: AuditEvent[];
  ecosystem: EcosystemMode;
  authRequired?: boolean;
  onViewAll: () => void;
  onSelectRequest: (requestId: string) => void;
}) {
  const rows = events.slice(0, 6);

  return (
    <section className="ag-panel flex min-w-0 flex-col overflow-hidden p-4" data-testid="recent-audit-widget">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <FileText className="h-4 w-4 text-[#00d5ff]" />
          <h2 className="text-[14px] font-bold text-white">Recent Audit Logs</h2>
        </div>
        <button
          type="button"
          onClick={onViewAll}
          className="inline-flex items-center gap-1 text-[11px] font-semibold text-[#5bb8ff] hover:text-[#00d5ff]"
        >
          View All <ArrowRight className="h-3 w-3" />
        </button>
      </div>

      {authRequired ? (
        <PanelNotice
          kind="auth"
          title="Audit Log Access Locked"
          message={`Configure ${ecosystem === 'internal' ? 'a Demo or Admin Key' : 'an Admin Key'} in Settings to view persisted SQLite logs.`}
        />
      ) : rows.length === 0 ? (
        <PanelNotice kind="empty" title="No Audit Events" message="No events are recorded in this scope yet." />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[340px] border-collapse text-left text-[11.5px]">
            <thead>
              <tr className="border-b border-white/10 text-[10px] uppercase tracking-wider text-[#7ca4d4]">
                <th className="py-2 pr-2 font-semibold">Time</th>
                <th className="py-2 pr-2 font-semibold">Agent</th>
                <th className="py-2 pr-2 font-semibold">Action</th>
                <th className="py-2 pr-2 font-semibold">Decision</th>
                <th className="py-2 font-semibold text-right">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/6">
              {rows.map((ev) => {
                const risk = getEventRisk(ev);
                return (
                  <tr
                    key={ev.event_id}
                    onClick={() => onSelectRequest(ev.request_id)}
                    className="cursor-pointer transition-colors hover:bg-[#1677ff]/10"
                    title={`Request ${ev.request_id} — click to inspect`}
                  >
                    <td className="py-2 pr-2 font-mono text-[10.5px] text-[#9eb6d6] tabular-nums whitespace-nowrap">
                      {formatUtcTime(ev.timestamp)}
                    </td>
                    <td className="py-2 pr-2 font-medium text-[#e8f1ff] truncate max-w-[110px]">
                      {formatAgentLabel(ev.agent_id)}
                    </td>
                    <td className="py-2 pr-2 font-mono text-[10.5px] text-[#a5c7f2] truncate max-w-[130px]">
                      {ev.tool_name || ev.action || ev.event_type}
                    </td>
                    <td className="py-2 pr-2">
                      <DecisionBadge compact decision={ev.decision} status={ev.status} />
                    </td>
                    <td className="py-2 text-right font-mono text-[10.5px] text-[#7ca4d4] tabular-nums">
                      {risk.score !== null ? risk.score.toFixed(2) : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
