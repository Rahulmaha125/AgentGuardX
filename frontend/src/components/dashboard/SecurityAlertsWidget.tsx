import { AlertTriangle, ArrowRight, Info, ShieldAlert } from 'lucide-react';
import { formatUtcTime } from '../../lib/format';
import type { ClassifiedAlert } from '../../types/api';
import { DecisionBadge, PanelNotice } from '../ui/Badges';

export function SecurityAlertsWidget({
  alerts,
  authRequired,
  onViewAll,
  onSelectRequest,
}: {
  alerts: ClassifiedAlert[];
  authRequired?: boolean;
  onViewAll: () => void;
  onSelectRequest: (requestId: string) => void;
}) {
  const top = alerts.slice(0, 4);

  return (
    <section className="ag-panel flex min-w-0 flex-col overflow-hidden p-4" data-testid="security-alerts-widget">
      <div className="mb-3 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-[#ff5c77]" />
          <h2 className="text-[14px] font-bold text-white">Security Alerts</h2>
          {!authRequired && alerts.length > 0 && (
            <span className="rounded-full bg-[#ff3b5c]/20 px-1.5 py-0.5 text-[10px] font-bold text-[#ff7c94] tabular-nums">
              {alerts.length}
            </span>
          )}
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
          title="Alerts Unavailable"
          message="Alerts are derived from scoped audit events once credentials are set."
        />
      ) : top.length === 0 ? (
        <PanelNotice
          kind="ok"
          title="No Security Alerts"
          message="Zero BLOCK, REQUIRE_APPROVAL, revoked, or error events found in this scope."
        />
      ) : (
        <div className="space-y-2">
          {top.map((al) => {
            const Icon =
              al.severity === 'HIGH'
                ? ShieldAlert
                : al.severity === 'MEDIUM'
                  ? AlertTriangle
                  : Info;
            const style =
              al.severity === 'HIGH'
                ? 'border-[#ff3b5c]/35 bg-[#ff3b5c]/10'
                : al.severity === 'MEDIUM'
                  ? 'border-[#ffaa00]/35 bg-[#ffaa00]/10'
                  : 'border-[#00d5ff]/30 bg-[#00d5ff]/8';
            const iconColor =
              al.severity === 'HIGH'
                ? 'text-[#ff4e6e]'
                : al.severity === 'MEDIUM'
                  ? 'text-[#ffaa00]'
                  : 'text-[#00d5ff]';

            return (
              <button
                key={al.id}
                type="button"
                onClick={() => onSelectRequest(al.requestId)}
                className={`flex w-full items-start gap-2.5 rounded-xl border p-2.5 text-left transition hover:brightness-110 ${style}`}
              >
                <Icon className={`mt-0.5 h-4.5 w-4.5 shrink-0 ${iconColor}`} />
                <div className="min-w-0 flex-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-[12px] font-semibold text-white">{al.title}</span>
                    <span className="font-mono text-[10px] text-[#9eb6d6] tabular-nums shrink-0">
                      {formatUtcTime(al.timestamp)}
                    </span>
                  </div>
                  <div className="mt-0.5 flex items-center justify-between gap-2">
                    <span className="truncate text-[10.5px] text-[#b4c8e2]">
                      {al.agentId} · {al.description}
                    </span>
                    <DecisionBadge compact decision={al.decision} status={al.status} />
                  </div>
                </div>
              </button>
            );
          })}
        </div>
      )}
    </section>
  );
}
