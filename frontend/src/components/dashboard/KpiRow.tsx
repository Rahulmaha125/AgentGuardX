import {
  AlertTriangle,
  Bell,
  Bot,
  CheckCircle2,
  ShieldCheck,
  ShieldX,
} from 'lucide-react';
import { Area, AreaChart, ResponsiveContainer } from 'recharts';
import { buildTimelineBuckets } from '../../lib/analytics';
import type { AuditEvent, AuditMetricsSummary, TimeWindow } from '../../types/api';

interface KpiDef {
  id: string;
  label: string;
  value: string;
  sublabel: string;
  accent: string;
  bg: string;
  border: string;
  glow: string;
  icon: typeof Bot;
  seriesKey: 'total' | 'allow' | 'block' | 'approval' | 'alerts' | 'successRate';
}

export function KpiRow({
  metrics,
  events,
  timeWindow,
  loading,
  errorLabel,
}: {
  metrics: AuditMetricsSummary | null;
  events: AuditEvent[];
  timeWindow: TimeWindow;
  loading: boolean;
  errorLabel?: string | null;
}) {
  const buckets = buildTimelineBuckets(events, timeWindow);
  const fmtInt = (val: number | undefined): string => {
    if (metrics === null || val === undefined) return loading ? '…' : 'Unavailable';
    return val.toLocaleString();
  };
  const fmtRate = (val: number | null | undefined): string => {
    if (metrics === null) return loading ? '…' : 'Unavailable';
    if (val === null || val === undefined) return 'Unavailable';
    return `${val.toFixed(1)}%`;
  };

  const scopeHint =
    metrics === null
      ? errorLabel || 'Audit data unavailable'
      : 'All persisted scoped rows';

  const cards: KpiDef[] = [
    {
      id: 'total',
      label: 'Total Agent Requests',
      value: fmtInt(metrics?.total_events),
      sublabel: scopeHint,
      accent: '#00d5ff',
      bg: 'linear-gradient(145deg, rgba(0, 140, 210, 0.22), rgba(5, 18, 36, 0.94) 80%)',
      border: 'rgba(0, 213, 255, 0.38)',
      glow: 'rgba(0, 213, 255, 0.16)',
      icon: Bot,
      seriesKey: 'total',
    },
    {
      id: 'allowed',
      label: 'Allowed',
      value: fmtInt(metrics?.allowed_count),
      sublabel: metrics === null ? scopeHint : 'ALLOW decisions',
      accent: '#00eba0',
      bg: 'linear-gradient(145deg, rgba(0, 190, 130, 0.2), rgba(5, 18, 36, 0.94) 80%)',
      border: 'rgba(0, 235, 160, 0.36)',
      glow: 'rgba(0, 235, 160, 0.15)',
      icon: ShieldCheck,
      seriesKey: 'allow',
    },
    {
      id: 'blocked',
      label: 'Blocked',
      value: fmtInt(metrics?.blocked_count),
      sublabel: metrics === null ? scopeHint : 'BLOCK decisions',
      accent: '#ff3b5c',
      bg: 'linear-gradient(145deg, rgba(210, 35, 75, 0.22), rgba(5, 18, 36, 0.94) 80%)',
      border: 'rgba(255, 59, 92, 0.38)',
      glow: 'rgba(255, 59, 92, 0.16)',
      icon: ShieldX,
      seriesKey: 'block',
    },
    {
      id: 'approval',
      label: 'Approval Required',
      value: fmtInt(metrics?.approval_required_count),
      sublabel: metrics === null ? scopeHint : 'REQUIRE_APPROVAL',
      accent: '#ffaa00',
      bg: 'linear-gradient(145deg, rgba(220, 140, 0, 0.22), rgba(5, 18, 36, 0.94) 80%)',
      border: 'rgba(255, 170, 0, 0.38)',
      glow: 'rgba(255, 170, 0, 0.15)',
      icon: AlertTriangle,
      seriesKey: 'approval',
    },
    {
      id: 'alerts',
      label: 'Security Alerts',
      value: fmtInt(metrics?.security_alerts_count),
      sublabel: metrics === null ? scopeHint : 'Blocked + Approval + Error',
      accent: '#a855f7',
      bg: 'linear-gradient(145deg, rgba(140, 60, 225, 0.22), rgba(5, 18, 36, 0.94) 80%)',
      border: 'rgba(168, 85, 247, 0.4)',
      glow: 'rgba(168, 85, 247, 0.16)',
      icon: Bell,
      seriesKey: 'alerts',
    },
    {
      id: 'success',
      label: 'Success Rate',
      value: fmtRate(metrics?.success_rate),
      sublabel:
        metrics === null
          ? scopeHint
          : metrics.success_rate === null
            ? '0 decision events'
            : 'ALLOW ÷ total decisions',
      accent: '#10e8b0',
      bg: 'linear-gradient(145deg, rgba(16, 185, 129, 0.2), rgba(5, 18, 36, 0.94) 80%)',
      border: 'rgba(16, 232, 176, 0.36)',
      glow: 'rgba(16, 232, 176, 0.14)',
      icon: CheckCircle2,
      seriesKey: 'successRate',
    },
  ];

  const hasSparkline = buckets.length >= 2;

  return (
    <section
      aria-label="Key Security Metrics"
      className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:grid-cols-3 xl:grid-cols-6"
    >
      {cards.map((card) => {
        const Icon = card.icon;
        const isUnavailable = card.value === 'Unavailable';
        const sparkData = buckets.map((b) => ({
          label: b.label,
          val: b[card.seriesKey] ?? 0,
        }));

        return (
          <div
            key={card.id}
            data-testid={`kpi-${card.id}`}
            className="ag-kpi-card flex min-h-[120px] flex-col justify-between border px-3 pt-3 pb-1.5"
            style={
              {
                background: card.bg,
                borderColor: card.border,
                '--kpi-accent': card.accent,
                '--kpi-glow': card.glow,
              } as React.CSSProperties
            }
          >
            <div className="flex items-start gap-2">
              <div
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl border"
                style={{
                  borderColor: `${card.accent}55`,
                  background: `${card.accent}1f`,
                  boxShadow: `0 0 14px ${card.accent}28`,
                }}
              >
                <Icon className="h-4 w-4" style={{ color: card.accent }} />
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-semibold leading-tight text-[#cfe2ff]">
                  {card.label}
                </div>
                <div
                  className={`mt-0.5 tabular-nums font-bold leading-tight ${
                    isUnavailable
                      ? 'text-[15px] text-[#8ca5c7]'
                      : 'text-[22px] tracking-tight text-white'
                  }`}
                >
                  {card.value}
                </div>
                <div className="mt-0.5 text-[10px] leading-tight text-[#7f9bc0]" title={card.sublabel}>
                  {card.sublabel}
                </div>
              </div>
            </div>

            {/* Real sparkline only when >=2 real timestamped buckets exist */}
            <div className="mt-1 h-[24px] w-full">
              {hasSparkline && metrics !== null ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={sparkData} margin={{ top: 2, right: 2, left: 2, bottom: 0 }}>
                    <defs>
                      <linearGradient id={`spark-${card.id}`} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor={card.accent} stopOpacity={0.35} />
                        <stop offset="100%" stopColor={card.accent} stopOpacity={0.0} />
                      </linearGradient>
                    </defs>
                    <Area
                      type="monotone"
                      dataKey="val"
                      stroke={card.accent}
                      strokeWidth={1.6}
                      fill={`url(#spark-${card.id})`}
                      isAnimationActive={false}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex h-full items-center justify-end pr-1 text-[9px] text-[#5c7596]">
                  {metrics === null ? '' : 'Insufficient trend points'}
                </div>
              )}
            </div>
          </div>
        );
      })}
    </section>
  );
}
