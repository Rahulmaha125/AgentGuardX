import React from 'react';
import { AlertTriangle, CheckCircle2, Info, Loader2, Lock, ServerOff, ShieldAlert } from 'lucide-react';
import { decisionDisplay } from '../../lib/format';

export function DecisionBadge({
  decision,
  status,
  compact = false,
}: {
  decision?: string | null;
  status?: string | null;
  compact?: boolean;
}) {
  const { label, tone } = decisionDisplay(decision, status);
  const styles: Record<typeof tone, string> = {
    allow: 'bg-[#00eba0]/14 text-[#4ef7bf] border-[#00eba0]/40',
    block: 'bg-[#ff3b5c]/16 text-[#ff7c94] border-[#ff3b5c]/45',
    approval: 'bg-[#ffaa00]/16 text-[#ffc857] border-[#ffaa00]/45',
    info: 'bg-[#1677ff]/18 text-[#7bb7ff] border-[#1677ff]/45',
    external: 'bg-[#a855f7]/18 text-[#d4a2ff] border-[#a855f7]/45',
    muted: 'bg-slate-500/15 text-slate-300 border-slate-500/35',
  };
  return (
    <span
      className={`inline-flex items-center rounded-md border font-semibold tracking-wide uppercase whitespace-nowrap ${
        compact ? 'px-1.5 py-0.5 text-[10px]' : 'px-2 py-0.5 text-[11px]'
      } ${styles[tone]}`}
    >
      {label}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: 'HIGH' | 'MEDIUM' | 'INFO' | string }) {
  const upper = severity.toUpperCase();
  const cls =
    upper === 'HIGH' || upper === 'CRITICAL'
      ? 'bg-[#ff3b5c]/18 text-[#ff7c94] border-[#ff3b5c]/45'
      : upper === 'MEDIUM' || upper === 'WARNING'
        ? 'bg-[#ffaa00]/16 text-[#ffc857] border-[#ffaa00]/45'
        : 'bg-[#00d5ff]/14 text-[#70e6ff] border-[#00d5ff]/40';
  return (
    <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10px] font-bold tracking-wider uppercase ${cls}`}>
      {upper}
    </span>
  );
}

export function ReadOnlyBadge({ label = 'Read-Only' }: { label?: string }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-sky-400/35 bg-sky-500/10 px-2.5 py-0.5 text-[10px] font-semibold tracking-wide text-sky-200 uppercase">
      <Lock className="h-2.5 w-2.5" />
      {label}
    </span>
  );
}

export function PanelNotice({
  kind = 'empty',
  title,
  message,
  action,
}: {
  kind?: 'loading' | 'empty' | 'error' | 'auth' | 'offline' | 'unsupported' | 'ok';
  title: string;
  message?: string;
  action?: React.ReactNode;
}) {
  const config = {
    loading: {
      icon: <Loader2 className="h-5 w-5 animate-spin text-[#00d5ff]" />,
      cls: 'border-sky-500/25 bg-sky-950/25 text-sky-100',
    },
    empty: {
      icon: <Info className="h-5 w-5 text-[#8ca5c7]" />,
      cls: 'border-slate-600/30 bg-slate-900/35 text-slate-200',
    },
    error: {
      icon: <AlertTriangle className="h-5 w-5 text-[#ff5c77]" />,
      cls: 'border-[#ff3b5c]/35 bg-[#ff3b5c]/10 text-[#ffd1da]',
    },
    auth: {
      icon: <Lock className="h-5 w-5 text-[#ffaa00]" />,
      cls: 'border-[#ffaa00]/35 bg-[#ffaa00]/10 text-[#ffe3a3]',
    },
    offline: {
      icon: <ServerOff className="h-5 w-5 text-[#ff5c77]" />,
      cls: 'border-[#ff3b5c]/35 bg-[#ff3b5c]/10 text-[#ffd1da]',
    },
    unsupported: {
      icon: <ShieldAlert className="h-5 w-5 text-[#a855f7]" />,
      cls: 'border-[#a855f7]/35 bg-[#a855f7]/10 text-[#e8d5ff]',
    },
    ok: {
      icon: <CheckCircle2 className="h-5 w-5 text-[#00eba0]" />,
      cls: 'border-[#00eba0]/35 bg-[#00eba0]/10 text-[#c9ffea]',
    },
  }[kind];

  return (
    <div className={`flex flex-col items-center justify-center gap-2 rounded-xl border px-4 py-6 text-center ${config.cls}`}>
      {config.icon}
      <div className="text-sm font-semibold">{title}</div>
      {message && <p className="max-w-md text-xs leading-relaxed opacity-85">{message}</p>}
      {action && <div className="mt-1">{action}</div>}
    </div>
  );
}
