import { useEffect, useState } from 'react';
import { Activity, Clock, KeyRound, Menu, RefreshCw, Shield, WifiOff } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { formatUtcDate, formatUtcTime } from '../../lib/format';

export function Header({ onOpenMobileNav }: { onOpenMobileNav: () => void }) {
  const {
    health,
    healthLoading,
    refreshing,
    refreshAll,
    adminKey,
    demoKey,
    setActivePage,
    ecosystem,
    selectedOrgId,
  } = useDashboard();
  const [now, setNow] = useState(() => new Date());

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const isHealthy = health?.ok === true && health.data?.status === 'ok';
  const authLabel = adminKey
    ? 'Admin Key Set'
    : demoKey
      ? 'Demo Key Set'
      : ecosystem === 'internal'
        ? 'Public Read-Only'
        : 'Admin Key Required';

  return (
    <header className="sticky top-0 z-30 border-b border-[#1982ff]/22 bg-[#030d1d]/88 px-4 py-3 backdrop-blur-md lg:px-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        {/* Title */}
        <div className="flex min-w-0 items-center gap-3">
          <button
            type="button"
            onClick={onOpenMobileNav}
            aria-label="Open navigation menu"
            className="rounded-lg border border-[#1982ff]/35 bg-[#0a1d39] p-2 text-[#c5d7ef] hover:text-white lg:hidden"
          >
            <Menu className="h-4 w-4" />
          </button>
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#00d5ff]/35 bg-gradient-to-br from-[#0d2e5c] to-[#071832] shadow-[inset_0_0_16px_rgba(0,213,255,0.2)]">
            <Shield className="h-5 w-5 text-[#00d5ff]" />
          </div>
          <div className="min-w-0">
            <h1 className="truncate text-lg font-bold tracking-tight text-white sm:text-xl leading-tight">
              AgentGuardX Ecosystem
            </h1>
            <p className="truncate text-[11px] text-[#8ca5c7]">
              AI Agent Runtime Security & Governance
              <span className="hidden sm:inline">
                {' '}· Scope:{' '}
                <strong className={ecosystem === 'external' ? 'text-[#d8b4fe]' : 'text-[#67e8f9]'}>
                  {ecosystem === 'external' ? `External (${selectedOrgId || 'no org'})` : 'Internal'}
                </strong>
              </span>
            </p>
          </div>
        </div>

        {/* Right Telemetry Strip */}
        <div className="flex flex-wrap items-center gap-2.5 sm:gap-3">
          {/* Health Status */}
          <div
            data-testid="header-health-badge"
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-[11px] font-bold tracking-wider uppercase ${
              healthLoading && !health
                ? 'border-[#ffaa00]/45 bg-[#ffaa00]/14 text-[#ffd075]'
                : isHealthy
                  ? 'border-[#00eba0]/45 bg-[#00eba0]/14 text-[#00eba0] shadow-[0_0_14px_rgba(0,235,160,0.18)]'
                  : 'border-[#ff3b5c]/50 bg-[#ff3b5c]/16 text-[#ff7c94]'
            }`}
          >
            {healthLoading && !health ? (
              <Activity className="h-3.5 w-3.5 animate-pulse" />
            ) : isHealthy ? (
              <Activity className="h-3.5 w-3.5" />
            ) : (
              <WifiOff className="h-3.5 w-3.5" />
            )}
            <span>
              {healthLoading && !health ? 'CHECKING' : isHealthy ? 'SYSTEM HEALTHY' : 'BACKEND OFFLINE'}
            </span>
          </div>

          {/* Clock */}
          <div className="hidden md:flex items-center gap-2 rounded-lg border border-white/10 bg-[#071832]/80 px-2.5 py-1 text-[11px]">
            <Clock className="h-3.5 w-3.5 text-[#8ca5c7]" />
            <div className="leading-tight">
              <div className="font-medium text-[#e2edff]">{formatUtcDate(now)}</div>
              <div className="font-mono text-[10px] text-[#8ca5c7] tabular-nums">{formatUtcTime(now)} UTC</div>
            </div>
          </div>

          {/* Session Auth Pill (no fake user profile!) */}
          <button
            type="button"
            onClick={() => setActivePage('settings')}
            title="Configure session-only backend API keys in Settings"
            className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 text-[11px] font-medium transition-colors ${
              adminKey || demoKey
                ? 'border-[#00d5ff]/40 bg-[#00d5ff]/10 text-[#9ceeff] hover:bg-[#00d5ff]/18'
                : 'border-white/15 bg-white/5 text-[#c5d7ef] hover:bg-white/10'
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" />
            <span>{authLabel}</span>
          </button>

          {/* Refresh */}
          <button
            type="button"
            onClick={() => void refreshAll()}
            disabled={refreshing}
            aria-label="Refresh backend data"
            title="Refresh backend data"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#1982ff]/40 bg-[#0a2142] text-[#a6d4ff] transition hover:border-[#00d5ff] hover:text-white disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>
    </header>
  );
}
