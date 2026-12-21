import {
  Activity,
  BarChart3,
  Bell,
  Bot,
  FileText,
  FlaskConical,
  GitBranch,
  Home,
  Info,
  Lock,
  Settings,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';
import { formatUtcDate, formatUtcTime } from '../../lib/format';
import type { NavPageId } from '../../types/api';

const NAV_ITEMS: Array<{ id: NavPageId; label: string; icon: typeof Home }> = [
  { id: 'dashboard', label: 'Dashboard', icon: Home },
  { id: 'live-monitor', label: 'Live Monitor', icon: Activity },
  { id: 'agents', label: 'Agents', icon: Bot },
  { id: 'delegation-graph', label: 'Delegation Graph', icon: GitBranch },
  { id: 'identity-trust', label: 'Identity & Trust', icon: ShieldCheck },
  { id: 'permissions', label: 'Permissions', icon: Lock },
  { id: 'policy-engine', label: 'Policy Engine', icon: SlidersHorizontal },
  { id: 'audit-logs', label: 'Audit Logs', icon: FileText },
  { id: 'security-alerts', label: 'Security Alerts', icon: Bell },
  { id: 'analytics', label: 'Analytics', icon: BarChart3 },
  { id: 'research-lab', label: 'Research Lab', icon: FlaskConical },
  { id: 'settings', label: 'Settings', icon: Settings },
  { id: 'about', label: 'About', icon: Info },
];

export function AgentGuardLogo() {
  return (
    <svg width="40" height="40" viewBox="0 0 40 40" fill="none" aria-hidden="true" className="drop-shadow-[0_0_12px_rgba(0,213,255,0.5)]">
      <defs>
        <linearGradient id="ag-shield-grad" x1="6" y1="4" x2="34" y2="36" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#00d5ff" />
          <stop offset="55%" stopColor="#1677ff" />
          <stop offset="100%" stopColor="#0d47a1" />
        </linearGradient>
      </defs>
      <path
        d="M20 3L6 8.5V19C6 28.1 11.9 35.6 20 38C28.1 35.6 34 28.1 34 19V8.5L20 3Z"
        fill="rgba(16, 119, 255, 0.25)"
        stroke="url(#ag-shield-grad)"
        strokeWidth="2.2"
      />
      <path
        d="M20 6.8L9.5 11V19C9.5 26 14 31.8 20 33.8C26 31.8 30.5 26 30.5 19V11L20 6.8Z"
        fill="url(#ag-shield-grad)"
        fillOpacity="0.85"
      />
      <path
        d="M20 13.5L21.9 17.5L26.2 18.1L23 21.1L23.8 25.4L20 23.3L16.2 25.4L17 21.1L13.8 18.1L18.1 17.5L20 13.5Z"
        fill="#f0fbff"
      />
    </svg>
  );
}

export function Sidebar({
  mobileOpen,
  onCloseMobile,
}: {
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  const { activePage, setActivePage, health, lastUpdated, pollIntervalMs, ecosystem, scopedAlerts } = useDashboard();
  const isOnline = health?.ok === true;
  const alertCount = scopedAlerts.length;

  const content = (
    <aside className="ag-sidebar flex h-full w-[236px] shrink-0 flex-col select-none">
      {/* Brand */}
      <div className="flex items-center justify-between px-4 pt-5 pb-4">
        <button
          type="button"
          onClick={() => {
            setActivePage('dashboard');
            onCloseMobile();
          }}
          className="flex items-center gap-2.5 text-left focus:outline-none"
        >
          <AgentGuardLogo />
          <div>
            <div className="text-[19px] font-bold tracking-tight text-white leading-none">AgentGuard</div>
            <div className="mt-1 text-[10px] font-medium tracking-wider text-[#8ca5c7]">
              Secure · Monitor · Control
            </div>
          </div>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation menu"
          className="rounded-md p-1 text-[#8ca5c7] hover:bg-white/10 hover:text-white lg:hidden"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Navigation */}
      <nav aria-label="Primary Navigation" className="flex-1 overflow-y-auto px-2.5 py-2 space-y-0.5">
        {NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = activePage === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                setActivePage(item.id);
                onCloseMobile();
              }}
              aria-current={active ? 'page' : undefined}
              className={`group flex w-full items-center gap-3 rounded-lg px-3 py-2 text-[13px] font-medium transition-colors ${
                active
                  ? 'ag-nav-active text-white'
                  : 'border border-transparent text-[#a9bdd9] hover:bg-[#1677ff]/12 hover:text-white'
              }`}
            >
              <Icon
                className={`h-4 w-4 shrink-0 ${
                  active ? 'text-[#00d5ff]' : 'text-[#7391b8] group-hover:text-[#00d5ff]'
                }`}
              />
              <span className="truncate">{item.label}</span>
              {item.id === 'security-alerts' && alertCount > 0 && (
                <span className="ml-auto inline-flex min-w-[20px] items-center justify-center rounded-full bg-[#ff3b5c] px-1.5 py-0.5 text-[10px] font-bold text-white tabular-nums">
                  {alertCount > 99 ? '99+' : alertCount}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      {/* Bottom Status Card */}
      <div className="mx-3 mb-3 mt-2 rounded-xl border border-[#1982ff]/25 bg-[#041022]/90 p-3 text-[11px]">
        <div className="flex items-center gap-2 font-semibold">
          <span
            className={`h-2 w-2 rounded-full ${
              health === null
                ? 'bg-[#ffaa00]'
                : isOnline
                  ? 'bg-[#00eba0] shadow-[0_0_8px_#00eba0]'
                  : 'bg-[#ff3b5c] shadow-[0_0_8px_#ff3b5c]'
            }`}
          />
          <span className={health === null ? 'text-[#ffaa00]' : isOnline ? 'text-[#00eba0]' : 'text-[#ff7c94]'}>
            {health === null ? 'Connecting…' : isOnline ? 'System Online' : 'Backend Offline'}
          </span>
        </div>
        <div className="mt-2 space-y-0.5 text-[10px] text-[#8ca5c7]">
          <div>Updated:</div>
          <div className="font-mono text-[#c5d7ef]">
            {lastUpdated ? `${formatUtcDate(lastUpdated)} · ${formatUtcTime(lastUpdated)} UTC` : 'Waiting for response'}
          </div>
          <div className="mt-1.5 flex items-center justify-between pt-1.5 border-t border-white/8">
            <span className="uppercase tracking-wider text-[9px] text-[#6f89ab]">
              {pollIntervalMs > 0 ? `Polling ${Math.round(pollIntervalMs / 1000)}s` : 'Polling Paused'}
            </span>
            <span
              className={`rounded px-1.5 py-0.5 text-[9px] font-bold uppercase ${
                ecosystem === 'external'
                  ? 'bg-[#a855f7]/20 text-[#d8b4fe]'
                  : 'bg-[#1677ff]/20 text-[#7cc4ff]'
              }`}
            >
              {ecosystem}
            </span>
          </div>
        </div>
      </div>
    </aside>
  );

  return (
    <>
      {/* Desktop persistent sidebar */}
      <div className="hidden lg:block lg:h-screen lg:sticky lg:top-0">{content}</div>

      {/* Mobile slide-over drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <button
            type="button"
            aria-label="Dismiss navigation backdrop"
            className="fixed inset-0 bg-black/65 backdrop-blur-xs"
            onClick={onCloseMobile}
          />
          <div className="relative z-10 h-full">{content}</div>
        </div>
      )}
    </>
  );
}
