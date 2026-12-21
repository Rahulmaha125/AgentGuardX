import { RefreshCw } from 'lucide-react';
import { useDashboard } from '../../context/DashboardContext';

export function ScopeBar({
  title,
  subtitle,
  extra,
}: {
  title: string;
  subtitle: string;
  extra?: React.ReactNode;
}) {
  const {
    ecosystem,
    setEcosystem,
    selectedOrgId,
    setSelectedOrgId,
    organizations,
    refreshing,
    refreshAll,
  } = useDashboard();

  const activeOrgs =
    organizations?.ok && organizations.data
      ? organizations.data.filter((o) => o.active)
      : [];
  const isExternal = ecosystem === 'external';

  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div>
        <h2 className="text-lg font-bold tracking-tight text-white">{title}</h2>
        <p className="text-xs text-[#8ca5c7]">{subtitle}</p>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {extra}

        {isExternal && activeOrgs.length > 0 && (
          <select
            aria-label="Filter by external organization"
            value={selectedOrgId}
            onChange={(e) => setSelectedOrgId(e.target.value)}
            className="rounded-lg border border-[#a855f7]/45 bg-[#120b28] px-2.5 py-1.5 text-xs font-medium text-[#e9d5ff] focus:border-[#c084fc] focus:outline-none"
          >
            {activeOrgs.map((org) => (
              <option key={org.organization_id} value={org.organization_id}>
                {org.name} ({org.organization_id})
              </option>
            ))}
          </select>
        )}

        <div className="inline-flex rounded-lg border border-white/12 bg-[#041022] p-0.5">
          <button
            type="button"
            onClick={() => setEcosystem('internal')}
            aria-pressed={!isExternal}
            className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
              !isExternal
                ? 'bg-[#1677ff] text-white shadow-[0_0_10px_rgba(22,119,255,0.4)]'
                : 'text-[#8ca5c7] hover:text-white'
            }`}
          >
            Internal
          </button>
          <button
            type="button"
            onClick={() => setEcosystem('external')}
            aria-pressed={isExternal}
            className={`rounded-md px-3 py-1 text-xs font-semibold transition ${
              isExternal
                ? 'bg-[#7c3aed] text-white shadow-[0_0_10px_rgba(168,85,247,0.4)]'
                : 'text-[#8ca5c7] hover:text-white'
            }`}
          >
            External
          </button>
        </div>

        <button
          type="button"
          onClick={() => void refreshAll()}
          disabled={refreshing}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#1982ff]/35 bg-[#081b36] px-2.5 py-1.5 text-xs font-medium text-[#a6d4ff] hover:border-[#00d5ff] hover:text-white disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>
    </div>
  );
}
