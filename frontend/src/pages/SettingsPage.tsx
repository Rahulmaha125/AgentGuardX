import { useState } from 'react';
import { CheckCircle2, KeyRound, ShieldAlert, Trash2, Wifi } from 'lucide-react';
import { validateApiBaseUrl } from '../api/client';
import { useDashboard } from '../context/DashboardContext';

export function SettingsPage() {
  const {
    apiBaseUrl,
    setApiBaseUrl,
    timeoutMs,
    setTimeoutMs,
    pollIntervalMs,
    setPollIntervalMs,
    adminKey,
    setAdminKey,
    demoKey,
    setDemoKey,
    clearSessionKeys,
    client,
    refreshAll,
  } = useDashboard();

  const [urlInput, setUrlInput] = useState(apiBaseUrl);
  const [timeoutInput, setTimeoutInput] = useState(String(Math.round(timeoutMs / 1000)));
  const [pollInput, setPollInput] = useState(String(Math.round(pollIntervalMs / 1000)));
  const [adminInput, setAdminInput] = useState(adminKey);
  const [demoInput, setDemoInput] = useState(demoKey);
  const [formMsg, setFormMsg] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);
  const [diag, setDiag] = useState<Array<{ name: string; ok: boolean; detail: string }>>([]);
  const [testing, setTesting] = useState(false);

  const handleSave = (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateApiBaseUrl(urlInput);
    if (!check.valid) {
      setFormMsg({ kind: 'err', text: check.error ?? 'Invalid API base URL.' });
      return;
    }
    const tSec = Number(timeoutInput);
    if (!Number.isFinite(tSec) || tSec < 1 || tSec > 60) {
      setFormMsg({ kind: 'err', text: 'Timeout must be between 1 and 60 seconds.' });
      return;
    }
    const pSec = Number(pollInput);
    if (!Number.isFinite(pSec) || pSec < 0 || pSec > 300) {
      setFormMsg({ kind: 'err', text: 'Polling interval must be between 0 (disabled) and 300 seconds.' });
      return;
    }

    setApiBaseUrl(check.normalized);
    setTimeoutMs(Math.round(tSec * 1000));
    setPollIntervalMs(Math.round(pSec * 1000));
    setAdminKey(adminInput.trim());
    setDemoKey(demoInput.trim());
    setFormMsg({ kind: 'ok', text: 'Connection settings applied to current browser session memory.' });
  };

  const runDiagnostics = async () => {
    setTesting(true);
    const [h, ov, ad, intAudit, orgs] = await Promise.all([
      client.health(),
      client.getEcosystemOverview({ ecosystem: 'internal' }),
      client.listAdapters(),
      client.listAuditEvents({ ecosystem: 'internal', limit: 1 }),
      client.listOrganizations(),
    ]);
    setDiag([
      {
        name: 'GET /health',
        ok: h.ok,
        detail: h.ok ? `HTTP ${h.status} · status=${h.data?.status} · service=${h.data?.service}` : h.error ?? 'Failed',
      },
      {
        name: 'GET /api/v1/ecosystem/overview (internal)',
        ok: ov.ok,
        detail: ov.ok ? `HTTP ${ov.status} · ${ov.data?.agents.length ?? 0} internal agents` : ov.error ?? 'Failed',
      },
      {
        name: 'GET /api/v1/external/adapters',
        ok: ad.ok,
        detail: ad.ok ? `HTTP ${ad.status} · ${ad.data?.length ?? 0} adapters` : ad.error ?? 'Failed',
      },
      {
        name: 'GET /api/v1/audit/events (internal)',
        ok: intAudit.ok,
        detail: intAudit.ok
          ? `HTTP ${intAudit.status} · ${intAudit.data?.total_count ?? 0} events`
          : `HTTP ${intAudit.status ?? '—'} · ${intAudit.error ?? 'Auth required'}`,
      },
      {
        name: 'GET /api/v1/external/organizations',
        ok: orgs.ok,
        detail: orgs.ok
          ? `HTTP ${orgs.status} · ${orgs.data?.length ?? 0} orgs`
          : `HTTP ${orgs.status ?? '—'} · ${orgs.error ?? 'Admin key required'}`,
      },
    ]);
    setTesting(false);
    void refreshAll();
  };

  return (
    <div className="space-y-4">
      <div>
        <h2 className="text-lg font-bold tracking-tight text-white">Settings & Connection Diagnostics</h2>
        <p className="text-xs text-[#8ca5c7]">
          Only settings supported by the existing AgentGuard backend architecture. No user accounts, RBAC, or billing settings exist.
        </p>
      </div>

      {/* Security Notice */}
      <div className="flex items-start gap-2.5 rounded-xl border border-[#00d5ff]/30 bg-[#00d5ff]/8 px-4 py-3 text-xs text-[#c7f2ff]">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#00d5ff]" />
        <div>
          <strong>Internal Read-Only Access Needs No Manual Key:</strong> Public internal agents, audit logs, analytics, delegation traces, and alerts authenticate automatically via the server-side Vercel proxy (<code className="font-mono">/api/internal/*</code>) using <code className="font-mono">AGENTGUARD_DEMO_EXECUTION_KEY</code> stored privately in Vercel Environment Variables. Optional keys below stay strictly in React session memory for <strong>External Ecosystem</strong> admin access or manual overrides.
        </div>
      </div>

      <form onSubmit={handleSave} className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Connection */}
        <section className="ag-panel space-y-3 p-4">
          <h3 className="text-sm font-bold text-white">Backend Connection</h3>
          <div>
            <label htmlFor="cfg-api-url" className="mb-1 block text-[11px] font-semibold text-[#cfe2ff]">
              Backend API Base URL
            </label>
            <input
              id="cfg-api-url"
              type="text"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="Leave blank for same-origin proxy (recommended)"
              className="w-full rounded-lg border border-white/15 bg-[#061428] px-3 py-2 font-mono text-xs text-white placeholder-[#5d789e] focus:border-[#00d5ff] focus:outline-none"
            />
            <p className="mt-1 text-[10.5px] text-[#7ca4d4]">
              Because <code className="font-mono">api/app.py</code> has no CORS middleware, leave blank to route through Vite proxy (dev) or reverse proxy (prod).
            </p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="cfg-timeout" className="mb-1 block text-[11px] font-semibold text-[#cfe2ff]">
                Timeout (seconds)
              </label>
              <input
                id="cfg-timeout"
                type="number"
                min={1}
                max={60}
                value={timeoutInput}
                onChange={(e) => setTimeoutInput(e.target.value)}
                className="w-full rounded-lg border border-white/15 bg-[#061428] px-3 py-2 text-xs text-white focus:border-[#00d5ff] focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="cfg-poll" className="mb-1 block text-[11px] font-semibold text-[#cfe2ff]">
                Polling Interval (sec, 0=off)
              </label>
              <input
                id="cfg-poll"
                type="number"
                min={0}
                max={300}
                value={pollInput}
                onChange={(e) => setPollInput(e.target.value)}
                className="w-full rounded-lg border border-white/15 bg-[#061428] px-3 py-2 text-xs text-white focus:border-[#00d5ff] focus:outline-none"
              />
            </div>
          </div>
        </section>

        {/* Session Credentials */}
        <section className="ag-panel space-y-3 p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-2 text-sm font-bold text-white">
              <KeyRound className="h-4 w-4 text-[#00d5ff]" /> Session API Credentials
            </h3>
            <button
              type="button"
              onClick={() => {
                setAdminInput('');
                setDemoInput('');
                clearSessionKeys();
                setFormMsg({ kind: 'ok', text: 'Session keys cleared from memory.' });
              }}
              className="inline-flex items-center gap-1 rounded-md border border-[#ff3b5c]/40 px-2 py-1 text-[10.5px] font-semibold text-[#ff9db0] hover:bg-[#ff3b5c]/15"
            >
              <Trash2 className="h-3 w-3" /> Clear Keys
            </button>
          </div>
          <div>
            <label htmlFor="cfg-demo-key" className="mb-1 block text-[11px] font-semibold text-[#cfe2ff]">
              X-AgentGuard-Demo-Key (Optional Operator Override)
            </label>
            <input
              id="cfg-demo-key"
              type="password"
              autoComplete="off"
              value={demoInput}
              onChange={(e) => setDemoInput(e.target.value)}
              placeholder="Optional — leave blank to use server-side internal proxy"
              className="w-full rounded-lg border border-white/15 bg-[#061428] px-3 py-2 font-mono text-xs text-white placeholder-[#5d789e] focus:border-[#00d5ff] focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="cfg-admin-key" className="mb-1 block text-[11px] font-semibold text-[#cfe2ff]">
              X-AgentGuard-Admin-Key (External Orgs & Scoped Audit Read)
            </label>
            <input
              id="cfg-admin-key"
              type="password"
              autoComplete="off"
              value={adminInput}
              onChange={(e) => setAdminInput(e.target.value)}
              placeholder="Optional — unlocks external organizations, agents & audit logs"
              className="w-full rounded-lg border border-white/15 bg-[#061428] px-3 py-2 font-mono text-xs text-white placeholder-[#5d789e] focus:border-[#00d5ff] focus:outline-none"
            />
          </div>
        </section>

        {/* Actions */}
        <div className="xl:col-span-2 flex flex-wrap items-center gap-3">
          <button
            type="submit"
            className="rounded-lg bg-[#1677ff] px-4 py-2 text-xs font-semibold text-white shadow-[0_0_16px_rgba(22,119,255,0.35)] hover:bg-[#2a86ff]"
          >
            Apply Settings (Session)
          </button>
          <button
            type="button"
            disabled={testing}
            onClick={() => void runDiagnostics()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#00d5ff]/45 bg-[#00d5ff]/12 px-4 py-2 text-xs font-semibold text-[#70e6ff] hover:bg-[#00d5ff]/20 disabled:opacity-50"
          >
            <Wifi className="h-3.5 w-3.5" />
            {testing ? 'Testing Endpoints…' : 'Run Connection Diagnostics'}
          </button>
          {formMsg && (
            <span
              className={`inline-flex items-center gap-1 text-xs font-medium ${
                formMsg.kind === 'ok' ? 'text-[#00eba0]' : 'text-[#ff7c94]'
              }`}
            >
              {formMsg.kind === 'ok' && <CheckCircle2 className="h-3.5 w-3.5" />}
              {formMsg.text}
            </span>
          )}
        </div>
      </form>

      {/* Diagnostics Results */}
      {diag.length > 0 && (
        <section className="ag-panel p-4">
          <h3 className="mb-3 text-sm font-bold text-white">Endpoint Diagnostics</h3>
          <div className="space-y-2">
            {diag.map((row) => (
              <div
                key={row.name}
                className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs ${
                  row.ok
                    ? 'border-[#00eba0]/30 bg-[#00eba0]/10 text-[#c9ffea]'
                    : 'border-[#ffaa00]/30 bg-[#ffaa00]/10 text-[#ffe3a3]'
                }`}
              >
                <span className="font-mono font-semibold">{row.name}</span>
                <span>{row.detail}</span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
