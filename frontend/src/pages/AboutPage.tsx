import { Lock, Server, Shield } from 'lucide-react';
import { AgentGuardLogo } from '../components/layout/Sidebar';

const FRAMEWORKS = [
  { name: 'LangGraph', status: 'Supported / Implemented' },
  { name: 'Custom Python Guard', status: 'Supported / Implemented' },
  { name: 'REST Integration Client', status: 'Supported / Implemented' },
  { name: 'LangChain', status: 'PARTIAL (optional dependency)' },
  { name: 'CrewAI', status: 'PARTIAL (optional dependency)' },
  { name: 'AutoGen', status: 'PARTIAL (optional dependency)' },
  { name: 'OpenAI Agents', status: 'PARTIAL (optional dependency)' },
];

const LIMITATIONS = [
  'No backend WebSocket/SSE stream — live monitoring uses HTTP polling.',
  'No operator accounts, OIDC, or RBAC — shared admin/demo keys and per-agent tokens only.',
  'Phase 3 endpoints (/api/v1/security/*) lack authentication checks and hold state in memory only.',
  'SecurityForensicsEngine calls missing insert_event() and reads in-memory state instead of SQLite.',
  'Phase 1 baseline policies (SecurityBaseline.policy_registry) and full PermissionRegistry grants are not exposed via GET APIs.',
  'AuditEvent rows do not persist risk_score, risk_level, or request processing latency.',
  'No human approval/reject workflow endpoint exists for REQUIRE_APPROVAL decisions.',
  'No backend CORS middleware is configured; browser UI relies on same-origin reverse proxying.',
  'No FastAPI endpoint serves research/results/*.json; Research Lab displays static saved artifacts.',
];

export function AboutPage() {
  return (
    <div className="space-y-4">
      <section className="ag-panel p-6">
        <div className="flex flex-wrap items-center gap-4">
          <AgentGuardLogo />
          <div>
            <h2 className="text-xl font-bold text-white">AgentGuard</h2>
            <p className="text-sm text-[#70e6ff]">
              The Security and Governance Layer for Autonomous AI Agents.
            </p>
          </div>
        </div>
        <p className="mt-4 max-w-3xl text-xs leading-relaxed text-[#c4d6ef]">
          AgentGuard is a framework-independent, deterministic, fail-closed AI Agent Runtime Security Platform. Companies build agents in their preferred framework; AgentGuard secures sensitive runtime execution through identity verification, trust context, permission enforcement, policy evaluation, delegation attenuation, and audit logging. The LLM never independently authorizes sensitive operations.
        </p>
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="ag-panel p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-bold text-white">
            <Shield className="h-4 w-4 text-[#00eba0]" /> Phase 1–4 Backend
          </div>
          <p className="text-xs leading-relaxed text-[#a6bddb]">
            FastAPI + SQLite + Pydantic core, LangGraph/SDK/external gateway integration, Phase 3 intelligence engines, and Phase 4 testing & reproducible synthetic benchmark suite. Unmodified in Phase 5.
          </p>
        </div>
        <div className="ag-panel p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-bold text-white">
            <Server className="h-4 w-4 text-[#00d5ff]" /> Phase 5 Dashboard
          </div>
          <p className="text-xs leading-relaxed text-[#a6bddb]">
            React + TypeScript + Vite + Tailwind CSS + Recharts SOC interface strictly connected to existing read-only FastAPI endpoints via same-origin proxy. Zero fabricated telemetry or mixed ecosystems.
          </p>
        </div>
        <div className="ag-panel p-4">
          <div className="mb-2 flex items-center gap-2 text-sm font-bold text-white">
            <Lock className="h-4 w-4 text-[#a855f7]" /> Security Boundary
          </div>
          <p className="text-xs leading-relaxed text-[#a6bddb]">
            All authorization remains deterministic and server-side. ALLOW, BLOCK, and REQUIRE_APPROVAL decisions are displayed accurately without frontend bypasses or embedded secrets. License: MIT.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <section className="ag-panel p-4">
          <h3 className="mb-3 text-sm font-bold text-white">Framework Integration Status (from Phase 4)</h3>
          <div className="space-y-1.5 text-xs">
            {FRAMEWORKS.map((fw) => (
              <div key={fw.name} className="flex items-center justify-between rounded-lg bg-[#031024]/70 px-3 py-2">
                <span className="font-semibold text-white">{fw.name}</span>
                <span className={fw.status.startsWith('Supported') ? 'text-[#4ef7bf]' : 'text-[#ffd075]'}>
                  {fw.status}
                </span>
              </div>
            ))}
          </div>
        </section>

        <section className="ag-panel p-4">
          <h3 className="mb-3 text-sm font-bold text-white">Documented Backend Limitations</h3>
          <ul className="space-y-1.5 text-xs text-[#c4d6ef] list-disc pl-4">
            {LIMITATIONS.map((lim) => (
              <li key={lim}>{lim}</li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
}
