import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, loadEnv, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RESEARCH_RESULTS_DIR = path.resolve(__dirname, '..', 'research', 'results');
const ROOT_ENV_PATH = path.resolve(__dirname, '..', '.env');

/**
 * Reads a server-side key ONLY inside Node.js for local Vite dev BFF simulation.
 * Never exposed to Vite's client bundle (`import.meta.env`).
 */
function readServerSideDemoKey(): string {
  const fromEnv = (process.env.AGENTGUARD_DEMO_EXECUTION_KEY ?? '').trim();
  if (fromEnv) return fromEnv;
  if (!fs.existsSync(ROOT_ENV_PATH)) return '';
  try {
    const lines = fs.readFileSync(ROOT_ENV_PATH, 'utf-8').split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eq = trimmed.indexOf('=');
      if (eq === -1) continue;
      if (trimmed.slice(0, eq).trim() === 'AGENTGUARD_DEMO_EXECUTION_KEY') {
        return trimmed.slice(eq + 1).trim().replace(/^['"]|['"]$/g, '');
      }
    }
  } catch {
    return '';
  }
  return '';
}

/**
 * Mirrors Vercel's `frontend/api/internal/*` serverless functions during `vite dev`.
 * Hard-locks ecosystem=internal, GET-only, and injects Demo Key server-side only.
 */
function internalBffDevPlugin(apiTarget: string): Plugin {
  const VALID_DECISIONS = new Set(['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL']);
  const SAFE_ID = /^[a-zA-Z0-9._:-]{1,128}$/;

  return {
    name: 'agentguard-internal-bff-dev',
    configureServer(server) {
      server.middlewares.use('/api/internal', async (req, res, next) => {
        const sendJson = (status: number, body: unknown) => {
          res.statusCode = status;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.end(JSON.stringify(body));
        };

        if (req.method !== 'GET') {
          res.setHeader('Allow', 'GET');
          sendJson(405, { status: 'method_not_allowed', detail: 'Only GET requests are permitted.' });
          return;
        }

        const parsedUrl = new URL(req.url ?? '/', 'http://localhost');
        const subPath = parsedUrl.pathname.replace(/\/+$/, '') || '/';
        const headers: Record<string, string> = { Accept: 'application/json' };
        let targetUrl = '';

        if (subPath === '/health') {
          targetUrl = `${apiTarget}/health`;
        } else if (subPath === '/overview') {
          const eco = parsedUrl.searchParams.get('ecosystem');
          const org = parsedUrl.searchParams.get('organization_id');
          if ((eco && eco !== 'internal') || (org && org.trim())) {
            sendJson(400, { status: 'invalid_ecosystem_context', detail: 'Internal ecosystem only.' });
            return;
          }
          targetUrl = `${apiTarget}/api/v1/ecosystem/overview?ecosystem=internal&include_registered=false`;
        } else if (subPath === '/audit/events') {
          const eco = parsedUrl.searchParams.get('ecosystem');
          const org = parsedUrl.searchParams.get('organization_id');
          if ((eco && eco !== 'internal') || (org && org.trim())) {
            sendJson(400, { status: 'invalid_ecosystem_context', detail: 'Internal ecosystem only.' });
            return;
          }
          const demoKey = readServerSideDemoKey();
          if (!demoKey) {
            sendJson(503, { status: 'server_not_configured', detail: 'Server-side internal read credential is not configured.' });
            return;
          }
          headers['X-AgentGuard-Demo-Key'] = demoKey;
          const out = new URLSearchParams({ ecosystem: 'internal' });
          const rawLimit = parsedUrl.searchParams.get('limit');
          const limitNum = rawLimit ? Number(rawLimit) : 100;
          out.set('limit', String(Number.isFinite(limitNum) ? Math.max(1, Math.min(500, Math.floor(limitNum))) : 100));
          const rawOffset = parsedUrl.searchParams.get('offset');
          if (rawOffset && Number.isFinite(Number(rawOffset)) && Number(rawOffset) >= 0) {
            out.set('offset', String(Math.floor(Number(rawOffset))));
          }
          const dec = parsedUrl.searchParams.get('decision')?.trim().toUpperCase();
          if (dec && VALID_DECISIONS.has(dec)) out.set('decision', dec);
          const aid = parsedUrl.searchParams.get('agent_id')?.trim();
          if (aid && SAFE_ID.test(aid)) out.set('agent_id', aid);
          const rid = parsedUrl.searchParams.get('request_id')?.trim();
          if (rid && SAFE_ID.test(rid)) out.set('request_id', rid);
          const desc = parsedUrl.searchParams.get('descending')?.trim().toLowerCase();
          if (desc === 'true' || desc === 'false') out.set('descending', desc);
          targetUrl = `${apiTarget}/api/v1/audit/events?${out.toString()}`;
        } else {
          next();
          return;
        }

        try {
          const upstream = await fetch(targetUrl, { method: 'GET', headers });
          const text = await upstream.text();
          const demoKey = readServerSideDemoKey();
          const safeText = demoKey && demoKey.length >= 4 ? text.split(demoKey).join('[REDACTED]') : text;
          res.statusCode = upstream.status;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Cache-Control', 'no-store');
          res.setHeader('X-Content-Type-Options', 'nosniff');
          res.end(safeText);
        } catch {
          sendJson(502, { status: 'upstream_unreachable', detail: 'Unable to reach local AgentGuard backend.' });
        }
      });
    },
  };
}

interface ResearchIndexEntry {
  file: string;
  experiment_id: string;
  name: string;
  profile: string;
  dataset_seed: number | null;
  timestamp_utc: string | null;
  metrics: Record<string, unknown>;
}

/**
 * Read-only plugin exposing existing `../research/results/*.json` artifacts
 * under `/static-research/*` during dev and bundling them into `dist/`.
 * Never modifies backend or research source files.
 */
function researchArtifactsPlugin(): Plugin {
  const buildManifest = () => {
    if (!fs.existsSync(RESEARCH_RESULTS_DIR)) {
      return { entries: [] as ResearchIndexEntry[], files: new Map<string, string>() };
    }
    const entries: ResearchIndexEntry[] = [];
    const files = new Map<string, string>();
    const names = fs
      .readdirSync(RESEARCH_RESULTS_DIR)
      .filter((f) => f.endsWith('.json') && /^[a-zA-Z0-9._-]+$/.test(f))
      .sort();

    for (const file of names) {
      try {
        const raw = fs.readFileSync(path.join(RESEARCH_RESULTS_DIR, file), 'utf-8');
        const parsed = JSON.parse(raw) as {
          experiment_id?: string;
          config?: { name?: string; profile?: string; dataset_seed?: number };
          metadata?: { timestamp_utc?: string };
          metrics?: Record<string, unknown>;
        };
        files.set(file, raw);
        entries.push({
          file,
          experiment_id: String(parsed.experiment_id ?? file.replace(/\.json$/, '')),
          name: String(parsed.config?.name ?? file),
          profile: String(parsed.config?.profile ?? 'unknown'),
          dataset_seed:
            typeof parsed.config?.dataset_seed === 'number'
              ? parsed.config.dataset_seed
              : null,
          timestamp_utc:
            typeof parsed.metadata?.timestamp_utc === 'string'
              ? parsed.metadata.timestamp_utc
              : null,
          metrics: parsed.metrics ?? {},
        });
      } catch {
        // Skip unreadable JSON artifacts without crashing the build.
      }
    }
    return { entries, files };
  };

  return {
    name: 'agentguard-static-research-artifacts',
    configureServer(server) {
      server.middlewares.use('/static-research', (req, res, next) => {
        if (req.method !== 'GET' && req.method !== 'HEAD') {
          res.statusCode = 405;
          res.end();
          return;
        }
        const urlPath = (req.url ?? '/').split('?')[0].replace(/^\/+/, '');
        const { entries, files } = buildManifest();
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        if (urlPath === 'index.json' || urlPath === '') {
          res.end(
            JSON.stringify({
              source: 'static-research-results',
              api_backed: false,
              artifacts: entries,
            }),
          );
          return;
        }
        const raw = files.get(urlPath);
        if (raw !== undefined) {
          res.end(raw);
          return;
        }
        next();
      });
    },
    generateBundle() {
      const { entries, files } = buildManifest();
      this.emitFile({
        type: 'asset',
        fileName: 'static-research/index.json',
        source: JSON.stringify(
          {
            source: 'static-research-results',
            api_backed: false,
            artifacts: entries,
          },
          null,
          2,
        ),
      });
      for (const [fileName, source] of files.entries()) {
        this.emitFile({
          type: 'asset',
          fileName: `static-research/${fileName}`,
          source,
        });
      }
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, __dirname, '');
  const apiTarget = env.VITE_DEV_PROXY_TARGET || 'http://127.0.0.1:8000';

  return {
    plugins: [react(), tailwindcss(), researchArtifactsPlugin(), internalBffDevPlugin(apiTarget)],
    server: {
      port: 5173,
      strictPort: false,
      proxy: {
        '/health': {
          target: apiTarget,
          changeOrigin: true,
        },
        '/api': {
          target: apiTarget,
          changeOrigin: true,
        },
      },
    },
    preview: {
      port: 4173,
      proxy: {
        '/health': {
          target: apiTarget,
          changeOrigin: true,
        },
        '/api': {
          target: apiTarget,
          changeOrigin: true,
        },
      },
    },
    test: {
      globals: true,
      environment: 'jsdom',
      setupFiles: ['./src/test/setup.ts'],
      css: false,
    },
  };
});
