import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, loadEnv, type Plugin } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const RESEARCH_RESULTS_DIR = path.resolve(__dirname, '..', 'research', 'results');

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
    plugins: [react(), tailwindcss(), researchArtifactsPlugin()],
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
