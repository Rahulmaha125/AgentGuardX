/**
 * Hardened server-side BFF proxy helper for read-only AgentGuardX Internal endpoints.
 *
 * Security invariants:
 * - Reads secrets strictly from server-side `process.env` (NEVER `VITE_*`).
 * - Uses ONLY least-privilege `AGENTGUARD_DEMO_EXECUTION_KEY` (never Admin Key).
 * - GET-only (405 for all mutating methods).
 * - Hard-locks `ecosystem=internal` and rejects `organization_id` or `ecosystem != internal`.
 * - Allowlists and validates query parameters before forwarding upstream.
 * - Fails closed (503) if the server-side Demo Key is not configured.
 * - Never reflects upstream headers, secrets, or stack traces to callers.
 */

const DEFAULT_INTERNAL_ORIGIN = 'https://agentguardx.onrender.com';
const UPSTREAM_TIMEOUT_MS = 55_000;
const VALID_DECISIONS = new Set(['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL']);
const SAFE_ID_PATTERN = /^[a-zA-Z0-9._:-]{1,128}$/;

export function getInternalOrigin(env: NodeJS.ProcessEnv = process.env): string {
  const raw = (env.INTERNAL_API_ORIGIN ?? '').trim();
  const candidate = raw || DEFAULT_INTERNAL_ORIGIN;
  const parsed = new URL(candidate);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Invalid INTERNAL_API_ORIGIN scheme');
  }
  if (parsed.username || parsed.password) {
    throw new Error('INTERNAL_API_ORIGIN must not contain embedded credentials');
  }
  return candidate.replace(/\/+$/, '');
}

function jsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

function redactSecret(text: string, secret: string | undefined): string {
  if (!secret || secret.length < 4) return text;
  return text.split(secret).join('[REDACTED]');
}

export function buildInternalAuditQuery(url: URL): { ok: true; params: URLSearchParams } | { ok: false; detail: string } {
  const eco = url.searchParams.get('ecosystem');
  if (eco !== null && eco.trim() !== '' && eco.trim() !== 'internal') {
    return { ok: false, detail: 'This endpoint serves internal ecosystem data only.' };
  }

  const orgId = url.searchParams.get('organization_id');
  if (orgId !== null && orgId.trim() !== '') {
    return { ok: false, detail: 'organization_id is not permitted on the internal proxy endpoint.' };
  }

  const params = new URLSearchParams();
  params.set('ecosystem', 'internal');

  const rawLimit = url.searchParams.get('limit');
  if (rawLimit !== null && rawLimit.trim() !== '') {
    const n = Number(rawLimit);
    if (!Number.isFinite(n)) {
      return { ok: false, detail: 'Invalid limit parameter.' };
    }
    params.set('limit', String(Math.max(1, Math.min(500, Math.floor(n)))));
  } else {
    params.set('limit', '100');
  }

  const rawOffset = url.searchParams.get('offset');
  if (rawOffset !== null && rawOffset.trim() !== '') {
    const n = Number(rawOffset);
    if (!Number.isFinite(n) || n < 0 || n > 50_000) {
      return { ok: false, detail: 'Invalid offset parameter.' };
    }
    params.set('offset', String(Math.floor(n)));
  }

  const rawDecision = url.searchParams.get('decision');
  if (rawDecision !== null && rawDecision.trim() !== '') {
    const upper = rawDecision.trim().toUpperCase();
    if (!VALID_DECISIONS.has(upper)) {
      return { ok: false, detail: 'Invalid decision filter.' };
    }
    params.set('decision', upper);
  }

  const rawAgentId = url.searchParams.get('agent_id');
  if (rawAgentId !== null && rawAgentId.trim() !== '') {
    const trimmed = rawAgentId.trim();
    if (!SAFE_ID_PATTERN.test(trimmed)) {
      return { ok: false, detail: 'Invalid agent_id parameter.' };
    }
    params.set('agent_id', trimmed);
  }

  const rawRequestId = url.searchParams.get('request_id');
  if (rawRequestId !== null && rawRequestId.trim() !== '') {
    const trimmed = rawRequestId.trim();
    if (!SAFE_ID_PATTERN.test(trimmed)) {
      return { ok: false, detail: 'Invalid request_id parameter.' };
    }
    params.set('request_id', trimmed);
  }

  const rawDesc = url.searchParams.get('descending');
  if (rawDesc !== null && rawDesc.trim() !== '') {
    const lower = rawDesc.trim().toLowerCase();
    if (lower !== 'true' && lower !== 'false') {
      return { ok: false, detail: 'Invalid descending parameter.' };
    }
    params.set('descending', lower);
  }

  return { ok: true, params };
}

export async function proxyInternalGet(
  request: Request,
  upstreamPath: string,
  options?: {
    params?: URLSearchParams;
    injectDemoKey?: boolean;
    env?: NodeJS.ProcessEnv;
  },
): Promise<Response> {
  if (request.method !== 'GET') {
    return new Response(
      JSON.stringify({ status: 'method_not_allowed', detail: 'Only GET requests are permitted.' }),
      {
        status: 405,
        headers: {
          Allow: 'GET',
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        },
      },
    );
  }

  const env = options?.env ?? process.env;
  let origin: string;
  try {
    origin = getInternalOrigin(env);
  } catch {
    return jsonResponse(
      { status: 'server_configuration_error', detail: 'Internal backend origin is misconfigured.' },
      500,
    );
  }

  const demoKey = (env.AGENTGUARD_DEMO_EXECUTION_KEY ?? '').trim();
  if (options?.injectDemoKey && !demoKey) {
    return jsonResponse(
      {
        status: 'server_not_configured',
        detail: 'Server-side internal read credential is not configured.',
      },
      503,
    );
  }

  const query = options?.params?.toString();
  const targetUrl = `${origin}${upstreamPath}${query ? `?${query}` : ''}`;

  const upstreamHeaders: Record<string, string> = {
    Accept: 'application/json',
  };
  if (options?.injectDemoKey && demoKey) {
    upstreamHeaders['X-AgentGuard-Demo-Key'] = demoKey;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);

  try {
    const upstream = await fetch(targetUrl, {
      method: 'GET',
      headers: upstreamHeaders,
      signal: controller.signal,
    });

    const rawBody = await upstream.text();
    const safeBody = redactSecret(rawBody, demoKey);

    let parsed: unknown = null;
    if (safeBody.trim()) {
      try {
        parsed = JSON.parse(safeBody);
      } catch {
        return jsonResponse(
          { status: 'upstream_invalid_json', detail: 'Upstream backend returned invalid JSON.' },
          502,
        );
      }
    }

    if (upstream.status >= 400 && parsed === null) {
      return jsonResponse(
        { status: 'upstream_error', detail: `Upstream request failed (HTTP ${upstream.status}).` },
        upstream.status,
      );
    }

    return jsonResponse(parsed ?? {}, upstream.status);
  } catch (err) {
    const isTimeout = err instanceof Error && err.name === 'AbortError';
    return jsonResponse(
      {
        status: isTimeout ? 'upstream_timeout' : 'upstream_unreachable',
        detail: isTimeout
          ? 'Upstream backend timed out.'
          : 'Unable to reach upstream internal backend.',
      },
      isTimeout ? 504 : 502,
    );
  } finally {
    clearTimeout(timer);
  }
}
