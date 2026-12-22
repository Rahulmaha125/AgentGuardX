import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildInternalAuditQuery, getInternalOrigin, proxyInternalGet } from '../../api/_internalProxy';

describe('internal BFF proxy security invariants', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('rejects invalid INTERNAL_API_ORIGIN schemes and embedded credentials', () => {
    expect(getInternalOrigin({})).toBe('https://agentguardx.onrender.com');
    expect(getInternalOrigin({ INTERNAL_API_ORIGIN: 'https://internal.example.com///' })).toBe(
      'https://internal.example.com',
    );
    expect(() => getInternalOrigin({ INTERNAL_API_ORIGIN: 'ftp://bad.host' })).toThrow();
    expect(() =>
      getInternalOrigin({ INTERNAL_API_ORIGIN: 'https://user:pass@bad.host' }),
    ).toThrow();
  });

  it('hard-locks audit queries to internal ecosystem and clamps limit <= 500', () => {
    const ok = buildInternalAuditQuery(
      new URL('https://example.com/api/internal/audit/events?limit=5000&decision=allow&agent_id=coordinator-agent&descending=true'),
    );
    expect(ok.ok).toBe(true);
    if (ok.ok) {
      expect(ok.params.get('ecosystem')).toBe('internal');
      expect(ok.params.get('limit')).toBe('500');
      expect(ok.params.get('decision')).toBe('ALLOW');
      expect(ok.params.get('agent_id')).toBe('coordinator-agent');
      expect(ok.params.get('descending')).toBe('true');
    }

    const extAttempt = buildInternalAuditQuery(
      new URL('https://example.com/api/internal/audit/events?ecosystem=external'),
    );
    expect(extAttempt.ok).toBe(false);

    const orgAttempt = buildInternalAuditQuery(
      new URL('https://example.com/api/internal/audit/events?organization_id=test-org'),
    );
    expect(orgAttempt.ok).toBe(false);

    const badDecision = buildInternalAuditQuery(
      new URL('https://example.com/api/internal/audit/events?decision=ALLOW;DROP'),
    );
    expect(badDecision.ok).toBe(false);

    const badAgent = buildInternalAuditQuery(
      new URL('https://example.com/api/internal/audit/events?agent_id=../../etc/passwd'),
    );
    expect(badAgent.ok).toBe(false);
  });

  it('blocks non-GET methods with 405 Method Not Allowed', async () => {
    const req = new Request('https://example.com/api/internal/audit/events', { method: 'POST' });
    const res = await proxyInternalGet(req, '/api/v1/audit/events', { injectDemoKey: true });
    expect(res.status).toBe(405);
    expect(res.headers.get('Allow')).toBe('GET');
  });

  it('fails closed with 503 when server-side Demo Key is not configured', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    const req = new Request('https://example.com/api/internal/audit/events', { method: 'GET' });
    const res = await proxyInternalGet(req, '/api/v1/audit/events', {
      injectDemoKey: true,
      env: {},
    });
    expect(res.status).toBe(503);
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('injects X-AgentGuard-Demo-Key server-side only and redacts echoed secrets', async () => {
    const secret = 'super-secret-demo-key-value-123456';
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ detail: `echoed ${secret} accidentally` }), {
        status: 500,
        headers: { 'content-type': 'application/json' },
      }),
    );

    const req = new Request('https://example.com/api/internal/audit/events', {
      method: 'GET',
      headers: { 'X-AgentGuard-Admin-Key': 'caller-must-not-forward' },
    });
    const res = await proxyInternalGet(req, '/api/v1/audit/events', {
      params: new URLSearchParams({ ecosystem: 'internal', limit: '50' }),
      injectDemoKey: true,
      env: {
        AGENTGUARD_DEMO_EXECUTION_KEY: secret,
        AGENTGUARD_EXTERNAL_ADMIN_KEY: 'must-never-be-sent',
        INTERNAL_API_ORIGIN: 'https://backend.example.com',
      },
    });

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [targetUrl, init] = fetchSpy.mock.calls[0];
    expect(String(targetUrl)).toBe(
      'https://backend.example.com/api/v1/audit/events?ecosystem=internal&limit=50',
    );
    const sentHeaders = init?.headers as Record<string, string>;
    expect(sentHeaders['X-AgentGuard-Demo-Key']).toBe(secret);
    expect(sentHeaders['X-AgentGuard-Admin-Key']).toBeUndefined();

    const text = await res.text();
    expect(text).not.toContain(secret);
    expect(text).toContain('[REDACTED]');
    expect(res.headers.get('Cache-Control')).toBe('no-store');
    expect(res.headers.get('X-Content-Type-Options')).toBe('nosniff');
  });
});
