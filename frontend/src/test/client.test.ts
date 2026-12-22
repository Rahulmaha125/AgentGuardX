import { afterEach, describe, expect, it, vi } from 'vitest';
import { AgentGuardClient, AUDIT_API_MAX_LIMIT, validateApiBaseUrl } from '../api/client';

describe('validateApiBaseUrl', () => {
  it('accepts empty string for same-origin proxy', () => {
    expect(validateApiBaseUrl('')).toEqual({ valid: true, normalized: '' });
    expect(validateApiBaseUrl('   ')).toEqual({ valid: true, normalized: '' });
  });

  it('normalizes trailing slashes for valid http(s) URLs', () => {
    expect(validateApiBaseUrl('http://127.0.0.1:8000///')).toEqual({
      valid: true,
      normalized: 'http://127.0.0.1:8000',
    });
    expect(validateApiBaseUrl('https://guard.example.com/api/')).toEqual({
      valid: true,
      normalized: 'https://guard.example.com/api',
    });
  });

  it('rejects invalid schemes and embedded credentials', () => {
    expect(validateApiBaseUrl('ftp://host').valid).toBe(false);
    expect(validateApiBaseUrl('http://user:pass@127.0.0.1:8000').valid).toBe(false);
    expect(validateApiBaseUrl('not a url').valid).toBe(false);
  });
});

describe('AgentGuardClient', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('handles /health success and malformed JSON safely', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify({ status: 'ok', service: 'agentguard-api' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const client = new AgentGuardClient({ baseUrl: '', timeoutMs: 2000 });
    const ok = await client.health();
    expect(ok.ok).toBe(true);
    expect(ok.data).toEqual({ status: 'ok', service: 'agentguard-api' });

    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response('{not-json', {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const bad = await client.health();
    expect(bad.ok).toBe(false);
    expect(bad.kind).toBe('malformed');
  });

  it('enforces audit limit <= 500 and strict internal/external header scoping', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(
        JSON.stringify({
          total_count: 0,
          limit: 500,
          offset: 0,
          metrics: {
            total_events: 0,
            allowed_count: 0,
            blocked_count: 0,
            approval_required_count: 0,
            error_count: 0,
            security_alerts_count: 0,
            success_rate: null,
          },
          events: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      ),
    );

    const client = new AgentGuardClient({
      baseUrl: '',
      timeoutMs: 2000,
      demoKey: 'secret-demo-key-value',
      adminKey: 'secret-admin-key-value',
    });

    await client.listAuditEvents({
      ecosystem: 'internal',
      organizationId: 'should-be-ignored',
      limit: 5000,
    });
    const [intUrl, intInit] = fetchMock.mock.calls[0];
    expect(String(intUrl)).toContain(`limit=${AUDIT_API_MAX_LIMIT}`);
    expect(String(intUrl)).not.toContain('organization_id');
    expect((intInit?.headers as Record<string, string>)['X-AgentGuard-Demo-Key']).toBe('secret-demo-key-value');
    expect((intInit?.headers as Record<string, string>)['X-AgentGuard-Admin-Key']).toBeUndefined();

    // External without orgId must fail fast before network call
    const missingOrg = await client.listAuditEvents({ ecosystem: 'external' });
    expect(missingOrg.ok).toBe(false);
    expect(missingOrg.kind).toBe('config');

    await client.listAuditEvents({ ecosystem: 'external', organizationId: 'org-alpha', limit: 100 });
    const [extUrl, extInit] = fetchMock.mock.calls[1];
    expect(String(extUrl)).toContain('ecosystem=external');
    expect(String(extUrl)).toContain('organization_id=org-alpha');
    expect((extInit?.headers as Record<string, string>)['X-AgentGuard-Admin-Key']).toBe('secret-admin-key-value');
    expect((extInit?.headers as Record<string, string>)['X-AgentGuard-Demo-Key']).toBeUndefined();
  });

  it('paginates fetchScopedAuditWindow in 500-event chunks', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (url) => {
      const u = new URL(String(url), 'http://localhost');
      const offset = Number(u.searchParams.get('offset') ?? 0);
      const count = offset === 0 ? 500 : 120;
      const events = Array.from({ length: count }, (_, i) => ({
        event_id: `ev-${offset + i}`,
        request_id: `req-${offset + i}`,
        agent_id: 'coordinator-agent',
        event_type: 'tool_execution',
        status: 'allowed',
        decision: 'ALLOW',
        timestamp: '2026-12-18T00:00:00Z',
      }));
      return new Response(
        JSON.stringify({
          total_count: 620,
          limit: 500,
          offset,
          metrics: {
            total_events: 620,
            allowed_count: 620,
            blocked_count: 0,
            approval_required_count: 0,
            error_count: 0,
            security_alerts_count: 0,
            success_rate: 100,
          },
          events,
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    });

    const client = new AgentGuardClient({ baseUrl: '', timeoutMs: 2000, demoKey: 'dk' });
    const res = await client.fetchScopedAuditWindow({ ecosystem: 'internal', maxEvents: 1500 });
    expect(res.ok).toBe(true);
    expect(res.data?.events).toHaveLength(620);
    expect(res.data?.truncated).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('handles backend network error without leaking credentials', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new Error('Failed to fetch'));
    const client = new AgentGuardClient({
      baseUrl: '',
      timeoutMs: 2000,
      adminKey: 'top-secret-admin-key',
    });
    const res = await client.listOrganizations();
    expect(res.ok).toBe(false);
    expect(res.kind).toBe('network');
    expect(res.error).not.toContain('top-secret-admin-key');
  });

  it('blocks path traversal on static research artifacts', async () => {
    const client = new AgentGuardClient({ baseUrl: '', timeoutMs: 2000 });
    const res = await client.getResearchArtifact('../.env.json');
    expect(res.ok).toBe(false);
    expect(res.kind).toBe('config');
  });

  it('routes keyless internal read-only calls through /api/internal/* BFF with no browser key headers', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const u = String(input);
      if (u.includes('/api/internal/health')) {
        return new Response(JSON.stringify({ status: 'ok', service: 'agentguard-api' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (u.includes('/api/internal/overview')) {
        return new Response(
          JSON.stringify({
            active_ecosystem: 'internal',
            default_ecosystem: 'internal',
            organization_id: null,
            connected: true,
            agents: [],
            connected_organizations: [],
            recent_audit_events: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          total_count: 0,
          limit: 100,
          offset: 0,
          metrics: {
            total_events: 0,
            allowed_count: 0,
            blocked_count: 0,
            approval_required_count: 0,
            error_count: 0,
            security_alerts_count: 0,
            success_rate: null,
          },
          events: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    });

    const client = new AgentGuardClient({ baseUrl: '', timeoutMs: 2000 });
    await client.health();
    await client.getEcosystemOverview({ ecosystem: 'internal' });
    await client.listAuditEvents({ ecosystem: 'internal', limit: 100 });

    expect(String(fetchMock.mock.calls[0][0])).toBe('/api/internal/health');
    expect(String(fetchMock.mock.calls[1][0])).toBe('/api/internal/overview');
    expect(String(fetchMock.mock.calls[2][0])).toContain('/api/internal/audit/events');
    for (const [, init] of fetchMock.mock.calls) {
      const h = (init?.headers as Record<string, string> | undefined) ?? {};
      expect(h['X-AgentGuard-Demo-Key']).toBeUndefined();
      expect(h['X-AgentGuard-Admin-Key']).toBeUndefined();
    }
  });

  it('sends external control-plane POST requests with exact auth headers and credentials omit', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
      new Response(JSON.stringify({ organization_id: 'acme', agent_id: 'bot-1', connection_status: 'active' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );

    const client = new AgentGuardClient({
      baseUrl: '',
      timeoutMs: 2000,
      adminKey: 'admin-key-secret',
    });

    await client.registerExternalOrganization({ organization_id: 'acme', name: 'Acme' });
    await client.registerExternalAgent({
      organization_id: 'acme',
      agent_id: 'bot-1',
      name: 'Bot 1',
      role: 'external_agent',
      allowed_tools: ['sandbox_account_lookup'],
      credential: 'agent-cred-1234',
    });
    await client.connectExternalAgent({ organization_id: 'acme', agent_id: 'bot-1' }, 'ext-token-5678');
    await client.revokeExternalAgent({ organization_id: 'acme', agent_id: 'bot-1' });
    await client.rotateExternalAgentCredential({
      organization_id: 'acme',
      agent_id: 'bot-1',
      credential: 'new-cred-9999',
    });

    expect(fetchMock).toHaveBeenCalledTimes(5);
    const expected = [
      ['/api/v1/external/organizations', 'X-AgentGuard-Admin-Key', 'admin-key-secret'],
      ['/api/v1/external/agents/register', 'X-AgentGuard-Admin-Key', 'admin-key-secret'],
      ['/api/v1/external/agents/connect', 'X-External-Token', 'ext-token-5678'],
      ['/api/v1/external/agents/revoke', 'X-AgentGuard-Admin-Key', 'admin-key-secret'],
      ['/api/v1/external/agents/rotate-credential', 'X-AgentGuard-Admin-Key', 'admin-key-secret'],
    ] as const;

    expected.forEach(([path, headerName, headerVal], idx) => {
      const [url, init] = fetchMock.mock.calls[idx];
      expect(String(url)).toBe(path);
      expect(init?.method).toBe('POST');
      expect(init?.credentials).toBe('omit');
      const headers = (init?.headers as Record<string, string>) ?? {};
      expect(headers[headerName]).toBe(headerVal);
      if (path.endsWith('/connect')) {
        expect(headers['X-AgentGuard-Admin-Key']).toBeUndefined();
      }
    });
  });
});
