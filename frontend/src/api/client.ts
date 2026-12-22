import type {
  AuditEventsPageResponse,
  AuditTrailIntegrityResponse,
  BehavioralBaselineResponse,
  EcosystemMode,
  EcosystemOverviewResponse,
  ExecutionHistoryResponse,
  ExternalAdapterInfo,
  ExternalAgentRegisterPayload,
  ExternalAgentView,
  ExternalConnectPayload,
  ExternalOrganizationCreatePayload,
  ExternalOrganizationResponse,
  ExternalOrganizationSummary,
  ExternalRevokePayload,
  ExternalRotateCredentialPayload,
  HealthResponse,
  Phase3PolicyRecord,
  PolicyConflictRecord,
  ResearchArtifactDetail,
  ResearchIndexResponse,
  RiskLevelResponse,
  SecuritySummaryResponse,
  ThreatAnalysisResponse,
  TrustEvaluationResponse,
  TrustHistoryResponse,
  TrustScoreResponse,
  TrustThresholdResponse,
} from '../types/api';

// Type alias keeping external agent listing explicit
export type { ExternalAgentView } from '../types/api';

export type ApiErrorKind = 'network' | 'timeout' | 'auth' | 'http' | 'malformed' | 'config';

export interface ApiResult<T> {
  ok: boolean;
  status: number | null;
  data: T | null;
  error: string | null;
  kind?: ApiErrorKind;
}

export interface ClientConfig {
  baseUrl: string;
  timeoutMs: number;
  adminKey?: string;
  demoKey?: string;
}

export const DEFAULT_TIMEOUT_MS = 60000;
export const AUDIT_API_MAX_LIMIT = 500;

/**
 * Validates the backend API URL.
 * Empty string ("") is valid and recommended (same-origin proxy).
 * Rejects embedded credentials and unsupported schemes.
 */
export function validateApiBaseUrl(raw: string): { valid: boolean; normalized: string; error?: string } {
  const trimmed = (raw ?? '').trim();
  if (!trimmed) {
    return { valid: true, normalized: '' };
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { valid: false, normalized: '', error: 'API URL must use http:// or https://' };
    }
    if (parsed.username || parsed.password) {
      return { valid: false, normalized: '', error: 'API URL must not contain embedded credentials.' };
    }
    return { valid: true, normalized: trimmed.replace(/\/+$/, '') };
  } catch {
    return { valid: false, normalized: '', error: 'Enter a valid HTTP(S) URL or leave empty for same-origin proxy.' };
  }
}

function buildUrl(
  baseUrl: string,
  path: string,
  params?: Record<string, string | number | boolean | null | undefined>,
): string {
  const search = new URLSearchParams();
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') {
        search.set(k, String(v));
      }
    }
  }
  const query = search.toString();
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  return `${baseUrl}${normalizedPath}${query ? `?${query}` : ''}`;
}

function safeErrorDetail(payload: unknown, fallback: string): string {
  if (payload && typeof payload === 'object' && 'detail' in payload) {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === 'string' && detail.trim()) {
      return detail.trim().slice(0, 300);
    }
  }
  return fallback;
}

export class AgentGuardClient {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly adminKey?: string;
  private readonly demoKey?: string;

  constructor(config: ClientConfig) {
    const check = validateApiBaseUrl(config.baseUrl);
    if (!check.valid) {
      throw new Error(check.error ?? 'Invalid API base URL');
    }
    this.baseUrl = check.normalized;
    this.timeoutMs = Math.max(1000, Math.min(60000, config.timeoutMs || DEFAULT_TIMEOUT_MS));
    this.adminKey = config.adminKey?.trim() || undefined;
    this.demoKey = config.demoKey?.trim() || undefined;
  }

  private async requestJson<T>(
    path: string,
    options?: {
      method?: 'GET' | 'POST';
      body?: unknown;
      params?: Record<string, string | number | boolean | null | undefined>;
      headers?: Record<string, string | undefined>;
      signal?: AbortSignal;
      validate?: (value: unknown) => value is T;
      useBaseUrl?: boolean;
    },
  ): Promise<ApiResult<T>> {
    const url = buildUrl(options?.useBaseUrl === false ? '' : this.baseUrl, path, options?.params);
    const controller = new AbortController();
    let timedOut = false;

    const timer = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, this.timeoutMs);

    const onExternalAbort = () => controller.abort();
    options?.signal?.addEventListener('abort', onExternalAbort, { once: true });

    const headers: Record<string, string> = { Accept: 'application/json' };
    const method = options?.method ?? 'GET';
    if (options?.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    if (options?.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (v && v.trim()) {
          headers[k] = v.trim();
        }
      }
    }

    try {
      const response = await fetch(url, {
        method,
        headers,
        body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
        signal: controller.signal,
        credentials: 'omit',
      });

      const contentType = response.headers.get('content-type') ?? '';
      let payload: unknown = null;
      const text = await response.text();
      if (text.trim()) {
        if (contentType.includes('application/json') || text.trim().startsWith('{') || text.trim().startsWith('[')) {
          try {
            payload = JSON.parse(text);
          } catch {
            return {
              ok: false,
              status: response.status,
              data: null,
              error: 'Backend returned malformed JSON.',
              kind: 'malformed',
            };
          }
        } else if (response.ok) {
          return {
            ok: false,
            status: response.status,
            data: null,
            error: 'Unexpected non-JSON response from backend.',
            kind: 'malformed',
          };
        }
      }

      if (!response.ok) {
        const isAuth = response.status === 401 || response.status === 403;
        return {
          ok: false,
          status: response.status,
          data: null,
          error: safeErrorDetail(
            payload,
            isAuth
              ? `Authentication required (HTTP ${response.status}).`
              : `Request failed (HTTP ${response.status}).`,
          ),
          kind: isAuth ? 'auth' : 'http',
        };
      }

      if (payload === null) {
        return {
          ok: false,
          status: response.status,
          data: null,
          error: 'Backend returned an empty response.',
          kind: 'malformed',
        };
      }

      if (options?.validate && !options.validate(payload)) {
        return {
          ok: false,
          status: response.status,
          data: null,
          error: 'Response payload did not match the expected schema.',
          kind: 'malformed',
        };
      }

      return {
        ok: true,
        status: response.status,
        data: payload as T,
        error: null,
      };
    } catch (err) {
      if (timedOut) {
        return {
          ok: false,
          status: null,
          data: null,
          error: `Backend request timed out after ${Math.round(this.timeoutMs / 1000)}s.`,
          kind: 'timeout',
        };
      }
      if (err instanceof DOMException && err.name === 'AbortError') {
        return {
          ok: false,
          status: null,
          data: null,
          error: 'Request cancelled.',
          kind: 'network',
        };
      }
      return {
        ok: false,
        status: null,
        data: null,
        error: 'Unable to reach AgentGuard FastAPI backend.',
        kind: 'network',
      };
    } finally {
      window.clearTimeout(timer);
      options?.signal?.removeEventListener('abort', onExternalAbort);
    }
  }

  /**
   * True when same-origin Vercel/Vite server-side internal BFF routes should be used
   * (zero manual keys in browser; server injects least-privilege Demo Key).
   */
  private get useInternalBff(): boolean {
    return this.baseUrl === '';
  }

  health(signal?: AbortSignal): Promise<ApiResult<HealthResponse>> {
    const path = this.useInternalBff ? '/api/internal/health' : '/health';
    return this.requestJson<HealthResponse>(path, {
      useBaseUrl: this.useInternalBff ? false : undefined,
      signal,
      validate: (v): v is HealthResponse =>
        typeof v === 'object' &&
        v !== null &&
        typeof (v as HealthResponse).status === 'string' &&
        typeof (v as HealthResponse).service === 'string',
    });
  }

  getEcosystemOverview(
    options: {
      ecosystem: EcosystemMode;
      organizationId?: string;
      includeRegistered?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<ApiResult<EcosystemOverviewResponse>> {
    if (options.ecosystem === 'external' && !options.organizationId?.trim()) {
      return Promise.resolve({
        ok: false,
        status: null,
        data: null,
        error: 'Select an active external organization.',
        kind: 'config',
      });
    }
    if (options.ecosystem === 'internal' && this.useInternalBff) {
      return this.requestJson<EcosystemOverviewResponse>('/api/internal/overview', {
        useBaseUrl: false,
        signal,
        validate: (v): v is EcosystemOverviewResponse =>
          typeof v === 'object' &&
          v !== null &&
          Array.isArray((v as EcosystemOverviewResponse).agents),
      });
    }
    const headers: Record<string, string | undefined> = {};
    if (options.ecosystem === 'external' && this.adminKey) {
      headers['X-AgentGuard-Admin-Key'] = this.adminKey;
    } else if (options.ecosystem === 'internal' && this.adminKey) {
      headers['X-AgentGuard-Admin-Key'] = this.adminKey;
    }
    return this.requestJson<EcosystemOverviewResponse>('/api/v1/ecosystem/overview', {
      params: {
        ecosystem: options.ecosystem,
        organization_id: options.ecosystem === 'external' ? options.organizationId?.trim() : undefined,
        include_registered: options.ecosystem === 'external' ? Boolean(options.includeRegistered) : false,
      },
      headers,
      signal,
      validate: (v): v is EcosystemOverviewResponse =>
        typeof v === 'object' &&
        v !== null &&
        Array.isArray((v as EcosystemOverviewResponse).agents),
    });
  }

  listOrganizations(signal?: AbortSignal): Promise<ApiResult<ExternalOrganizationSummary[]>> {
    return this.requestJson<ExternalOrganizationSummary[]>('/api/v1/external/organizations', {
      headers: { 'X-AgentGuard-Admin-Key': this.adminKey },
      signal,
      validate: (v): v is ExternalOrganizationSummary[] => Array.isArray(v),
    });
  }

  listExternalAgents(
    organizationId?: string,
    signal?: AbortSignal,
  ): Promise<ApiResult<ExternalAgentView[]>> {
    return this.requestJson<ExternalAgentView[]>('/api/v1/external/agents', {
      params: { organization_id: organizationId?.trim() || undefined },
      headers: { 'X-AgentGuard-Admin-Key': this.adminKey },
      signal,
      validate: (v): v is ExternalAgentView[] => Array.isArray(v),
    });
  }

  listAdapters(signal?: AbortSignal): Promise<ApiResult<ExternalAdapterInfo[]>> {
    return this.requestJson<ExternalAdapterInfo[]>('/api/v1/external/adapters', {
      signal,
      validate: (v): v is ExternalAdapterInfo[] => Array.isArray(v),
    });
  }

  /* External Control-Plane Operations (strictly Admin-Key or External-Token protected) */

  registerExternalOrganization(
    payload: ExternalOrganizationCreatePayload,
    signal?: AbortSignal,
  ): Promise<ApiResult<ExternalOrganizationResponse>> {
    return this.requestJson<ExternalOrganizationResponse>('/api/v1/external/organizations', {
      method: 'POST',
      body: payload,
      headers: { 'X-AgentGuard-Admin-Key': this.adminKey },
      signal,
    });
  }

  registerExternalAgent(
    payload: ExternalAgentRegisterPayload,
    signal?: AbortSignal,
  ): Promise<ApiResult<ExternalAgentView>> {
    return this.requestJson<ExternalAgentView>('/api/v1/external/agents/register', {
      method: 'POST',
      body: payload,
      headers: { 'X-AgentGuard-Admin-Key': this.adminKey },
      signal,
    });
  }

  connectExternalAgent(
    payload: ExternalConnectPayload,
    externalToken: string,
    signal?: AbortSignal,
  ): Promise<ApiResult<ExternalAgentView>> {
    return this.requestJson<ExternalAgentView>('/api/v1/external/agents/connect', {
      method: 'POST',
      body: payload,
      headers: { 'X-External-Token': externalToken },
      signal,
    });
  }

  revokeExternalAgent(
    payload: ExternalRevokePayload,
    signal?: AbortSignal,
  ): Promise<ApiResult<ExternalAgentView>> {
    return this.requestJson<ExternalAgentView>('/api/v1/external/agents/revoke', {
      method: 'POST',
      body: payload,
      headers: { 'X-AgentGuard-Admin-Key': this.adminKey },
      signal,
    });
  }

  rotateExternalAgentCredential(
    payload: ExternalRotateCredentialPayload,
    signal?: AbortSignal,
  ): Promise<ApiResult<ExternalAgentView>> {
    return this.requestJson<ExternalAgentView>('/api/v1/external/agents/rotate-credential', {
      method: 'POST',
      body: payload,
      headers: { 'X-AgentGuard-Admin-Key': this.adminKey },
      signal,
    });
  }

  listAuditEvents(
    options: {
      ecosystem: EcosystemMode;
      organizationId?: string;
      requestId?: string;
      agentId?: string;
      decision?: string;
      limit?: number;
      offset?: number;
      descending?: boolean;
    },
    signal?: AbortSignal,
  ): Promise<ApiResult<AuditEventsPageResponse>> {
    if (options.ecosystem === 'external' && !options.organizationId?.trim()) {
      return Promise.resolve({
        ok: false,
        status: null,
        data: null,
        error: 'An organization ID is required for external audit queries.',
        kind: 'config',
      });
    }

    const safeLimit = Math.max(1, Math.min(AUDIT_API_MAX_LIMIT, Math.floor(options.limit ?? 100)));
    const safeOffset = Math.max(0, Math.floor(options.offset ?? 0));

    // When using same-origin proxy with no explicit operator Demo/Admin Key override,
    // route internal read-only audit queries through the server-side BFF (/api/internal/audit/events)
    // so visitors never need to enter keys in Settings.
    const routeViaInternalBff =
      options.ecosystem === 'internal' &&
      this.useInternalBff &&
      !this.demoKey &&
      !this.adminKey;

    if (routeViaInternalBff) {
      return this.requestJson<AuditEventsPageResponse>('/api/internal/audit/events', {
        useBaseUrl: false,
        params: {
          request_id: options.requestId?.trim() || undefined,
          agent_id: options.agentId?.trim() || undefined,
          decision: options.decision && options.decision !== 'ALL' ? options.decision : undefined,
          limit: safeLimit,
          offset: safeOffset,
          descending: options.descending ?? true,
        },
        signal,
        validate: (v): v is AuditEventsPageResponse =>
          typeof v === 'object' &&
          v !== null &&
          Array.isArray((v as AuditEventsPageResponse).events) &&
          typeof (v as AuditEventsPageResponse).total_count === 'number' &&
          typeof (v as AuditEventsPageResponse).metrics === 'object' &&
          (v as AuditEventsPageResponse).metrics !== null,
      });
    }

    const headers: Record<string, string | undefined> = {};
    // Match api/external_routes.py:1029: internal queries accept Demo Key OR Admin Key.
    if (options.ecosystem === 'internal' && this.demoKey) {
      headers['X-AgentGuard-Demo-Key'] = this.demoKey;
    } else if (this.adminKey) {
      headers['X-AgentGuard-Admin-Key'] = this.adminKey;
    }

    return this.requestJson<AuditEventsPageResponse>('/api/v1/audit/events', {
      params: {
        ecosystem: options.ecosystem,
        organization_id: options.ecosystem === 'external' ? options.organizationId?.trim() : undefined,
        request_id: options.requestId?.trim() || undefined,
        agent_id: options.agentId?.trim() || undefined,
        decision: options.decision && options.decision !== 'ALL' ? options.decision : undefined,
        limit: safeLimit,
        offset: safeOffset,
        descending: options.descending ?? true,
      },
      headers,
      signal,
      validate: (v): v is AuditEventsPageResponse =>
        typeof v === 'object' &&
        v !== null &&
        Array.isArray((v as AuditEventsPageResponse).events) &&
        typeof (v as AuditEventsPageResponse).total_count === 'number' &&
        typeof (v as AuditEventsPageResponse).metrics === 'object' &&
        (v as AuditEventsPageResponse).metrics !== null,
    });
  }

  /**
   * Fetches up to `maxEvents` strictly respecting backend `le=500` page cap.
   */
  async fetchScopedAuditWindow(
    options: {
      ecosystem: EcosystemMode;
      organizationId?: string;
      maxEvents?: number;
    },
    signal?: AbortSignal,
  ): Promise<ApiResult<AuditEventsPageResponse & { truncated: boolean }>> {
    const maxEvents = Math.max(AUDIT_API_MAX_LIMIT, Math.min(5000, options.maxEvents ?? 1500));
    const first = await this.listAuditEvents(
      {
        ecosystem: options.ecosystem,
        organizationId: options.organizationId,
        limit: AUDIT_API_MAX_LIMIT,
        offset: 0,
        descending: true,
      },
      signal,
    );
    if (!first.ok || !first.data) {
      return {
        ok: false,
        status: first.status,
        data: null,
        error: first.error,
        kind: first.kind,
      };
    }

    const collected = [...first.data.events];
    const targetTotal = Math.min(first.data.total_count, maxEvents);
    let offset = collected.length;

    while (offset < targetTotal) {
      const next = await this.listAuditEvents(
        {
          ecosystem: options.ecosystem,
          organizationId: options.organizationId,
          limit: Math.min(AUDIT_API_MAX_LIMIT, targetTotal - offset),
          offset,
          descending: true,
        },
        signal,
      );
      if (!next.ok || !next.data || next.data.events.length === 0) {
        break;
      }
      collected.push(...next.data.events);
      offset += next.data.events.length;
    }

    return {
      ok: true,
      status: first.status,
      error: null,
      data: {
        ...first.data,
        events: collected,
        truncated: collected.length < first.data.total_count,
      },
    };
  }

  /* Phase 3 Read-Only Endpoints (STRICTLY GET — no side effects) */
  /* Note: /api/v1/security/risk/assess is intentionally omitted because it writes to SQLite audit_events. */

  getTrustThresholds(signal?: AbortSignal): Promise<ApiResult<TrustThresholdResponse>> {
    return this.requestJson<TrustThresholdResponse>('/api/v1/security/trust/thresholds', { signal });
  }

  getTrustScore(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<TrustScoreResponse>> {
    return this.requestJson<TrustScoreResponse>(
      `/api/v1/security/trust/score/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { signal },
    );
  }

  evaluateTrust(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<TrustEvaluationResponse>> {
    return this.requestJson<TrustEvaluationResponse>(
      `/api/v1/security/trust/evaluate/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { signal },
    );
  }

  getTrustHistory(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<TrustHistoryResponse>> {
    return this.requestJson<TrustHistoryResponse>(
      `/api/v1/security/trust/history/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { params: { limit: 50 }, signal },
    );
  }

  getBehavioralBaseline(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<BehavioralBaselineResponse>> {
    return this.requestJson<BehavioralBaselineResponse>(
      `/api/v1/security/behavior/baseline/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { signal },
    );
  }

  getRiskLevel(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<RiskLevelResponse>> {
    return this.requestJson<RiskLevelResponse>(
      `/api/v1/security/risk/level/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { signal },
    );
  }

  getThreatDetections(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<ThreatAnalysisResponse>> {
    return this.requestJson<ThreatAnalysisResponse>(
      `/api/v1/security/threat/detections/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { params: { limit: 50 }, signal },
    );
  }

  getRuntimeHistory(orgId: string, agentId: string, signal?: AbortSignal): Promise<ApiResult<ExecutionHistoryResponse>> {
    return this.requestJson<ExecutionHistoryResponse>(
      `/api/v1/security/runtime/history/${encodeURIComponent(orgId)}/${encodeURIComponent(agentId)}`,
      { params: { limit: 50 }, signal },
    );
  }

  listPhase3Policies(orgId: string, signal?: AbortSignal): Promise<ApiResult<Phase3PolicyRecord[]>> {
    return this.requestJson<Phase3PolicyRecord[]>(
      `/api/v1/security/policy/policies/${encodeURIComponent(orgId)}`,
      { signal, validate: (v): v is Phase3PolicyRecord[] => Array.isArray(v) },
    );
  }

  listPolicyConflicts(orgId: string, signal?: AbortSignal): Promise<ApiResult<PolicyConflictRecord[]>> {
    return this.requestJson<PolicyConflictRecord[]>(
      `/api/v1/security/policy/conflicts/${encodeURIComponent(orgId)}`,
      { signal, validate: (v): v is PolicyConflictRecord[] => Array.isArray(v) },
    );
  }

  getForensicsSummary(orgId?: string, signal?: AbortSignal): Promise<ApiResult<SecuritySummaryResponse>> {
    return this.requestJson<SecuritySummaryResponse>('/api/v1/security/forensics/summary', {
      params: { organization_id: orgId?.trim() || undefined },
      signal,
    });
  }

  getForensicsIntegrity(signal?: AbortSignal): Promise<ApiResult<AuditTrailIntegrityResponse>> {
    return this.requestJson<AuditTrailIntegrityResponse>('/api/v1/security/forensics/integrity', { signal });
  }

  /* Static Read-Only Research Benchmark Results (served by Vite plugin / dist static assets) */

  listResearchArtifacts(signal?: AbortSignal): Promise<ApiResult<ResearchIndexResponse>> {
    return this.requestJson<ResearchIndexResponse>('/static-research/index.json', {
      useBaseUrl: false,
      signal,
      validate: (v): v is ResearchIndexResponse =>
        typeof v === 'object' &&
        v !== null &&
        Array.isArray((v as ResearchIndexResponse).artifacts),
    });
  }

  getResearchArtifact(file: string, signal?: AbortSignal): Promise<ApiResult<ResearchArtifactDetail>> {
    if (!/^[a-zA-Z0-9._-]+\.json$/.test(file)) {
      return Promise.resolve({
        ok: false,
        status: null,
        data: null,
        error: 'Invalid artifact identifier.',
        kind: 'config',
      });
    }
    return this.requestJson<ResearchArtifactDetail>(`/static-research/${encodeURIComponent(file)}`, {
      useBaseUrl: false,
      signal,
    });
  }
}
