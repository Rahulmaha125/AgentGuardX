import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import { AgentGuardClient, DEFAULT_TIMEOUT_MS, type ApiResult } from '../api/client';
import { classifyAlerts } from '../lib/analytics';
import type {
  AgentRecord,
  AuditEvent,
  AuditMetricsSummary,
  ClassifiedAlert,
  EcosystemMode,
  EcosystemOverviewResponse,
  ExternalAdapterInfo,
  ExternalOrganizationSummary,
  HealthResponse,
  NavPageId,
  TimeWindow,
} from '../types/api';

const VALID_PAGES: ReadonlySet<NavPageId> = new Set([
  'dashboard',
  'live-monitor',
  'agents',
  'delegation-graph',
  'identity-trust',
  'permissions',
  'policy-engine',
  'audit-logs',
  'security-alerts',
  'analytics',
  'research-lab',
  'settings',
  'about',
]);

function readInitialPage(): NavPageId {
  const hash = window.location.hash.replace(/^#\/?/, '').trim() as NavPageId;
  return VALID_PAGES.has(hash) ? hash : 'dashboard';
}

const DEFAULT_POLL_MS = (() => {
  const raw = Number(import.meta.env.VITE_POLL_INTERVAL_MS);
  if (Number.isFinite(raw) && raw >= 0 && raw <= 300_000) return raw;
  return 15_000;
})();

const DEFAULT_API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').trim().replace(/\/+$/, '');

export interface ScopeSnapshot {
  scopeKey: string;
  ecosystem: EcosystemMode;
  organizationId: string | null;
  overview: ApiResult<EcosystemOverviewResponse> | null;
  audit: ApiResult<{
    total_count: number;
    limit: number;
    offset: number;
    metrics: AuditMetricsSummary;
    events: AuditEvent[];
    truncated: boolean;
  }> | null;
  loading: boolean;
  fetchedAt: string | null;
}

export interface DashboardContextValue {
  /* Navigation */
  activePage: NavPageId;
  setActivePage: (page: NavPageId) => void;
  navigateToAudit: (requestId?: string) => void;
  pendingAuditRequestId: string;
  clearPendingAuditRequestId: () => void;

  /* Settings (keys stay strictly in React memory — never persisted to localStorage) */
  apiBaseUrl: string;
  setApiBaseUrl: (url: string) => void;
  timeoutMs: number;
  setTimeoutMs: (ms: number) => void;
  pollIntervalMs: number;
  setPollIntervalMs: (ms: number) => void;
  adminKey: string;
  setAdminKey: (key: string) => void;
  demoKey: string;
  setDemoKey: (key: string) => void;
  clearSessionKeys: () => void;
  client: AgentGuardClient;

  /* Ecosystem Scope */
  ecosystem: EcosystemMode;
  setEcosystem: (mode: EcosystemMode) => void;
  selectedOrgId: string;
  setSelectedOrgId: (orgId: string) => void;
  timeWindow: TimeWindow;
  setTimeWindow: (w: TimeWindow) => void;

  /* Live polled state */
  health: ApiResult<HealthResponse> | null;
  healthLoading: boolean;
  organizations: ApiResult<ExternalOrganizationSummary[]> | null;
  adapters: ApiResult<ExternalAdapterInfo[]> | null;
  scopeData: ScopeSnapshot;
  scopedAgents: AgentRecord[];
  scopedEvents: AuditEvent[];
  scopedMetrics: AuditMetricsSummary | null;
  scopedAlerts: ClassifiedAlert[];
  lastUpdated: string | null;
  refreshing: boolean;
  refreshAll: () => Promise<void>;
  refreshCount: number;
}

const DashboardContext = createContext<DashboardContextValue | null>(null);

export function DashboardProvider({ children }: { children: React.ReactNode }) {
  const [activePage, setActivePageState] = useState<NavPageId>(readInitialPage);
  const [pendingAuditRequestId, setPendingAuditRequestId] = useState('');

  // Configuration & strictly in-memory session credentials
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(DEFAULT_API_BASE_URL);
  const [timeoutMs, setTimeoutMs] = useState<number>(DEFAULT_TIMEOUT_MS);
  const [pollIntervalMs, setPollIntervalMs] = useState<number>(DEFAULT_POLL_MS);
  const [adminKey, setAdminKey] = useState<string>('');
  const [demoKey, setDemoKey] = useState<string>('');

  // Ecosystem isolation state
  const [ecosystem, setEcosystemState] = useState<EcosystemMode>('internal');
  const [selectedOrgId, setSelectedOrgIdState] = useState<string>('');
  const [timeWindow, setTimeWindow] = useState<TimeWindow>('7d');

  // Fetched backend state
  const [health, setHealth] = useState<ApiResult<HealthResponse> | null>(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [organizations, setOrganizations] = useState<ApiResult<ExternalOrganizationSummary[]> | null>(null);
  const [adapters, setAdapters] = useState<ApiResult<ExternalAdapterInfo[]> | null>(null);
  const [snapshots, setSnapshots] = useState<Record<string, ScopeSnapshot>>({});
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshCount, setRefreshCount] = useState(0);

  const client = useMemo(
    () =>
      new AgentGuardClient({
        baseUrl: apiBaseUrl,
        timeoutMs,
        adminKey,
        demoKey,
      }),
    [apiBaseUrl, timeoutMs, adminKey, demoKey],
  );

  const setActivePage = useCallback((page: NavPageId) => {
    setActivePageState(page);
    if (window.location.hash !== `#/${page}`) {
      window.location.hash = `#/${page}`;
    }
  }, []);

  useEffect(() => {
    const onHash = () => {
      const next = readInitialPage();
      setActivePageState(next);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigateToAudit = useCallback(
    (requestId?: string) => {
      setPendingAuditRequestId(requestId ?? '');
      setActivePage('audit-logs');
    },
    [setActivePage],
  );

  const clearPendingAuditRequestId = useCallback(() => setPendingAuditRequestId(''), []);

  const clearSessionKeys = useCallback(() => {
    setAdminKey('');
    setDemoKey('');
    setOrganizations(null);
    setSnapshots({});
  }, []);

  const setEcosystem = useCallback((mode: EcosystemMode) => {
    setEcosystemState(mode);
  }, []);

  const setSelectedOrgId = useCallback((orgId: string) => {
    setSelectedOrgIdState(orgId);
  }, []);

  // Derive strictly isolated scope key
  const effectiveOrgId = ecosystem === 'external' ? selectedOrgId.trim() || null : null;
  const scopeKey =
    ecosystem === 'internal'
      ? `internal::${demoKey ? 'dk' : adminKey ? 'ak' : 'anon'}`
      : `external::${effectiveOrgId ?? '__none__'}::${adminKey ? 'ak' : 'anon'}`;

  const abortRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef<boolean>(false);

  const refreshAll = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    inFlightRef.current = true;
    setRefreshing(true);

    try {
      // 1. Health & adapters in parallel (no auth required)
      const [healthRes, adaptersRes] = await Promise.all([
        client.health(controller.signal),
        client.listAdapters(controller.signal),
      ]);
      if (controller.signal.aborted) return;

      setHealth(healthRes);
      setHealthLoading(false);
      setAdapters(adaptersRes);

      // 2. External organizations (only when admin key is present)
      let activeOrgToUse = effectiveOrgId;
      if (adminKey.trim()) {
        const orgsRes = await client.listOrganizations(controller.signal);
        if (controller.signal.aborted) return;
        setOrganizations(orgsRes);

        if (ecosystem === 'external' && orgsRes.ok && orgsRes.data) {
          const activeOrgs = orgsRes.data.filter((o) => o.active);
          if (activeOrgs.length > 0 && (!activeOrgToUse || !activeOrgs.some((o) => o.organization_id === activeOrgToUse))) {
            activeOrgToUse = activeOrgs[0].organization_id;
            setSelectedOrgIdState(activeOrgToUse);
          }
        }
      } else {
        setOrganizations(
          ecosystem === 'external'
            ? {
                ok: false,
                status: 401,
                data: null,
                error: 'Configure X-AgentGuard-Admin-Key in Settings to inspect external organizations and agents.',
                kind: 'auth',
              }
            : null,
        );
      }

      const resolvedKey =
        ecosystem === 'internal'
          ? `internal::${demoKey ? 'dk' : adminKey ? 'ak' : 'anon'}`
          : `external::${activeOrgToUse ?? '__none__'}::${adminKey ? 'ak' : 'anon'}`;

      // 3. Ecosystem overview & scoped audit window (strictly isolated)
      if (ecosystem === 'external' && !activeOrgToUse) {
        setSnapshots((prev) => ({
          ...prev,
          [resolvedKey]: {
            scopeKey: resolvedKey,
            ecosystem: 'external',
            organizationId: null,
            overview: null,
            audit: null,
            loading: false,
            fetchedAt: new Date().toISOString(),
          },
        }));
      } else {
        const [overviewRes, auditRes] = await Promise.all([
          client.getEcosystemOverview(
            {
              ecosystem,
              organizationId: activeOrgToUse ?? undefined,
              includeRegistered: ecosystem === 'external',
            },
            controller.signal,
          ),
          client.fetchScopedAuditWindow(
            {
              ecosystem,
              organizationId: activeOrgToUse ?? undefined,
              maxEvents: 1500,
            },
            controller.signal,
          ),
        ]);
        if (controller.signal.aborted) return;

        setSnapshots((prev) => ({
          ...prev,
          [resolvedKey]: {
            scopeKey: resolvedKey,
            ecosystem,
            organizationId: activeOrgToUse,
            overview: overviewRes,
            audit: auditRes,
            loading: false,
            fetchedAt: new Date().toISOString(),
          },
        }));
      }

      setLastUpdated(new Date().toISOString());
      setRefreshCount((c) => c + 1);
    } finally {
      if (!controller.signal.aborted) {
        inFlightRef.current = false;
        setRefreshing(false);
        setHealthLoading(false);
      }
    }
  }, [client, ecosystem, effectiveOrgId, adminKey, demoKey]);

  // Initial & scope-change fetch
  useEffect(() => {
    void refreshAll();
    return () => {
      abortRef.current?.abort();
      inFlightRef.current = false;
    };
  }, [refreshAll]);

  // Auto-polling (explicitly NOT WebSocket streaming).
  // Skip ticks while a request is in flight so slow cold starts (e.g. Render Free) are not aborted every 15s.
  useEffect(() => {
    if (!pollIntervalMs || pollIntervalMs <= 0) return;
    const id = window.setInterval(() => {
      if (!inFlightRef.current) {
        void refreshAll();
      }
    }, pollIntervalMs);
    return () => window.clearInterval(id);
  }, [pollIntervalMs, refreshAll]);

  const scopeData: ScopeSnapshot = snapshots[scopeKey] ?? {
    scopeKey,
    ecosystem,
    organizationId: effectiveOrgId,
    overview: null,
    audit: null,
    loading: refreshing || healthLoading,
    fetchedAt: null,
  };

  // Never mix internal and external agents/events — read strictly from active scopeKey snapshot.
  const scopedAgents = useMemo<AgentRecord[]>(() => {
    if (!scopeData.overview?.ok || !scopeData.overview.data) return [];
    return scopeData.overview.data.agents.filter((a) => {
      if (ecosystem === 'internal') return (a.ecosystem ?? 'internal') === 'internal';
      return a.ecosystem === 'external' && (!effectiveOrgId || a.organization_id === effectiveOrgId);
    });
  }, [scopeData.overview, ecosystem, effectiveOrgId]);

  const scopedEvents = useMemo<AuditEvent[]>(() => {
    if (!scopeData.audit?.ok || !scopeData.audit.data) return [];
    return scopeData.audit.data.events;
  }, [scopeData.audit]);

  const scopedMetrics = scopeData.audit?.ok && scopeData.audit.data ? scopeData.audit.data.metrics : null;

  const scopedAlerts = useMemo<ClassifiedAlert[]>(() => classifyAlerts(scopedEvents), [scopedEvents]);

  const value: DashboardContextValue = {
    activePage,
    setActivePage,
    navigateToAudit,
    pendingAuditRequestId,
    clearPendingAuditRequestId,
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
    ecosystem,
    setEcosystem,
    selectedOrgId,
    setSelectedOrgId,
    timeWindow,
    setTimeWindow,
    health,
    healthLoading,
    organizations,
    adapters,
    scopeData,
    scopedAgents,
    scopedEvents,
    scopedMetrics,
    scopedAlerts,
    lastUpdated,
    refreshing,
    refreshAll,
    refreshCount,
  };

  return <DashboardContext.Provider value={value}>{children}</DashboardContext.Provider>;
}

export function useDashboard(): DashboardContextValue {
  const ctx = useContext(DashboardContext);
  if (!ctx) throw new Error('useDashboard must be used within DashboardProvider');
  return ctx;
}
