import type {
  AuditEvent,
  ClassifiedAlert,
  DelegationTrace,
  TimeWindow,
} from '../types/api';

const WINDOW_MS: Record<Exclude<TimeWindow, 'all'>, number> = {
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  '7d': 7 * 24 * 60 * 60 * 1000,
  '30d': 30 * 24 * 60 * 60 * 1000,
};

export function getEventEcosystem(event: AuditEvent): 'internal' | 'external' | 'system' | 'unknown' {
  const meta = event.metadata;
  if (!meta || typeof meta !== 'object') return 'internal';
  if (!('ecosystem' in meta)) return 'internal';
  const eco = meta.ecosystem;
  if (eco === 'internal' || eco === 'external' || eco === 'system') return eco;
  return 'unknown';
}

export function getEventOrg(event: AuditEvent): string | null {
  const org = event.metadata?.organization_id;
  return typeof org === 'string' && org.trim() ? org.trim() : null;
}

export function getEventRisk(event: AuditEvent): { score: number | null; level: string | null } {
  const meta = event.metadata;
  if (!meta || typeof meta !== 'object') return { score: null, level: null };
  const rawScore = meta.risk_score;
  const rawLevel = meta.risk_level;
  const score = typeof rawScore === 'number' && Number.isFinite(rawScore) ? rawScore : null;
  const level = typeof rawLevel === 'string' && rawLevel.trim() ? rawLevel.trim().toLowerCase() : null;
  return { score, level };
}

export function filterEventsByWindow(
  events: AuditEvent[],
  window: TimeWindow,
  nowMs: number = Date.now(),
): AuditEvent[] {
  if (window === 'all') return events;
  const cutoff = nowMs - WINDOW_MS[window];
  return events.filter((ev) => {
    const t = Date.parse(ev.timestamp);
    return !Number.isNaN(t) && t >= cutoff;
  });
}

export interface TimelineBucket {
  key: string;
  label: string;
  total: number;
  allow: number;
  block: number;
  approval: number;
  alerts: number;
  toolAllowed: number;
  toolDenied: number;
  successRate: number | null;
}

function bucketFormat(ts: Date, window: TimeWindow): { key: string; label: string } {
  const yyyy = ts.getUTCFullYear();
  const mm = String(ts.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(ts.getUTCDate()).padStart(2, '0');
  const hh = String(ts.getUTCHours()).padStart(2, '0');
  const min = String(ts.getUTCMinutes()).padStart(2, '0');
  const monthNames = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

  if (window === '1h') {
    const fiveMin = String(Math.floor(ts.getUTCMinutes() / 5) * 5).padStart(2, '0');
    return { key: `${yyyy}-${mm}-${dd}T${hh}:${fiveMin}`, label: `${hh}:${fiveMin}` };
  }
  if (window === '24h') {
    return { key: `${yyyy}-${mm}-${dd}T${hh}:00`, label: `${hh}:00` };
  }
  if (window === '7d' || window === '30d' || window === 'all') {
    return {
      key: `${yyyy}-${mm}-${dd}`,
      label: `${monthNames[ts.getUTCMonth()]} ${ts.getUTCDate()}`,
    };
  }
  return { key: `${yyyy}-${mm}-${dd}T${hh}:${min}`, label: `${hh}:${min}` };
}

export function isAlertEvent(event: AuditEvent): boolean {
  const dec = (event.decision ?? '').toUpperCase();
  const st = (event.status ?? '').toLowerCase();
  return (
    dec === 'BLOCK' ||
    dec === 'REQUIRE_APPROVAL' ||
    st === 'blocked' ||
    st === 'approval_required' ||
    st === 'error' ||
    st === 'revoked'
  );
}

export function buildTimelineBuckets(events: AuditEvent[], window: TimeWindow): TimelineBucket[] {
  const map = new Map<string, TimelineBucket>();
  for (const ev of events) {
    const dt = new Date(ev.timestamp);
    if (Number.isNaN(dt.getTime())) continue;
    const { key, label } = bucketFormat(dt, window);
    let bucket = map.get(key);
    if (!bucket) {
      bucket = {
        key,
        label,
        total: 0,
        allow: 0,
        block: 0,
        approval: 0,
        alerts: 0,
        toolAllowed: 0,
        toolDenied: 0,
        successRate: null,
      };
      map.set(key, bucket);
    }
    bucket.total += 1;
    const dec = (ev.decision ?? '').toUpperCase();
    if (dec === 'ALLOW') bucket.allow += 1;
    else if (dec === 'BLOCK') bucket.block += 1;
    else if (dec === 'REQUIRE_APPROVAL') bucket.approval += 1;

    if (isAlertEvent(ev)) bucket.alerts += 1;

    if (ev.event_type === 'tool_execution' || ev.event_type === 'external_tool_execution') {
      if (dec === 'ALLOW') bucket.toolAllowed += 1;
      else if (dec === 'BLOCK' || dec === 'REQUIRE_APPROVAL') bucket.toolDenied += 1;
    }
  }

  return Array.from(map.values())
    .sort((a, b) => a.key.localeCompare(b.key))
    .map((b) => {
      const decisions = b.allow + b.block + b.approval;
      return {
        ...b,
        successRate: decisions > 0 ? Number(((b.allow / decisions) * 100).toFixed(1)) : null,
      };
    });
}

export function buildDecisionDistribution(events: AuditEvent[]): Array<{ name: string; value: number; color: string }> {
  let allow = 0;
  let block = 0;
  let approval = 0;
  for (const ev of events) {
    const dec = (ev.decision ?? '').toUpperCase();
    if (dec === 'ALLOW') allow += 1;
    else if (dec === 'BLOCK') block += 1;
    else if (dec === 'REQUIRE_APPROVAL') approval += 1;
  }
  return [
    { name: 'ALLOW', value: allow, color: '#00eba0' },
    { name: 'BLOCK', value: block, color: '#ff3b5c' },
    { name: 'REQUIRE_APPROVAL', value: approval, color: '#ffaa00' },
  ].filter((item) => item.value > 0);
}

export function buildRiskDistribution(
  events: AuditEvent[],
): { hasData: boolean; items: Array<{ name: string; value: number; color: string }> } {
  const counts = { low: 0, medium: 0, high: 0, critical: 0 };
  let total = 0;
  for (const ev of events) {
    const { level, score } = getEventRisk(ev);
    let resolved = level;
    if (!resolved && score !== null) {
      if (score >= 0.85) resolved = 'critical';
      else if (score >= 0.6) resolved = 'high';
      else if (score >= 0.3) resolved = 'medium';
      else resolved = 'low';
    }
    if (resolved && resolved in counts) {
      counts[resolved as keyof typeof counts] += 1;
      total += 1;
    }
  }
  if (total === 0) return { hasData: false, items: [] };
  return {
    hasData: true,
    items: [
      { name: 'Low', value: counts.low, color: '#00eba0' },
      { name: 'Medium', value: counts.medium, color: '#ffaa00' },
      { name: 'High', value: counts.high, color: '#ff3b5c' },
      { name: 'Critical', value: counts.critical, color: '#a855f7' },
    ].filter((item) => item.value > 0),
  };
}

export function buildAgentActivity(events: AuditEvent[]): Array<{ agent: string; allow: number; block: number; approval: number; total: number }> {
  const map = new Map<string, { agent: string; allow: number; block: number; approval: number; total: number }>();
  for (const ev of events) {
    const aid = ev.agent_id || 'unknown';
    let row = map.get(aid);
    if (!row) {
      row = { agent: aid, allow: 0, block: 0, approval: 0, total: 0 };
      map.set(aid, row);
    }
    row.total += 1;
    const dec = (ev.decision ?? '').toUpperCase();
    if (dec === 'ALLOW') row.allow += 1;
    else if (dec === 'BLOCK') row.block += 1;
    else if (dec === 'REQUIRE_APPROVAL') row.approval += 1;
  }
  return Array.from(map.values()).sort((a, b) => b.total - a.total).slice(0, 12);
}

export function buildEventTypeBreakdown(events: AuditEvent[]): Array<{ type: string; count: number }> {
  const map = new Map<string, number>();
  for (const ev of events) {
    const t = ev.event_type || 'unknown';
    map.set(t, (map.get(t) ?? 0) + 1);
  }
  return Array.from(map.entries())
    .map(([type, count]) => ({ type, count }))
    .sort((a, b) => b.count - a.count);
}

export function classifyAlerts(events: AuditEvent[]): ClassifiedAlert[] {
  const out: ClassifiedAlert[] = [];
  for (const ev of events) {
    if (!isAlertEvent(ev)) continue;
    const dec = (ev.decision ?? '').toUpperCase();
    const st = (ev.status ?? '').toLowerCase();
    const evType = (ev.event_type ?? '').toLowerCase();
    const reason = (ev.reason ?? ev.error_message ?? '').toLowerCase();

    let severity: ClassifiedAlert['severity'] = 'INFO';
    let title = 'Security Event';
    let type = ev.event_type || 'security_event';

    if (st === 'revoked') {
      severity = 'HIGH';
      title = 'Agent Revoked';
      type = 'lifecycle_revoked';
    } else if (dec === 'BLOCK' || st === 'blocked') {
      if (reason.includes('sanction') || reason.includes('entity match')) {
        severity = 'HIGH';
        title = 'Sanctions Match Blocked';
      } else if (reason.includes('velocity') || reason.includes('structuring')) {
        severity = 'HIGH';
        title = 'Suspicious Pattern Blocked';
      } else if (reason.includes('permission') || reason.includes('boundary') || reason.includes('unauthorized')) {
        severity = 'HIGH';
        title = 'Unauthorized Access Blocked';
      } else if (evType === 'delegation') {
        severity = 'MEDIUM';
        title = 'Delegation Denied';
      } else {
        severity = 'MEDIUM';
        title = 'Execution Blocked';
      }
    } else if (dec === 'REQUIRE_APPROVAL' || st === 'approval_required') {
      severity = 'MEDIUM';
      title = 'Approval Required';
      type = 'approval_required';
    } else if (st === 'error' || evType.includes('error')) {
      severity = 'INFO';
      title = 'System / Workflow Error';
      type = 'system_error';
    }

    out.push({
      id: ev.event_id,
      severity,
      type,
      title,
      agentId: ev.agent_id,
      organizationId: getEventOrg(ev),
      ecosystem: getEventEcosystem(ev),
      description: ev.reason || ev.error_message || `${ev.event_type} recorded with status ${ev.status}`,
      timestamp: ev.timestamp,
      status: ev.status,
      decision: ev.decision ?? null,
      requestId: ev.request_id,
      toolOrAction: ev.tool_name || ev.action || '—',
    });
  }
  return out;
}

/**
 * Reconstructs real delegation traces strictly from persisted AuditEvent rows.
 * Never fabricates parent-child relationships.
 */
export function buildDelegationTraces(events: AuditEvent[]): DelegationTrace[] {
  const byRequest = new Map<string, AuditEvent[]>();
  for (const ev of events) {
    if (!ev.request_id) continue;
    const list = byRequest.get(ev.request_id);
    if (list) list.push(ev);
    else byRequest.set(ev.request_id, [ev]);
  }

  const traces: DelegationTrace[] = [];
  for (const [requestId, reqEvents] of byRequest.entries()) {
    const delegationEvents = reqEvents.filter(
      (ev) => ev.event_type === 'delegation' && ev.parent_agent_id && ev.child_agent_id,
    );
    if (delegationEvents.length === 0) continue;

    const sortedAll = [...reqEvents].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    const sortedDel = [...delegationEvents].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

    const parentAgentId = sortedDel[0].parent_agent_id as string;
    const children = sortedDel.map((ev) => {
      const resources = ev.metadata?.effective_resources;
      const depth = ev.metadata?.depth;
      return {
        agentId: ev.child_agent_id as string,
        decision: (ev.decision ?? ev.status ?? 'UNKNOWN').toUpperCase(),
        status: ev.status,
        delegationId: ev.delegation_id ?? null,
        effectiveResources: Array.isArray(resources)
          ? resources.filter((r): r is string => typeof r === 'string')
          : [],
        depth: typeof depth === 'number' ? depth : null,
        timestamp: ev.timestamp,
      };
    });

    const decisions = sortedAll.map((ev) => (ev.decision ?? '').toUpperCase());
    const overallDecision = decisions.includes('BLOCK')
      ? 'BLOCK'
      : decisions.includes('REQUIRE_APPROVAL')
        ? 'REQUIRE_APPROVAL'
        : decisions.includes('ALLOW')
          ? 'ALLOW'
          : 'UNKNOWN';

    const firstTs = sortedAll[0].timestamp;
    const lastTs = sortedAll[sortedAll.length - 1].timestamp;
    const t0 = Date.parse(firstTs);
    const t1 = Date.parse(lastTs);
    const spanSeconds = !Number.isNaN(t0) && !Number.isNaN(t1) && sortedAll.length > 1 ? Math.max(0, (t1 - t0) / 1000) : null;

    traces.push({
      requestId,
      parentAgentId,
      children,
      events: sortedAll,
      overallDecision,
      firstTimestamp: firstTs,
      lastTimestamp: lastTs,
      spanSeconds,
    });
  }

  return traces.sort((a, b) => Date.parse(b.lastTimestamp) - Date.parse(a.lastTimestamp));
}

export interface PolicyDecisionSummary {
  policyId: string;
  decision: string;
  count: number;
  agents: string[];
  resources: string[];
  lastSeen: string;
  sampleReason: string | null;
}

export function summarizePolicyDecisions(events: AuditEvent[]): PolicyDecisionSummary[] {
  const map = new Map<
    string,
    {
      policyId: string;
      decision: string;
      count: number;
      agents: Set<string>;
      resources: Set<string>;
      lastSeen: string;
      sampleReason: string | null;
    }
  >();

  for (const ev of events) {
    const policyId = ev.policy_id?.trim() || '(no policy_id recorded)';
    const decision = (ev.decision ?? 'UNKNOWN').toUpperCase();
    const key = `${policyId}::${decision}`;
    let row = map.get(key);
    if (!row) {
      row = {
        policyId,
        decision,
        count: 0,
        agents: new Set(),
        resources: new Set(),
        lastSeen: ev.timestamp,
        sampleReason: ev.reason ?? null,
      };
      map.set(key, row);
    }
    row.count += 1;
    if (ev.agent_id) row.agents.add(ev.agent_id);
    if (ev.tool_name) row.resources.add(ev.tool_name);
    else if (ev.action) row.resources.add(ev.action);
    if (Date.parse(ev.timestamp) > Date.parse(row.lastSeen)) {
      row.lastSeen = ev.timestamp;
    }
    if (!row.sampleReason && ev.reason) {
      row.sampleReason = ev.reason;
    }
  }

  return Array.from(map.values())
    .map((r) => ({
      policyId: r.policyId,
      decision: r.decision,
      count: r.count,
      agents: Array.from(r.agents).sort(),
      resources: Array.from(r.resources).sort(),
      lastSeen: r.lastSeen,
      sampleReason: r.sampleReason,
    }))
    .sort((a, b) => b.count - a.count);
}

export interface AggregatedEdge {
  source: string;
  target: string;
  count: number;
  allow: number;
  block: number;
  approval: number;
  dominantDecision: 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL' | 'UNKNOWN';
  effectiveResources: string[];
  maxDepth: number | null;
}

export function aggregateDelegationEdges(events: AuditEvent[]): AggregatedEdge[] {
  const map = new Map<
    string,
    {
      source: string;
      target: string;
      count: number;
      allow: number;
      block: number;
      approval: number;
      resources: Set<string>;
      maxDepth: number | null;
    }
  >();

  for (const ev of events) {
    if (ev.event_type !== 'delegation' || !ev.parent_agent_id || !ev.child_agent_id) continue;
    const key = `${ev.parent_agent_id}→${ev.child_agent_id}`;
    let edge = map.get(key);
    if (!edge) {
      edge = {
        source: ev.parent_agent_id,
        target: ev.child_agent_id,
        count: 0,
        allow: 0,
        block: 0,
        approval: 0,
        resources: new Set(),
        maxDepth: null,
      };
      map.set(key, edge);
    }
    edge.count += 1;
    const dec = (ev.decision ?? '').toUpperCase();
    if (dec === 'ALLOW') edge.allow += 1;
    else if (dec === 'BLOCK') edge.block += 1;
    else if (dec === 'REQUIRE_APPROVAL') edge.approval += 1;

    const eff = ev.metadata?.effective_resources;
    if (Array.isArray(eff)) {
      for (const r of eff) if (typeof r === 'string') edge.resources.add(r);
    }
    const depth = ev.metadata?.depth;
    if (typeof depth === 'number') {
      edge.maxDepth = edge.maxDepth === null ? depth : Math.max(edge.maxDepth, depth);
    }
  }

  return Array.from(map.values())
    .map((e) => ({
      source: e.source,
      target: e.target,
      count: e.count,
      allow: e.allow,
      block: e.block,
      approval: e.approval,
      dominantDecision: (
        e.block > 0
          ? 'BLOCK'
          : e.approval > 0
            ? 'REQUIRE_APPROVAL'
            : e.allow > 0
              ? 'ALLOW'
              : 'UNKNOWN'
      ) as AggregatedEdge['dominantDecision'],
      effectiveResources: Array.from(e.resources).sort(),
      maxDepth: e.maxDepth,
    }))
    .sort((a, b) => b.count - a.count);
}
