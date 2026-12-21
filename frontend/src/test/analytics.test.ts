import { describe, expect, it } from 'vitest';
import {
  buildDelegationTraces,
  buildRiskDistribution,
  buildTimelineBuckets,
  classifyAlerts,
  filterEventsByWindow,
} from '../lib/analytics';
import { csvEscape } from '../lib/format';
import type { AuditEvent } from '../types/api';

const baseEvents: AuditEvent[] = [
  {
    event_id: 'e1',
    request_id: 'req-1',
    agent_id: 'coordinator-agent',
    event_type: 'delegation',
    action: 'delegate',
    decision: 'ALLOW',
    status: 'allowed',
    parent_agent_id: 'coordinator-agent',
    child_agent_id: 'transaction-agent',
    metadata: { ecosystem: 'internal', depth: 1, effective_resources: ['fetch_account_history'] },
    timestamp: '2026-12-20T12:00:00Z',
  },
  {
    event_id: 'e2',
    request_id: 'req-1',
    agent_id: 'transaction-agent',
    event_type: 'tool_execution',
    action: 'execute_tool',
    tool_name: 'fetch_account_history',
    decision: 'ALLOW',
    status: 'allowed',
    metadata: { ecosystem: 'internal' },
    timestamp: '2026-12-20T12:00:04Z',
  },
  {
    event_id: 'e3',
    request_id: 'req-2',
    agent_id: 'risk-agent',
    event_type: 'tool_execution',
    action: 'execute_tool',
    tool_name: 'calculate_risk_score',
    decision: 'BLOCK',
    status: 'blocked',
    reason: 'Sanctions match policy violation',
    metadata: { ecosystem: 'internal' },
    timestamp: '2026-12-19T12:00:00Z',
  },
  {
    event_id: 'e4',
    request_id: 'req-3',
    agent_id: 'coordinator-agent',
    event_type: 'tool_execution',
    action: 'execute_tool',
    tool_name: 'transaction_decision',
    decision: 'REQUIRE_APPROVAL',
    status: 'approval_required',
    reason: 'Structuring detected',
    metadata: { ecosystem: 'internal' },
    timestamp: '2026-12-10T12:00:00Z',
  },
];

describe('analytics helpers', () => {
  const now = Date.parse('2026-12-20T12:30:00Z');

  it('filters events accurately by time window', () => {
    expect(filterEventsByWindow(baseEvents, '1h', now)).toHaveLength(2);
    expect(filterEventsByWindow(baseEvents, '24h', now)).toHaveLength(2);
    expect(filterEventsByWindow(baseEvents, '7d', now)).toHaveLength(3);
    expect(filterEventsByWindow(baseEvents, '30d', now)).toHaveLength(4);
    expect(filterEventsByWindow(baseEvents, 'all', now)).toHaveLength(4);
  });

  it('builds timeline buckets and tool execution counts', () => {
    const buckets = buildTimelineBuckets(baseEvents, '30d');
    const dec20 = buckets.find((b) => b.key === '2026-12-20');
    expect(dec20?.allow).toBe(2);
    expect(dec20?.toolAllowed).toBe(1);
    const dec19 = buckets.find((b) => b.key === '2026-12-19');
    expect(dec19?.block).toBe(1);
    expect(dec19?.toolDenied).toBe(1);
  });

  it('returns hasData=false when no risk metadata exists (never fabricates risk)', () => {
    expect(buildRiskDistribution(baseEvents)).toEqual({ hasData: false, items: [] });
  });

  it('classifies alerts strictly from non-allow audit records', () => {
    const alerts = classifyAlerts(baseEvents);
    expect(alerts).toHaveLength(2);
    expect(alerts[0].severity).toBe('HIGH');
    expect(alerts[0].title).toBe('Sanctions Match Blocked');
    expect(alerts[1].severity).toBe('MEDIUM');
    expect(alerts[1].title).toBe('Approval Required');
  });

  it('reconstructs delegation traces with real span duration', () => {
    const traces = buildDelegationTraces(baseEvents);
    expect(traces).toHaveLength(1);
    expect(traces[0].requestId).toBe('req-1');
    expect(traces[0].parentAgentId).toBe('coordinator-agent');
    expect(traces[0].children[0].agentId).toBe('transaction-agent');
    expect(traces[0].spanSeconds).toBe(4);
    expect(traces[0].overallDecision).toBe('ALLOW');
  });

  it('neutralizes formula injection in CSV export', () => {
    expect(csvEscape('=CMD("calc")')).toBe('"\'=CMD(""calc"")"');
    expect(csvEscape('+1+1')).toBe('"\'+1+1"');
    expect(csvEscape('safe')).toBe('"safe"');
  });
});
