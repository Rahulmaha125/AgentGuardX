import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from '../App';
import { AgentEcosystemGraph } from '../components/dashboard/AgentEcosystemGraph';

function mockBackendFetch(options?: { offline?: boolean; adminAccepted?: boolean }) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const url = String(input);
    const headers = (init?.headers as Record<string, string> | undefined) ?? {};
    if (options?.offline) {
      throw new Error('ECONNREFUSED');
    }

    if (url.includes('/health')) {
      return new Response(JSON.stringify({ status: 'ok', service: 'agentguard-api' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (url.includes('/api/v1/external/adapters')) {
      return new Response(
        JSON.stringify([
          {
            tool_name: 'sandbox_account_lookup',
            description: 'Synthetic lookup adapter',
            input_schema: { type: 'object' },
            allowed_organizations: null,
            execution_status: 'registered',
          },
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/api/v1/external/organizations')) {
      if (!options?.adminAccepted && !headers['X-AgentGuard-Admin-Key']) {
        return new Response(JSON.stringify({ detail: 'Admin key required' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response(
        JSON.stringify([
          {
            organization_id: 'test-org',
            name: 'Test Organization',
            active: true,
            created_at: '2026-12-18T05:55:28Z',
            total_agents: 1,
            active_agents: 1,
          },
        ]),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/api/internal/overview') || (url.includes('/api/v1/ecosystem/overview') && !url.includes('ecosystem=external'))) {
      return new Response(
        JSON.stringify({
          active_ecosystem: 'internal',
          default_ecosystem: 'internal',
          organization_id: null,
          connected: true,
          agents: [
            { agent_id: 'coordinator-agent', name: 'Coordinator Agent', role: 'coordinator', status: 'active', allowed_tools: ['fetch_account_history'], ecosystem: 'internal' },
            { agent_id: 'transaction-agent', name: 'Transaction Agent', role: 'transaction_analysis', status: 'active', allowed_tools: ['fetch_account_history'], ecosystem: 'internal' },
            { agent_id: 'risk-agent', name: 'Risk Agent', role: 'risk_assessment', status: 'active', allowed_tools: ['calculate_risk_score'], ecosystem: 'internal' },
            { agent_id: 'investigation-agent', name: 'Investigation Agent', role: 'sanctions_investigation', status: 'active', allowed_tools: ['query_sanctions_list'], ecosystem: 'internal' },
            { agent_id: 'report-agent', name: 'Report Agent', role: 'reporting', status: 'active', allowed_tools: [], ecosystem: 'internal' },
          ],
          connected_organizations: [],
          recent_audit_events: [],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/api/v1/ecosystem/overview')) {
      if (url.includes('ecosystem=external')) {
        if (!headers['X-AgentGuard-Admin-Key']) {
          return new Response(JSON.stringify({ detail: 'Unauthorized' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          });
        }
        return new Response(
          JSON.stringify({
            active_ecosystem: 'external',
            default_ecosystem: 'internal',
            organization_id: 'test-org',
            connected: true,
            agents: [
              {
                agent_id: 'test-agent-1',
                organization_id: 'test-org',
                name: 'Test Agent 1',
                role: 'external_agent',
                connection_status: 'active',
                allowed_tools: ['sandbox_account_lookup'],
                ecosystem: 'external',
              },
            ],
            connected_organizations: [{ organization_id: 'test-org', name: 'Test Organization' }],
            recent_audit_events: [],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ detail: 'Unexpected overview query' }), { status: 400 });
    }
    if (url.includes('/api/internal/audit/events') || url.includes('/api/v1/audit/events')) {
      if (url.includes('/api/v1/audit/events') && !headers['X-AgentGuard-Demo-Key'] && !headers['X-AgentGuard-Admin-Key']) {
        return new Response(JSON.stringify({ detail: 'Valid admin key required' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.includes('ecosystem=external')) {
        return new Response(
          JSON.stringify({
            total_count: 1,
            limit: 500,
            offset: 0,
            metrics: {
              total_events: 1,
              allowed_count: 0,
              blocked_count: 1,
              approval_required_count: 0,
              error_count: 0,
              security_alerts_count: 1,
              success_rate: 0.0,
            },
            events: [
              {
                event_id: 'ext-ev-1',
                request_id: 'ext-req-1',
                agent_id: 'test-agent-1',
                event_type: 'external_lifecycle',
                action: 'execute_tool',
                tool_name: 'sandbox_account_lookup',
                decision: 'BLOCK',
                status: 'blocked',
                reason: 'Agent not connected',
                metadata: { ecosystem: 'external', organization_id: 'test-org' },
                timestamp: new Date().toISOString(),
              },
            ],
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(
        JSON.stringify({
          total_count: 2,
          limit: 500,
          offset: 0,
          metrics: {
            total_events: 2,
            allowed_count: 2,
            blocked_count: 0,
            approval_required_count: 0,
            error_count: 0,
            security_alerts_count: 0,
            success_rate: 100.0,
          },
          events: [
            {
              event_id: 'int-ev-1',
              request_id: 'int-req-1',
              agent_id: 'coordinator-agent',
              event_type: 'delegation',
              action: 'delegate',
              decision: 'ALLOW',
              status: 'allowed',
              parent_agent_id: 'coordinator-agent',
              child_agent_id: 'transaction-agent',
              metadata: { ecosystem: 'internal', depth: 1, effective_resources: ['fetch_account_history'] },
              timestamp: new Date().toISOString(),
            },
            {
              event_id: 'int-ev-2',
              request_id: 'int-req-1',
              agent_id: 'transaction-agent',
              event_type: 'tool_execution',
              action: 'execute_tool',
              tool_name: 'fetch_account_history',
              decision: 'ALLOW',
              status: 'allowed',
              metadata: { ecosystem: 'internal' },
              timestamp: new Date().toISOString(),
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/static-research/index.json')) {
      return new Response(
        JSON.stringify({
          source: 'static-research-results',
          api_backed: false,
          artifacts: [
            {
              file: 'baseline.json',
              experiment_id: 'abc123',
              name: 'baseline-hardened',
              profile: 'hardened',
              dataset_seed: 7,
              timestamp_utc: '2026-12-20T12:00:00Z',
              metrics: {
                accuracy: 1.0,
                precision: 1.0,
                recall: 1.0,
                f1: 1.0,
                allow_rate: 0.33,
                approval_rate: 0.17,
                block_rate: 0.5,
                fail_open: false,
                over_restriction: false,
                confusion: { true_positive: 24, true_negative: 12, false_positive: 0, false_negative: 0, total: 36 },
              },
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/static-research/baseline.json')) {
      return new Response(
        JSON.stringify({
          experiment_id: 'abc123',
          config: { name: 'baseline-hardened', profile: 'hardened', dataset_seed: 7, include_detection: true },
          metadata: {
            authorization_count: 1,
            detection_count: 0,
            total_count: 1,
            dataset_seed: 7,
            git_commit: null,
            platform: 'test',
            profile: 'hardened',
            python_version: '3.14.0',
            timestamp_utc: '2026-12-20T12:00:00Z',
          },
          metrics: {
            accuracy: 1.0,
            precision: 1.0,
            recall: 1.0,
            f1: 1.0,
            allow_rate: 1.0,
            approval_rate: 0,
            block_rate: 0,
            fail_open: false,
            over_restriction: false,
            confusion: { true_positive: 0, true_negative: 1, false_positive: 0, false_negative: 0, total: 1 },
          },
          authorization_results: [
            {
              scenario_id: 'benign-test',
              request_id: 'req-b-1',
              agent_id: 'agent-0',
              organization_id: 'org-alpha',
              resource: 'tool-0',
              expected_decision: 'ALLOW',
              actual_decision: 'ALLOW',
              correct: true,
            },
          ],
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/api/v1/security/trust/thresholds')) {
      return new Response(
        JSON.stringify({ trusted_min: 0.85, normal_min: 0.6, restricted_min: 0.35, suspicious_min: 0.15 }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    }
    if (url.includes('/api/v1/security/')) {
      if (url.includes('/risk/level/')) {
        return new Response(JSON.stringify({ agent_id: 'a', organization_id: 'internal', level: null, cold_start: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url.includes('/detections/')) {
        return new Response(JSON.stringify({ agent_id: 'a', organization_id: 'internal', detections: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (url.includes('/policy/policies/') || url.includes('/policy/conflicts/')) {
        return new Response(JSON.stringify([]), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ detail: 'Not found' }), { status: 404, headers: { 'content-type': 'application/json' } });
    }
    return new Response(JSON.stringify({ detail: 'Unhandled' }), { status: 404, headers: { 'content-type': 'application/json' } });
  });
}

describe('AgentGuard Phase 5 Dashboard', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    window.location.hash = '';
    window.localStorage.clear();
  });

  it('shows SYSTEM HEALTHY and internal audit KPIs automatically via server-side BFF with zero manual keys', async () => {
    mockBackendFetch();
    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId('header-health-badge')).toHaveTextContent('SYSTEM HEALTHY');
    });
    expect(screen.getByTestId('kpi-total')).toHaveTextContent('2');
    expect(screen.getByTestId('kpi-allowed')).toHaveTextContent('2');
    expect(screen.getByTestId('ecosystem-graph-panel')).toHaveTextContent('Coordinator');
  });

  it('isolates External ecosystem from Internal ecosystem and keeps keys out of localStorage', async () => {
    mockBackendFetch();
    const user = userEvent.setup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByTestId('ecosystem-graph-panel')).toHaveTextContent('Coordinator');
    });

    // Without admin key, External must require auth and never display Coordinator
    await user.click(screen.getByTestId('ecosystem-toggle-external'));
    await waitFor(() => {
      expect(screen.getByText('External Ecosystem Authentication Required')).toBeInTheDocument();
    });
    expect(screen.getByTestId('ecosystem-graph-panel')).not.toHaveTextContent('Coordinator');

    // Enter session admin key via Settings
    await user.click(screen.getByRole('button', { name: 'Settings' }));
    await user.type(screen.getByLabelText(/X-AgentGuard-Admin-Key/i), 'test-admin-secret-value');
    await user.click(screen.getByRole('button', { name: 'Apply Settings (Session)' }));
    expect(window.localStorage.length).toBe(0);

    // Navigate back to Dashboard -> External now shows ONLY test-agent-1
    await user.click(screen.getByRole('button', { name: 'Dashboard' }));
    await waitFor(() => {
      expect(screen.getByTestId('ecosystem-graph-panel')).toHaveTextContent('Test Agent 1');
    });
    expect(screen.getByTestId('ecosystem-graph-panel')).not.toHaveTextContent('Coordinator');
    expect(screen.getByTestId('kpi-blocked')).toHaveTextContent('1');
  });

  it('shows BACKEND OFFLINE clearly when API is unreachable', async () => {
    mockBackendFetch({ offline: true });
    render(<App />);
    await waitFor(() => {
      expect(screen.getByTestId('header-health-badge')).toHaveTextContent('BACKEND OFFLINE');
    });
    expect(screen.getByText(/Backend Disconnected:/i)).toBeInTheDocument();
  });

  it('navigates all 13 pages cleanly including Static Saved Results label in Research Lab', async () => {
    mockBackendFetch();
    const user = userEvent.setup();
    render(<App />);

    const pages = [
      'Live Monitor',
      'Agents',
      'Delegation Graph',
      'Identity & Trust',
      'Permissions',
      'Policy Engine',
      'Audit Logs',
      'Security Alerts',
      'Analytics',
      'Research Lab',
      'Settings',
      'About',
      'Dashboard',
    ];
    for (const label of pages) {
      await user.click(screen.getByRole('button', { name: label }));
      if (label === 'Research Lab') {
        await waitFor(() => {
          expect(screen.getAllByText(/Static Saved Results \(No Backend API\)/i).length).toBeGreaterThan(0);
        });
      }
    }
  });

  it('scales AgentEcosystemGraph dynamically for 35 agents', () => {
    const manyAgents = Array.from({ length: 35 }, (_, i) => ({
      agent_id: `agent-${i + 1}`,
      name: `Worker ${i + 1}`,
      role: 'worker',
      status: 'active',
      allowed_tools: ['tool_a'],
      ecosystem: 'internal' as const,
    }));
    render(
      <AgentEcosystemGraph
        ecosystem="internal"
        onChangeEcosystem={() => {}}
        organizations={[]}
        selectedOrgId=""
        onSelectOrg={() => {}}
        agents={manyAgents}
        events={[]}
        loading={false}
      />,
    );
    expect(screen.getByText(/35 registered/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Agent agent-35/i })).toBeInTheDocument();
  });
});
