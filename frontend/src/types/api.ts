export type EcosystemMode = 'internal' | 'external';

export type NavPageId =
  | 'dashboard'
  | 'live-monitor'
  | 'agents'
  | 'delegation-graph'
  | 'identity-trust'
  | 'permissions'
  | 'policy-engine'
  | 'audit-logs'
  | 'security-alerts'
  | 'analytics'
  | 'research-lab'
  | 'settings'
  | 'about';

export type TimeWindow = '1h' | '24h' | '7d' | '30d' | 'all';

export type PolicyDecision = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';

export interface HealthResponse {
  status: string;
  service: string;
}

export interface AgentRecord {
  agent_id: string;
  name?: string;
  role?: string;
  status?: string;
  connection_status?: 'registered' | 'authenticated' | 'active' | 'revoked' | string;
  allowed_tools?: string[];
  ecosystem?: EcosystemMode;
  organization_id?: string;
  authenticated?: boolean;
  connected?: boolean;
  registered_at?: string;
  last_authenticated_at?: string | null;
  revoked_at?: string | null;
  credential_expires_at?: string | null;
}

export type ExternalAgentView = AgentRecord;

export interface ConnectedOrgRef {
  organization_id: string;
  name: string;
}

export interface AuditEvent {
  schema_version?: number;
  event_id: string;
  request_id: string;
  agent_id: string;
  event_type: string;
  action?: string | null;
  tool_name?: string | null;
  decision?: PolicyDecision | string | null;
  status: string;
  reason?: string | null;
  policy_id?: string | null;
  delegation_id?: string | null;
  parent_agent_id?: string | null;
  child_agent_id?: string | null;
  error_message?: string | null;
  metadata?: Record<string, unknown>;
  timestamp: string;
}

export interface EcosystemOverviewResponse {
  active_ecosystem: EcosystemMode | string;
  default_ecosystem: string;
  organization_id: string | null;
  connected: boolean;
  agents: AgentRecord[];
  connected_organizations: ConnectedOrgRef[];
  recent_audit_events: AuditEvent[];
}

export interface ExternalOrganizationSummary {
  organization_id: string;
  name: string;
  active: boolean;
  created_at: string;
  total_agents: number;
  active_agents: number;
}

export interface ExternalOrganizationResponse {
  organization_id: string;
  name: string;
  active: boolean;
  created_at: string;
}

export interface ExternalOrganizationCreatePayload {
  organization_id: string;
  name: string;
}

export interface ExternalAgentRegisterPayload {
  organization_id: string;
  agent_id: string;
  name: string;
  role: string;
  allowed_tools: string[];
  credential: string;
}

export interface ExternalConnectPayload {
  organization_id: string;
  agent_id: string;
}

export interface ExternalRevokePayload {
  organization_id: string;
  agent_id: string;
}

export interface ExternalRotateCredentialPayload {
  organization_id: string;
  agent_id: string;
  credential: string;
}

export interface ExternalAdapterInfo {
  tool_name: string;
  description: string;
  input_schema: Record<string, unknown>;
  allowed_organizations: string[] | null;
  execution_status: string;
}

export interface AuditMetricsSummary {
  total_events: number;
  allowed_count: number;
  blocked_count: number;
  approval_required_count: number;
  error_count: number;
  security_alerts_count: number;
  success_rate: number | null;
}

export interface AuditEventsPageResponse {
  total_count: number;
  limit: number;
  offset: number;
  metrics: AuditMetricsSummary;
  events: AuditEvent[];
}

/* Phase 3 Read-Only Schemas */

export interface TrustThresholdResponse {
  trusted_min: number;
  normal_min: number;
  restricted_min: number;
  suspicious_min: number;
}

export interface TrustScoreResponse {
  agent_id: string;
  organization_id: string;
  score: number;
  level: string;
  reason: string;
  change_reason: string;
  updated_by: string;
  updated_at: string;
  previous_score: number | null;
  previous_level: string | null;
}

export interface TrustEvaluationResponse {
  agent_id: string;
  organization_id: string;
  trusted: boolean;
  level: string;
  score: number;
  reason: string;
  history_count: number;
  degradation_count: number;
  recovery_count: number;
}

export interface TrustHistoryResponse {
  agent_id: string;
  organization_id: string;
  history: TrustScoreResponse[];
}

export interface BehavioralBaselineResponse {
  agent_id: string;
  organization_id: string;
  total_events: number;
  tool_baselines: Record<string, Record<string, unknown>>;
  delegation_baselines: Record<string, Record<string, unknown>>;
  observation_window_start: string | null;
  observation_window_end: string | null;
  updated_at: string;
}

export interface RiskLevelResponse {
  agent_id: string;
  organization_id: string;
  level: string | null;
  cold_start: boolean;
}

export interface ThreatDetection {
  detection_id: string;
  agent_id: string;
  organization_id: string;
  threat_type: string;
  severity: string;
  confidence: number;
  reason: string;
  signals: Array<Record<string, unknown>>;
  evidence: Record<string, unknown>;
  detected_at: string;
}

export interface ThreatAnalysisResponse {
  agent_id: string;
  organization_id: string;
  detections: ThreatDetection[];
}

export interface ExecutionDecisionRecord {
  request_id: string;
  agent_id: string;
  organization_id: string;
  tool_name: string;
  decision: string;
  reason: string;
  policy_violations: string[];
  risk_level: string | null;
  trust_level: string | null;
  evaluated_at: string;
  is_allowed: boolean;
  is_blocked: boolean;
}

export interface ExecutionHistoryResponse {
  agent_id: string;
  organization_id: string;
  decisions: ExecutionDecisionRecord[];
  blocked_count: number;
}

export interface Phase3PolicyRecord {
  policy_id: string;
  name: string;
  scope: string;
  resource_pattern: string;
  decision: string;
  priority: number;
  conditions: Record<string, unknown>;
  is_active: boolean;
  created_at: string;
}

export interface PolicyConflictRecord {
  conflict_id: string;
  policy_a_id: string;
  policy_b_id: string;
  organization_id: string;
  severity: string;
  reason: string;
  detected_at: string;
}

export interface SecuritySummaryResponse {
  agent_id: string | null;
  organization_id: string | null;
  time_window_start: string | null;
  time_window_end: string | null;
  total_events: number;
  events_by_type: Record<string, number>;
  events_by_decision: Record<string, number>;
  events_by_agent: Record<string, number>;
  unique_agents: number;
  unique_requests: number;
  blocked_count: number;
  approval_required_count: number;
  threat_detection_count: number;
}

export interface AuditTrailIntegrityResponse {
  total_events: number;
  verified_events: number;
  tampered_events: number;
  broken_links: number;
  integrity_ok: boolean;
  first_broken_at: string | null;
}

/* Static Research Artifacts (from ../research/results/*.json) */

export interface ResearchMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  allow_rate: number;
  approval_rate: number;
  block_rate: number;
  fail_open: boolean;
  over_restriction: boolean;
  confusion: {
    true_positive: number;
    true_negative: number;
    false_positive: number;
    false_negative: number;
    total: number;
  };
  detection?: {
    detected: number;
    not_detected: number;
    total: number;
    detection_rate: number;
  };
}

export interface ResearchIndexEntry {
  file: string;
  experiment_id: string;
  name: string;
  profile: string;
  dataset_seed: number | null;
  timestamp_utc: string | null;
  metrics: ResearchMetrics;
}

export interface ResearchIndexResponse {
  source: string;
  api_backed: boolean;
  artifacts: ResearchIndexEntry[];
}

export interface ResearchAuthorizationResult {
  scenario_id: string;
  request_id: string;
  agent_id: string;
  organization_id: string;
  resource: string;
  expected_decision: string;
  actual_decision: string;
  correct: boolean;
}

export interface ResearchDetectionResult {
  scenario_id?: string;
  agent_id?: string;
  organization_id?: string;
  expected_detected?: boolean;
  actual_detected?: boolean;
  correct?: boolean;
  [key: string]: unknown;
}

export interface ResearchArtifactDetail {
  experiment_id: string;
  config: {
    name: string;
    profile: string;
    dataset_seed: number;
    include_detection: boolean;
  };
  metadata: {
    authorization_count: number;
    detection_count: number;
    total_count: number;
    dataset_seed: number;
    git_commit: string | null;
    platform: string;
    profile: string;
    python_version: string;
    timestamp_utc: string;
  };
  metrics: ResearchMetrics;
  authorization_results?: ResearchAuthorizationResult[];
  detection_results?: ResearchDetectionResult[];
  per_request?: Array<Record<string, unknown>>;
}

/* Derived Frontend Models */

export interface ClassifiedAlert {
  id: string;
  severity: 'HIGH' | 'MEDIUM' | 'INFO';
  type: string;
  title: string;
  agentId: string;
  organizationId: string | null;
  ecosystem: string;
  description: string;
  timestamp: string;
  status: string;
  decision: string | null;
  requestId: string;
  toolOrAction: string;
}

export interface DelegationTrace {
  requestId: string;
  parentAgentId: string;
  children: Array<{
    agentId: string;
    decision: string;
    status: string;
    delegationId: string | null;
    effectiveResources: string[];
    depth: number | null;
    timestamp: string;
  }>;
  events: AuditEvent[];
  overallDecision: string;
  firstTimestamp: string;
  lastTimestamp: string;
  spanSeconds: number | null;
}
