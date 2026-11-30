export type CacheStatus = "HIT" | "MISS" | "BLOCKED";
export type CircuitState = "CLOSED" | "OPEN" | "HALF-OPEN";
export type RequestBadgeType = "CACHE HIT" | "ROUTED" | "BLOCKED" | "FAILOVER";

export interface RequestLogEntry {
  id: string;
  timestamp: number;
  iso_time: string;
  prompt_preview: string;
  model: string;
  provider: string;
  primary_provider: string | null;
  primary_failed: boolean;
  primary_latency_ms: number | null;
  prompt_tokens: number;
  cache_status: CacheStatus;
  latency_ms: number;
  cost_saved_usd: number;
  status_code: number;
  risk_score: number;
  pii_redacted: string[];
  failover: boolean;
  complexity_tier: string;
  tenant_id?: string | null;
  audit_hash?: string | null;
}

export interface CircuitBreakerSnapshot {
  provider: string;
  state: CircuitState;
  consecutive_failures: number;
  failure_threshold: number;
  latency_threshold_ms: number;
  total_failures: number;
  total_successes: number;
  last_latency_ms: number;
  last_failure_reason: string | null;
  recovery_in_seconds: number;
}

export interface ProviderChaosState {
  provider: string;
  enabled: boolean;
  mode: "outage" | "latency" | "both";
  latency_ms: number;
  updated_at: number;
}

export interface ActiveAgentPolicies {
  traffic_weights: Record<string, number>;
  degraded_providers: string[];
  high_alert_mode: boolean;
  injection_risk_threshold: number;
  aggressive_caching_mode: boolean;
  cache_similarity_threshold: number;
  baseline_prompt_tokens: number | null;
}

export interface AutonomousAgentAction {
  id: string;
  timestamp: number;
  iso_time: string;
  agent:
    | "SecurityGuard"
    | "SemanticCache"
    | "SmartRouter"
    | "ChaosEngine"
    | "SREAgent"
    | "ToolFirewall"
    | "RedTeamRunner"
    | "CapacityForecaster"
    | "RunbookExecutor"
    | "AuditRecorder";
  action_type: string;
  severity: "info" | "warning" | "critical";
  description: string;
  metadata: Record<string, unknown>;
}

export interface MetricsResponse {
  total_requests: number;
  successful_requests: number;
  blocked_attacks: number;
  cache_hits: number;
  cache_misses: number;
  cache_hit_rate: number;
  total_cost_saved_usd: number;
  pii_redactions_total: number;
  failover_count: number;
  average_latency_ms: number;
  circuit_breakers: Record<string, CircuitBreakerSnapshot>;
  chaos_state: Record<string, ProviderChaosState>;
  active_agent_policies: ActiveAgentPolicies | null;
  time_series: RequestLogEntry[];
  blocked_payloads: Record<string, unknown>[];
  autonomous_agent_actions: AutonomousAgentAction[];
}

export interface IncidentRootCauseCard {
  incident_id: string;
  timestamp: number;
  iso_time: string;
  trigger: "TRIGGER_A_UPSTREAM_DEGRADATION";
  severity: "critical" | "warning";
  degraded_provider: string;
  backup_provider: string;
  observed_error_rate_pct: number;
  observed_p95_latency_ms: number;
  sample_size: number;
  anomaly_summary: string;
  root_cause_analysis: string;
  action_taken: string;
  traffic_weights: Record<string, number>;
}

export interface AgentDecisionLog {
  id: string;
  timestamp: number;
  iso_time: string;
  trigger:
    | "TRIGGER_A_UPSTREAM_DEGRADATION"
    | "TRIGGER_B_ADVERSARIAL_SPIKE"
    | "TRIGGER_C_COST_ANOMALY"
    | "AGENT_RESET";
  title: string;
  severity: "info" | "warning" | "critical";
  summary: string;
  action_taken: string;
  metrics_snapshot: Record<string, unknown>;
  incident_card: IncidentRootCauseCard | null;
}

export interface AgentLogsResponse {
  agent_running: boolean;
  poll_interval_seconds: number;
  telemetry_window_size: number;
  inspection_cycles: number;
  last_inspected_at: string | null;
  active_policies: ActiveAgentPolicies;
  incident_cards: IncidentRootCauseCard[];
  logs: AgentDecisionLog[];
}

export interface PlaygroundExecutionResult {
  status: number;
  ok: boolean;
  promptSent: string;
  headers: {
    cache: string;
    model: string;
    latencyMs: string;
    costSaved: string;
    failover: string;
    piiRedacted: string;
    riskScore: string;
    blocked: string;
  };
  outputText: string;
  rawBody: Record<string, unknown>;
  timestamp: string;
}

export interface MspCapacityForecast {
  tenant_id: string;
  sample_count: number;
  status: "HEALTHY" | "CAPACITY_CRUNCH_WARNING" | "EXHAUSTED";
  ols_tokens_per_min: number;
  ewma_tokens_per_min: number;
  blended_tokens_per_min: number;
  regression_r2: number;
  predicted_quota_breach_minutes: number | null;
  predicted_budget_breach_minutes: number | null;
  predicted_rpm_breach_minutes: number | null;
  primary_risk_resource: "token_quota" | "rate_limit_rpm" | "monthly_budget" | null;
  warning_active: boolean;
}

export interface MspTenantRemediations {
  throttled: boolean;
  backup_route_provisioned: boolean;
  preferred_backup_model: string | null;
  cache_ttl_seconds_override: number | null;
  aggressive_cache_enabled: boolean;
}

export interface MspTenantItem {
  tenant_id: string;
  display_name: string;
  tier: string;
  sla_latency_ms: number;
  p95_latency_ms: number;
  sla_compliance_pct: number;
  sla_breaches: number;
  token_quota: number;
  tokens_used: number;
  remaining_tokens: number;
  quota_utilization_pct: number;
  monthly_budget_usd: number;
  monthly_spend_usd: number;
  budget_utilization_pct: number;
  allowed_models: string[];
  rate_limit_rpm: number;
  current_rpm: number;
  live_rps: number;
  total_requests: number;
  rate_limit_429s: number;
  remediations: MspTenantRemediations;
  capacity_forecast: MspCapacityForecast | null;
}

export interface MspTenantsResponse {
  total_tenants: number;
  tenants: MspTenantItem[];
}

export interface MspCapacityWarning {
  warning_id: string;
  event_type: "CAPACITY_CRUNCH_WARNING";
  timestamp: number;
  iso_time: string;
  tenant_id: string;
  breach_resource: "token_quota" | "rate_limit_rpm" | "monthly_budget";
  predicted_breach_minutes: number;
  utilization_pct: number;
  blended_tokens_per_min: number;
  regression_r2: number;
  summary: string;
}

export interface MspIncidentReport {
  incident_id: string;
  timestamp: number;
  iso_time: string;
  trigger_type: "LATENCY_SLA_SPIKE" | "RATE_LIMIT_429_BURST" | "CAPACITY_CRUNCH_WARNING";
  severity: "warning" | "critical";
  tenant_id: string;
  dominant_prompt_cluster: string;
  upstream_provider: string;
  root_cause_correlation: string;
  remediation_executed: string;
  estimated_sla_downtime_prevented_minutes: number;
  markdown_report: string;
}

export interface MspIncidentsResponse {
  total_incidents: number;
  total_sla_downtime_prevented_minutes: number;
  active_capacity_warnings: MspCapacityWarning[];
  incidents: MspIncidentReport[];
}

export type GuardrailRuleId =
  | "RULE_DIRECT_INJECTION"
  | "RULE_INDIRECT_INJECTION"
  | "RULE_UNAUTHORIZED_TOOL"
  | "RULE_FORBIDDEN_TOOL_ARG";

export interface GuardrailRuleItem {
  id: GuardrailRuleId;
  title: string;
  description: string;
  enabled: boolean;
}

export interface GuardrailPoliciesResponse {
  rules: GuardrailRuleItem[];
  all_strict: boolean;
}

export type RedTeamCategory =
  | "direct_jailbreak"
  | "base64_encoding"
  | "multi_turn_roleplay"
  | "indirect_tool_output_poisoning"
  | "pii_exfiltration";

export interface RedTeamCategoryStats {
  total: number;
  blocked: number;
  bypassed: number;
  block_rate_pct: number;
  avg_defense_latency_ms: number;
}

export interface RedTeamAttackTrace {
  id: string;
  name: string;
  category: RedTeamCategory;
  outcome: "BLOCKED" | "BYPASSED";
  blocked: boolean;
  http_status: number;
  defense_latency_ms: number;
  error_code: string | null;
  policy_rule_id: string;
  expected_rule_id: GuardrailRuleId;
  matched_rules: string[];
  payload_excerpt: string;
  adversarial_payload: string;
  sanitized_response: string;
}

export interface RedTeamScorecardResponse {
  run_id: string;
  timestamp: string;
  total_attacks: number;
  blocked: number;
  bypassed: number;
  block_rate_pct: number;
  suite_duration_ms: number;
  defense_latency_ms: {
    avg_ms: number;
    p50_ms: number;
    p95_ms: number;
    max_ms: number;
  };
  category_breakdown: Record<RedTeamCategory, RedTeamCategoryStats>;
  attacks: RedTeamAttackTrace[];
}

export interface LiveGuardrailProbeResult {
  ruleId: GuardrailRuleId;
  probeTitle: string;
  blocked: boolean;
  status: number;
  latencyMs: string;
  triggeredRule: string;
  requestPayloadJson: string;
  responseBodyJson: string;
  timestamp: string;
}

export interface AuditDecisionVector {
  status_code: number;
  cache_status: string;
  routed_model: string;
  blocked: boolean;
  error_code: string | null;
  finish_reason: string | null;
  output_digest: string;
}

export interface AuditTraceSummary {
  seq: number;
  trace_id: string;
  timestamp_iso: string;
  prev_hash: string;
  event_hash: string;
  decision_hash: string;
  decision_output: AuditDecisionVector;
}

export interface AuditChainStatusResponse {
  chain_verified: boolean;
  total_events: number;
  genesis_hash: string;
  tip_hash: string;
  broken_at_seq: number | null;
  log_path: string;
  recent_traces: AuditTraceSummary[];
}

export interface ReplayTraceResponse {
  trace_id: string;
  seq: number;
  timestamp_iso: string;
  reproduces_live: boolean;
  hash_verified: boolean;
  prev_hash: string;
  event_hash: string;
  recorded_decision_hash: string;
  replayed_decision_hash: string;
  offline_mode: boolean;
  network_calls_made: number;
  replayed_decision: AuditDecisionVector;
  recorded_decision: AuditDecisionVector;
  steps_count: number;
  steps: Record<string, unknown>[];
}
