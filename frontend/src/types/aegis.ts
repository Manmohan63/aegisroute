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
  agent: "SecurityGuard" | "SemanticCache" | "SmartRouter" | "ChaosEngine" | "SREAgent";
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
