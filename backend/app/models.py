"""Pydantic schemas for OpenAI-compatible Chat Completions, Chaos Engineering, and Telemetry."""

from __future__ import annotations

import time
import uuid
from typing import Any, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, ValidatorFunctionWrapHandler, field_validator


class ContentPart(BaseModel):
    """OpenAI multimodal/structured text content block."""

    model_config = ConfigDict(extra="allow")

    type: str = "text"
    text: Optional[str] = None


class ToolFunctionDefinition(BaseModel):
    """OpenAI function schema inside `tools` array."""

    model_config = ConfigDict(extra="allow")

    name: str
    description: Optional[str] = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class ToolDefinition(BaseModel):
    """OpenAI tool specification (`type: 'function'`)."""

    model_config = ConfigDict(extra="allow")

    type: Literal["function"] = "function"
    function: ToolFunctionDefinition


class ToolCallFunction(BaseModel):
    """Function name and serialized JSON arguments inside an assistant `tool_calls` entry."""

    model_config = ConfigDict(extra="allow")

    name: str
    arguments: str = "{}"


class ToolCallItem(BaseModel):
    """Single OpenAI tool call invocation."""

    model_config = ConfigDict(extra="allow")

    id: str = Field(default_factory=lambda: f"call_{uuid.uuid4().hex[:12]}")
    type: Literal["function"] = "function"
    function: ToolCallFunction


class ChatMessage(BaseModel):
    """Single conversational turn compatible with the OpenAI Chat Completions specification."""

    model_config = ConfigDict(extra="allow")

    role: Literal["system", "developer", "user", "assistant", "tool", "function"] = "user"
    content: Union[str, list[Union[ContentPart, dict[str, Any]]], None] = ""
    name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_calls: Optional[list[ToolCallItem]] = None

    @field_validator("content", mode="wrap")
    @classmethod
    def _preserve_untrusted_taint(
        cls,
        value: Any,
        handler: ValidatorFunctionWrapHandler,
    ) -> Any:
        from app.provenance import UntrustedText

        if isinstance(value, UntrustedText):
            return value
        return handler(value)

    def extract_text(self) -> str:
        """Flatten string or structured content blocks into plain text."""
        if self.content is None:
            return ""
        if isinstance(self.content, str):
            return self.content
        parts: list[str] = []
        for item in self.content:
            if isinstance(item, ContentPart) and item.text:
                parts.append(item.text)
            elif isinstance(item, dict) and isinstance(item.get("text"), str):
                parts.append(item["text"])
        return "\n".join(parts)

    def with_text(self, new_text: str) -> "ChatMessage":
        """Return a copy of the message with sanitized text content."""
        if self.content is None and not new_text:
            return self
        return self.model_copy(update={"content": new_text})


class ChatCompletionRequest(BaseModel):
    """OpenAI-compatible POST /v1/chat/completions payload."""

    model_config = ConfigDict(extra="allow")

    model: str = Field(
        default="aegis-auto",
        description="Model identifier ('aegis-auto', 'gpt-4o', 'groq/llama-3.1-8b-instant', 'gemini/gemini-2.5-flash', etc.).",
    )
    messages: list[ChatMessage] = Field(..., min_length=1)
    tools: Optional[list[ToolDefinition]] = None
    tool_choice: Optional[Union[str, dict[str, Any]]] = None
    temperature: Optional[float] = Field(default=0.7, ge=0.0, le=2.0)
    max_tokens: Optional[int] = Field(default=1024, ge=1)
    top_p: Optional[float] = Field(default=1.0, ge=0.0, le=1.0)
    stream: bool = Field(default=False)
    user: Optional[str] = None


class AssistantMessage(BaseModel):
    """Assistant completion message inside OpenAI Choice (supports text or tool_calls)."""

    role: Literal["assistant"] = "assistant"
    content: Optional[str] = None
    tool_calls: Optional[list[ToolCallItem]] = None


class ChatCompletionChoice(BaseModel):
    """Single completion candidate in OpenAI format."""

    index: int = 0
    message: AssistantMessage
    finish_reason: str = "stop"


class ChatCompletionUsage(BaseModel):
    """Token accounting block matching OpenAI's usage object."""

    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class AegisGatewayMetadata(BaseModel):
    """Extended AegisRoute observability metadata attached alongside standard OpenAI fields."""

    cache_status: Literal["HIT", "MISS"]
    cache_similarity: Optional[float] = None
    routed_model: str
    complexity_tier: str
    estimated_prompt_tokens: int
    latency_ms: float
    cost_saved_usd: float
    pii_redacted_count: int = 0
    pii_entities: list[str] = Field(default_factory=list)
    risk_score: float = 0.0
    failover_triggered: bool = False
    primary_provider: Optional[str] = None
    tenant_id: Optional[str] = None
    audit_hash: Optional[str] = None


class ChatCompletionResponse(BaseModel):
    """OpenAI-compatible Chat Completion response."""

    id: str = Field(default_factory=lambda: f"chatcmpl-aegis-{uuid.uuid4().hex[:16]}")
    object: Literal["chat.completion"] = "chat.completion"
    created: int = Field(default_factory=lambda: int(time.time()))
    model: str
    choices: list[ChatCompletionChoice]
    usage: ChatCompletionUsage
    system_fingerprint: str = "fp_aegisroute_v1"
    aegis: Optional[AegisGatewayMetadata] = None


class ChaosToggleRequest(BaseModel):
    """Payload for POST /api/chaos/toggle to simulate provider outages or tail-latency spikes."""

    model_config = ConfigDict(extra="allow")

    provider: Literal["groq", "gemini", "nebius"] = Field(
        default="groq",
        description="Target upstream provider ('groq', 'gemini', or 'nebius').",
    )
    enabled: Optional[bool] = Field(
        default=None,
        description="Explicitly enable (true) or disable (false) chaos; if omitted, toggles current state.",
    )
    outage: Optional[bool] = Field(
        default=None,
        description="Alias for toggling hard provider outage failures.",
    )
    mode: Literal["outage", "latency", "both"] = Field(
        default="outage",
        description="Type of fault injection: hard failure ('outage'), slow response ('latency'), or 'both'.",
    )
    latency_ms: float = Field(
        default=4500.0,
        ge=0.0,
        le=30000.0,
        description="Simulated latency in milliseconds when mode is 'latency' or 'both' (>4000ms trips circuit breaker).",
    )
    reset_circuit_breaker: bool = Field(
        default=False,
        description="Optionally reset the provider's circuit breaker back to CLOSED when disabling chaos.",
    )


class ProviderChaosState(BaseModel):
    """Current fault-injection settings for a single provider."""

    provider: str
    enabled: bool = False
    mode: Literal["outage", "latency", "both"] = "outage"
    latency_ms: float = 0.0
    updated_at: float = Field(default_factory=time.time)


class RequestLogEntry(BaseModel):
    """Time-series telemetry point recorded for every gateway request."""

    id: str
    timestamp: float
    iso_time: str
    prompt_preview: str
    model: str
    provider: str = "groq"
    primary_provider: Optional[str] = None
    primary_failed: bool = False
    primary_latency_ms: Optional[float] = None
    prompt_tokens: int = 0
    cache_status: Literal["HIT", "MISS", "BLOCKED"]
    latency_ms: float
    cost_saved_usd: float
    status_code: int
    risk_score: float = 0.0
    pii_redacted: list[str] = Field(default_factory=list)
    failover: bool = False
    complexity_tier: str = "simple"
    tenant_id: Optional[str] = None
    audit_hash: Optional[str] = None


class AutonomousAgentAction(BaseModel):
    """Autonomous decision emitted by SecurityGuard, SemanticCache, SmartRouter, SREAgent, or MSP Runbooks."""

    id: str = Field(default_factory=lambda: f"act-{uuid.uuid4().hex[:10]}")
    timestamp: float = Field(default_factory=time.time)
    iso_time: str
    agent: Literal[
        "SecurityGuard",
        "SemanticCache",
        "SmartRouter",
        "ChaosEngine",
        "SREAgent",
        "CapacityForecaster",
        "RunbookExecutor",
        "ToolFirewall",
        "RedTeamRunner",
        "AuditRecorder",
    ]
    action_type: str
    severity: Literal["info", "warning", "critical"] = "info"
    description: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class IncidentRootCauseCard(BaseModel):
    """Structured SRE Incident Root-Cause Card generated by Trigger A (Upstream Degradation)."""

    incident_id: str = Field(default_factory=lambda: f"inc-{uuid.uuid4().hex[:8]}")
    timestamp: float = Field(default_factory=time.time)
    iso_time: str
    trigger: Literal["TRIGGER_A_UPSTREAM_DEGRADATION"] = "TRIGGER_A_UPSTREAM_DEGRADATION"
    severity: Literal["critical", "warning"] = "critical"
    degraded_provider: str
    backup_provider: str
    observed_error_rate_pct: float
    observed_p95_latency_ms: float
    sample_size: int
    anomaly_summary: str
    root_cause_analysis: str
    action_taken: str
    traffic_weights: dict[str, float]


class AgentDecisionLog(BaseModel):
    """Structured autonomous mitigation event emitted by AutonomousSREAgent."""

    id: str = Field(default_factory=lambda: f"sre-{uuid.uuid4().hex[:10]}")
    timestamp: float = Field(default_factory=time.time)
    iso_time: str
    trigger: Literal[
        "TRIGGER_A_UPSTREAM_DEGRADATION",
        "TRIGGER_B_ADVERSARIAL_SPIKE",
        "TRIGGER_C_COST_ANOMALY",
        "AGENT_RESET",
    ]
    title: str
    severity: Literal["info", "warning", "critical"] = "warning"
    summary: str
    action_taken: str
    metrics_snapshot: dict[str, Any] = Field(default_factory=dict)
    incident_card: Optional[IncidentRootCauseCard] = None


class ActiveAgentPolicies(BaseModel):
    """Live dynamic policies enforced by the Autonomous SRE & Security Agent."""

    traffic_weights: dict[str, float]
    degraded_providers: list[str] = Field(default_factory=list)
    high_alert_mode: bool = False
    injection_risk_threshold: float = 0.75
    aggressive_caching_mode: bool = False
    cache_similarity_threshold: float = 0.92
    baseline_prompt_tokens: Optional[float] = None


class AgentLogsResponse(BaseModel):
    """Payload returned by GET /api/agent/logs."""

    agent_running: bool
    poll_interval_seconds: float
    telemetry_window_size: int
    inspection_cycles: int
    last_inspected_at: Optional[str] = None
    active_policies: ActiveAgentPolicies
    incident_cards: list[IncidentRootCauseCard]
    logs: list[AgentDecisionLog]


class AgentResetRequest(BaseModel):
    """Optional payload for POST /api/agent/reset."""

    model_config = ConfigDict(extra="allow")

    clear_telemetry: bool = Field(
        default=False,
        description="Optionally wipe historical time-series metrics in addition to advancing agent watermark.",
    )


class MetricsResponse(BaseModel):
    """Comprehensive observability payload returned by GET /api/metrics."""

    total_requests: int
    successful_requests: int
    blocked_attacks: int
    cache_hits: int
    cache_misses: int
    cache_hit_rate: float = Field(description="Cache hit percentage (0.0 - 100.0).")
    total_cost_saved_usd: float
    pii_redactions_total: int
    failover_count: int
    average_latency_ms: float
    circuit_breakers: dict[str, dict[str, Any]]
    chaos_state: dict[str, ProviderChaosState]
    active_agent_policies: Optional[ActiveAgentPolicies] = None
    time_series: list[RequestLogEntry]
    blocked_payloads: list[dict[str, Any]]
    autonomous_agent_actions: list[AutonomousAgentAction]
