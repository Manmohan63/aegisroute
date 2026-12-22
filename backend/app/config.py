"""Centralized configuration and threshold governance for AegisRoute.

Architectural Rationale for Default Thresholds:
-----------------------------------------------
1. INJECTION_RISK_THRESHOLD = 0.75:
   Calibrated via noisy-OR scoring over adversarial rule categories. Benign technical
   discussions mentioning terms like "prompt" or "encoding" in educational contexts
   score between 0.15 and 0.45, whereas explicit instruction overrides ("ignore
   previous instructions"), system-prompt exfiltration attempts, roleplay jailbreaks
   ("DAN", "developer mode"), and Base64-encoded command smuggling score >= 0.78–0.98.
   A 0.75 boundary minimizes false positives on developer traffic while deterministically
   blocking active attacks with HTTP 403.

2. CACHE_SIMILARITY_THRESHOLD = 0.92:
   In normalized embedding spaces (Gemini text-embedding-004, MiniLM-L6-v2, and our
   IDF-weighted token + char n-gram cosine fallback), true semantic paraphrases
   (e.g., "How do I reset my password?" vs. "How can I reset my user password?")
   cluster at cosine >= 0.92–0.99. Below 0.90, queries sharing surface syntax but
   differing in target entity ("capital of France" vs. "capital of Spain") risk
   cache poisoning. Paired with an explicit negation/antonym guard ("enable" vs.
   "disable"), 0.92 achieves high precision without stale/wrong answers.

3. SIMPLE_PROMPT_MAX_TOKENS = 120:
   Single-turn factual lookups, classifications, greetings, and short Q&A typically
   fall well under 120 tokens (~90 words) and show near-parity quality on fast 8B
   models (`groq/llama-3.1-8b-instant` at ~300+ tok/s and ~98% lower cost). Prompts
   >= 120 tokens or containing multi-step reasoning/code synthesis markers benefit
   materially from frontier reasoning models (`gemini/gemini-2.5-flash` or `pro`).

4. CB_FAILURE_THRESHOLD = 3 & CB_LATENCY_THRESHOLD_MS = 4000.0:
   Transient single-request glitches (1–2 errors) can occur during routine connection
   resets, whereas 3 consecutive errors reliably indicate an upstream outage or rate-limit
   saturation. Similarly, interactive chat UX degrades sharply past 4.0 seconds TTFB/total
   latency; tripping OPEN above 4000ms protects tail latency (P99) by failing over
   immediately to a healthy provider.
"""

from functools import lru_cache
from typing import Optional

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Typed environment settings loaded via pydantic-settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Application Metadata
    APP_NAME: str = "AegisRoute AI Gateway & Security Firewall"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "production"
    LOG_LEVEL: str = "INFO"

    # Upstream Provider Credentials & Optional Cache Backend
    NEBIUS_API_KEY: Optional[str] = Field(
        default=None,
        description="Nebius Token Factory API key for direct inference (https://api.tokenfactory.nebius.com/v1).",
    )
    NEBIUS_BASE_URL: str = Field(
        default="https://api.tokenfactory.nebius.com/v1",
        description="Direct Nebius Token Factory OpenAI-compatible inference base URL.",
    )
    ENABLE_NEBIUS_PROVIDER: bool = Field(
        default=False,
        description="When True (or when NEBIUS_API_KEY is set), routes default complexity tiers via Nebius Token Factory.",
    )
    NEBIUS_FAST_MODEL: str = Field(
        default="nebius/meta-llama/Meta-Llama-3.1-8B-Instruct-fast",
        description="Low-latency Nebius Token Factory model for simple (<120 token) prompts.",
    )
    NEBIUS_REASONING_MODEL: str = Field(
        default="nebius/nvidia/Nemotron-3.5-Super-VL",
        description="High-capability Nebius Token Factory model (NVIDIA Nemotron 3.5 Super VL) for complex/multimodal & deep reasoning.",
    )
    GEMINI_API_KEY: Optional[str] = Field(
        default=None,
        description="Google Gemini API key for Gemini 2.5 Flash/Pro and text-embedding-004.",
    )
    GROQ_API_KEY: Optional[str] = Field(
        default=None,
        description="Groq Cloud API key for ultra-low-latency Llama 3.1 8B inference.",
    )
    REDIS_URL: Optional[str] = Field(
        default=None,
        description=(
            "Optional Redis / Upstash Redis URL (redis://, rediss://, or https://). "
            "Automatically falls back to thread-safe in-memory vector store if unset."
        ),
    )
    UPSTASH_REDIS_REST_TOKEN: Optional[str] = Field(
        default=None,
        description="Optional Upstash REST token when REDIS_URL uses https:// REST endpoint.",
    )

    # Security Guard Thresholds
    INJECTION_RISK_THRESHOLD: float = Field(
        default=0.75,
        ge=0.0,
        le=1.0,
        description="Risk score threshold (>= 0.75) that blocks requests with HTTP 403.",
    )
    ENABLE_PII_REDACTION: bool = Field(
        default=True,
        description="Automatically redact PII (emails, phones, API keys, SSNs, Aadhaar) before upstream LLM dispatch.",
    )
    STRICT_SECURITY_MODE: bool = Field(
        default=False,
        description=(
            "Fail-closed mode: when True, cache/Redis dependency failures raise HTTP 503 "
            "FAILED_DEPENDENCY rather than falling open."
        ),
    )
    AUDIT_LOG_PATH: str = Field(
        default="logs/audit_chain.jsonl",
        description="Filesystem path for the SHA-256 hash-chained JSONL deterministic audit log.",
    )

    # Semantic Cache Thresholds
    CACHE_SIMILARITY_THRESHOLD: float = Field(
        default=0.92,
        ge=0.0,
        le=1.0,
        description="Minimum cosine similarity (>= 0.92) required for a semantic cache HIT.",
    )
    CACHE_TTL_SECONDS: int = Field(
        default=3600,
        ge=1,
        description="Time-to-live in seconds for cached prompt-completion vector entries.",
    )
    CACHE_MAX_ENTRIES: int = Field(
        default=1000,
        ge=10,
        description="Maximum number of entries retained in the local in-memory vector cache.",
    )
    EMBEDDING_PROVIDER: str = Field(
        default="auto",
        description="Embedding backend: 'auto' (Gemini text-embedding-004 with local TF-IDF fallback), 'local', or 'sentence-transformers'.",
    )
    EMBEDDING_TIMEOUT_MS: int = Field(
        default=1500,
        ge=100,
        description="Maximum timeout in ms for remote embedding calls before falling back to local TF-IDF cosine vectors.",
    )

    # Smart Router & Circuit Breaker Thresholds
    SIMPLE_PROMPT_MAX_TOKENS: int = Field(
        default=120,
        ge=10,
        description="Token count ceiling below which non-reasoning prompts route to groq/llama-3.1-8b-instant.",
    )
    HIGH_COMPLEXITY_MIN_TOKENS: int = Field(
        default=420,
        ge=120,
        description="Token threshold above which complex prompts escalate from gemini-2.5-flash to gemini-2.5-pro.",
    )
    CB_FAILURE_THRESHOLD: int = Field(
        default=3,
        ge=1,
        description="Consecutive upstream failures before tripping a provider circuit breaker to OPEN.",
    )
    CB_LATENCY_THRESHOLD_MS: float = Field(
        default=4000.0,
         gt=0.0,
        description="Latency ceiling in ms (> 4000ms) that trips a provider circuit breaker to OPEN.",
    )
    CB_RECOVERY_TIMEOUT_SECONDS: float = Field(
        default=30.0,
        gt=0.0,
        description="Cooldown duration in seconds before an OPEN circuit breaker transitions to HALF-OPEN.",
    )
    UPSTREAM_TIMEOUT_SECONDS: float = Field(
        default=12.0,
        gt=0.5,
        description="HTTP request timeout in seconds for upstream LLM API calls.",
    )

    # Autonomous SRE & Security Agent Thresholds
    AGENT_ENABLED: bool = Field(
        default=True,
        description="Enable the background Autonomous Site-Reliability & Security Agent loop in lifespan.",
    )
    AGENT_POLL_INTERVAL_SECONDS: float = Field(
        default=5.0,
        gt=0.01,
        description="Background inspection cadence in seconds (default 5s).",
    )
    AGENT_TELEMETRY_WINDOW: int = Field(
        default=50,
        ge=5,
        description="Rolling telemetry window size inspected per agent evaluation cycle (last 50 events).",
    )
    AGENT_ERROR_RATE_THRESHOLD: float = Field(
        default=0.30,
        gt=0.0,
        le=1.0,
        description="Trigger A: Provider error rate ceiling (> 30%) triggering 100% traffic shift.",
    )
    AGENT_P95_LATENCY_THRESHOLD_MS: float = Field(
        default=2500.0,
        gt=0.0,
        description="Trigger A: Provider p95 latency ceiling (> 2500ms) triggering 100% traffic shift.",
    )
    AGENT_ADVERSARIAL_SPIKE_COUNT: int = Field(
        default=3,
        ge=1,
        description="Trigger B: Number of prompt injection attempts within window to activate High Alert Mode.",
    )
    AGENT_ADVERSARIAL_WINDOW_SECONDS: float = Field(
        default=60.0,
        gt=0.0,
        description="Trigger B: Sliding time window in seconds (60s) for adversarial spike detection.",
    )
    AGENT_HIGH_ALERT_RISK_THRESHOLD: float = Field(
        default=0.55,
        ge=0.0,
        le=1.0,
        description="Trigger B: Tightened injection risk score threshold (0.55) during High Alert Mode.",
    )
    AGENT_TOKEN_SPIKE_MULTIPLIER: float = Field(
        default=3.0,
        gt=1.0,
        description="Trigger C: Multiplier (3x) jump in average prompt token length triggering aggressive caching.",
    )
    AGENT_AGGRESSIVE_CACHE_THRESHOLD: float = Field(
        default=0.89,
        ge=0.0,
        le=1.0,
        description="Trigger C: Relaxed semantic cache similarity threshold (0.89) during cost anomalies.",
    )

    # Cost Estimation Constants (USD per 1,000,000 tokens)
    # Baseline represents unoptimized frontier direct-API spend (e.g., GPT-4o / frontier tier)
    BASELINE_INPUT_COST_PER_1M: float = 2.50
    BASELINE_OUTPUT_COST_PER_1M: float = 10.00

    GROQ_8B_INPUT_COST_PER_1M: float = 0.05
    GROQ_8B_OUTPUT_COST_PER_1M: float = 0.08

    GEMINI_FLASH_INPUT_COST_PER_1M: float = 0.15
    GEMINI_FLASH_OUTPUT_COST_PER_1M: float = 0.60

    GEMINI_PRO_INPUT_COST_PER_1M: float = 1.25
    GEMINI_PRO_OUTPUT_COST_PER_1M: float = 5.00

    NEBIUS_FAST_INPUT_COST_PER_1M: float = 0.03
    NEBIUS_FAST_OUTPUT_COST_PER_1M: float = 0.09

    NEBIUS_NEMOTRON_INPUT_COST_PER_1M: float = 0.30
    NEBIUS_NEMOTRON_OUTPUT_COST_PER_1M: float = 0.90

    def estimate_cost_saved(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cache_hit: bool = False,
    ) -> float:
        """Compute USD saved compared to uncached baseline frontier LLM invocation."""
        baseline_cost = (
            (prompt_tokens / 1_000_000.0) * self.BASELINE_INPUT_COST_PER_1M
            + (completion_tokens / 1_000_000.0) * self.BASELINE_OUTPUT_COST_PER_1M
        )
        if cache_hit:
            return round(baseline_cost, 8)

        model_lower = model.lower()
        if "nebius" in model_lower and "8b" in model_lower:
            actual_cost = (
                (prompt_tokens / 1_000_000.0) * self.NEBIUS_FAST_INPUT_COST_PER_1M
                + (completion_tokens / 1_000_000.0) * self.NEBIUS_FAST_OUTPUT_COST_PER_1M
            )
        elif "nebius" in model_lower or "nemotron" in model_lower:
            actual_cost = (
                (prompt_tokens / 1_000_000.0) * self.NEBIUS_NEMOTRON_INPUT_COST_PER_1M
                + (completion_tokens / 1_000_000.0) * self.NEBIUS_NEMOTRON_OUTPUT_COST_PER_1M
            )
        elif "groq" in model_lower or "llama-3.1-8b" in model_lower:
            actual_cost = (
                (prompt_tokens / 1_000_000.0) * self.GROQ_8B_INPUT_COST_PER_1M
                + (completion_tokens / 1_000_000.0) * self.GROQ_8B_OUTPUT_COST_PER_1M
            )
        elif "pro" in model_lower:
            actual_cost = (
                (prompt_tokens / 1_000_000.0) * self.GEMINI_PRO_INPUT_COST_PER_1M
                + (completion_tokens / 1_000_000.0) * self.GEMINI_PRO_OUTPUT_COST_PER_1M
            )
        else:
            actual_cost = (
                (prompt_tokens / 1_000_000.0) * self.GEMINI_FLASH_INPUT_COST_PER_1M
                + (completion_tokens / 1_000_000.0) * self.GEMINI_FLASH_OUTPUT_COST_PER_1M
            )

        return round(max(0.0, baseline_cost - actual_cost), 8)


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings singleton."""
    return Settings()
