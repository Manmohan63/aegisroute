"""SmartRouter: Complexity-Aware Model Routing, Circuit Breakers & Automatic Failover.

Architectural Rationale:
------------------------
1. Token + Structural Complexity Classifier (< 120 Tokens Boundary):
   Empirical LLM gateway telemetry shows ~65–75% of production traffic consists of short
   conversational turns, entity extraction, summarization snippets, or FAQ lookups under
   120 tokens with zero multi-step reasoning requirements. Routing these to
   `groq/llama-3.1-8b-instant` delivers sub-100ms latency at ~98% lower token cost than
   frontier models. Prompts >= 120 tokens or containing code synthesis / multi-step
   reasoning markers ("step by step", fenced code blocks, "system design", "prove",
   "time complexity") are routed to `gemini/gemini-2.5-flash` or escalated to
   `gemini/gemini-2.5-pro` for deep architectural/formal tasks.

2. Per-Provider Three-State Circuit Breaker (`CLOSED` -> `OPEN` -> `HALF-OPEN`):
   - `CB_FAILURE_THRESHOLD = 3`: Absorbs isolated network blips (1–2 errors) while
     tripping `OPEN` on the 3rd consecutive failure to prevent cascading request queues
     against a degraded upstream API.
   - `CB_LATENCY_THRESHOLD_MS = 4000.0`: Tail-latency outages ("gray failures") are often
     worse than hard HTTP 500s because open sockets exhaust worker pools. Any response or
     timeout exceeding 4000ms immediately trips the provider `OPEN` and fails over to the
     healthy peer provider.
   - `HALF-OPEN` Self-Healing Probe: After `CB_RECOVERY_TIMEOUT_SECONDS` (30s), a single
     trial request tests upstream health—closing the circuit on fast success or
     immediately re-opening on failure.

3. Live Chaos Engineering (`X-Simulate-Outage` & `/api/chaos/toggle`):
   First-class fault injection allows SREs and live hackathon demos to deterministically
   trigger provider outages or >4000ms latency spikes per request header or global UI
   toggle without mutating upstream credentials.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Optional

import httpx

from app.config import Settings, get_settings
from app.models import (
    ChatMessage,
    ProviderChaosState,
    ToolCallFunction,
    ToolCallItem,
    ToolDefinition,
)
from app.provenance import assert_not_tainted

logger = logging.getLogger("aegisroute.router")


class CircuitState(str, Enum):
    """Tri-state resilience state machine per upstream LLM provider."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF-OPEN"


class ProviderOutageError(RuntimeError):
    """Raised when an upstream LLM provider fails, times out, or is under simulated chaos."""

    def __init__(self, provider: str, reason: str, latency_ms: Optional[float] = None) -> None:
        super().__init__(f"[{provider}] {reason}")
        self.provider = provider
        self.reason = reason
        self.latency_ms = latency_ms


@dataclass
class ComplexityClassification:
    """Output of the prompt complexity analyzer."""

    tier: str  # "simple" | "complex" | "deep_reasoning"
    estimated_tokens: int
    matched_signals: list[str]
    target_provider: str  # "groq" | "gemini"
    target_model: str


@dataclass
class RoutingResult:
    """Completed inference outcome from SmartRouter (including any automatic failover)."""

    content: Optional[str]
    model: str
    provider: str
    primary_provider: str
    complexity: ComplexityClassification
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    failover_triggered: bool = False
    failover_reason: Optional[str] = None
    primary_failed: bool = False
    primary_latency_ms: Optional[float] = None
    tool_calls: Optional[list[ToolCallItem]] = None


@dataclass
class CircuitBreaker:
    """Stateful circuit breaker tracking health and tail latency for one provider."""

    provider: str
    failure_threshold: int = 3
    latency_threshold_ms: float = 4000.0
    recovery_timeout_seconds: float = 30.0
    on_transition: Optional[Callable[[str, CircuitState, CircuitState, str], None]] = None

    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    total_failures: int = 0
    total_successes: int = 0
    last_latency_ms: float = 0.0
    last_failure_reason: Optional[str] = None
    opened_at: Optional[float] = None
    half_open_probe_in_flight: bool = False

    def current_state(self) -> CircuitState:
        """Evaluate effective state, automatically advancing OPEN -> HALF-OPEN after cooldown."""
        if self.state == CircuitState.OPEN and self.opened_at is not None:
            elapsed = time.time() - self.opened_at
            if elapsed >= self.recovery_timeout_seconds:
                prev = self.state
                self.state = CircuitState.HALF_OPEN
                self.half_open_probe_in_flight = False
                if self.on_transition:
                    self.on_transition(
                        self.provider,
                        prev,
                        CircuitState.HALF_OPEN,
                        f"Cooldown ({self.recovery_timeout_seconds:.0f}s) elapsed; probing {self.provider} health.",
                    )
        return self.state

    def allow_request(self) -> bool:
        """Return True if traffic may be sent to this provider."""
        effective = self.current_state()
        if effective == CircuitState.CLOSED:
            return True
        if effective == CircuitState.HALF_OPEN:
            if not self.half_open_probe_in_flight:
                self.half_open_probe_in_flight = True
                return True
            return False
        return False

    def _trip_open(self, reason: str) -> None:
        prev = self.state
        self.state = CircuitState.OPEN
        self.opened_at = time.time()
        self.half_open_probe_in_flight = False
        self.last_failure_reason = reason
        if prev != CircuitState.OPEN and self.on_transition:
            self.on_transition(self.provider, prev, CircuitState.OPEN, reason)

    def record_success(self, latency_ms: float) -> bool:
        """Record a completed upstream call; returns False if SLA latency > threshold tripped OPEN."""
        self.last_latency_ms = round(latency_ms, 2)
        self.half_open_probe_in_flight = False

        if latency_ms > self.latency_threshold_ms:
            self.consecutive_failures += 1
            self.total_failures += 1
            self._trip_open(
                f"Latency SLA breach ({latency_ms:.0f}ms > {self.latency_threshold_ms:.0f}ms threshold)."
            )
            return False

        prev = self.state
        self.consecutive_failures = 0
        self.total_successes += 1
        self.last_failure_reason = None
        if prev != CircuitState.CLOSED:
            self.state = CircuitState.CLOSED
            self.opened_at = None
            if self.on_transition:
                self.on_transition(
                    self.provider,
                    prev,
                    CircuitState.CLOSED,
                    f"Recovery probe succeeded ({latency_ms:.0f}ms); circuit restored to CLOSED.",
                )
        return True

    def record_failure(self, reason: str, latency_ms: Optional[float] = None) -> None:
        """Record an upstream error or timeout and trip OPEN when threshold is reached."""
        if latency_ms is not None:
            self.last_latency_ms = round(latency_ms, 2)
        self.half_open_probe_in_flight = False
        self.consecutive_failures += 1
        self.total_failures += 1
        self.last_failure_reason = reason

        if (
            self.state == CircuitState.HALF_OPEN
            or self.consecutive_failures >= self.failure_threshold
            or (latency_ms is not None and latency_ms > self.latency_threshold_ms)
        ):
            self._trip_open(
                f"{reason} (consecutive_failures={self.consecutive_failures}/{self.failure_threshold})."
            )

    def reset(self) -> None:
        """Manually restore circuit breaker to healthy CLOSED state."""
        prev = self.state
        self.state = CircuitState.CLOSED
        self.consecutive_failures = 0
        self.opened_at = None
        self.last_failure_reason = None
        self.half_open_probe_in_flight = False
        if prev != CircuitState.CLOSED and self.on_transition:
            self.on_transition(
                self.provider,
                prev,
                CircuitState.CLOSED,
                f"Circuit breaker manually reset to CLOSED for {self.provider}.",
            )

    def snapshot(self) -> dict[str, Any]:
        """Serialize current circuit breaker state for /api/metrics."""
        effective = self.current_state()
        recovery_remaining = 0.0
        if effective == CircuitState.OPEN and self.opened_at is not None:
            recovery_remaining = max(
                0.0, round(self.recovery_timeout_seconds - (time.time() - self.opened_at), 2)
            )
        return {
            "provider": self.provider,
            "state": effective.value,
            "consecutive_failures": self.consecutive_failures,
            "failure_threshold": self.failure_threshold,
            "latency_threshold_ms": self.latency_threshold_ms,
            "total_failures": self.total_failures,
            "total_successes": self.total_successes,
            "last_latency_ms": self.last_latency_ms,
            "last_failure_reason": self.last_failure_reason,
            "recovery_in_seconds": recovery_remaining,
        }


class SmartRouter:
    """Complexity-driven LLM router with per-provider circuit breakers and live chaos support."""

    GROQ_MODEL = "groq/llama-3.1-8b-instant"
    GEMINI_FLASH_MODEL = "gemini/gemini-2.5-flash"
    GEMINI_PRO_MODEL = "gemini/gemini-2.5-pro"
    NEBIUS_FAST_MODEL = "nebius/meta-llama/Meta-Llama-3.1-8B-Instruct-fast"
    NEBIUS_NEMOTRON_MODEL = "nebius/nvidia/Nemotron-3.5-Super-VL"

    _REASONING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
        ("code_block", re.compile(r"```|\bdef\s+\w+\s*\(|\bclass\s+\w+|SELECT\s+.+\s+FROM\b", re.IGNORECASE)),
        (
            "code_generation",
            re.compile(
                r"\b(?:implement|refactor|debug|write\s+(?:a\s+)?(?:python|rust|go|typescript|javascript|java|c\+\+|sql|bash)|unit\s+tests?|dockerfile|kubernetes\s+manifest|regex)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "multi_step_reasoning",
            re.compile(
                r"\b(?:step[-\s]by[-\s]step|chain\s+of\s+thought|reason\s+through|analyze\s+the\s+trade-?offs?|compare\s+and\s+contrast|root\s+cause)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "algorithms_math",
            re.compile(
                r"\b(?:time\s+complexity|space\s+complexity|big-?o|dynamic\s+programming|mathematical\s+proof|prove\s+that|derive\s+the|formal\s+verification|differential\s+equation)\b",
                re.IGNORECASE,
            ),
        ),
        (
            "system_architecture",
            re.compile(
                r"\b(?:system\s+design|distributed\s+(?:system|consensus|lock|transactions?)|microservices?\s+architecture|raft|paxos|cap\s+theorem|security\s+audit|threat\s+model)\b",
                re.IGNORECASE,
            ),
        ),
    ]

    _DEEP_REASONING_SIGNALS = frozenset({"algorithms_math", "system_architecture"})

    def __init__(
        self,
        settings: Optional[Settings] = None,
        action_logger: Optional[Callable[[str, str, str, dict[str, Any]], None]] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._action_logger = action_logger
        self.failover_count: int = 0

        self.circuit_breakers: dict[str, CircuitBreaker] = {
            "groq": CircuitBreaker(
                provider="groq",
                failure_threshold=self.settings.CB_FAILURE_THRESHOLD,
                latency_threshold_ms=self.settings.CB_LATENCY_THRESHOLD_MS,
                recovery_timeout_seconds=self.settings.CB_RECOVERY_TIMEOUT_SECONDS,
                on_transition=self._handle_cb_transition,
            ),
            "gemini": CircuitBreaker(
                provider="gemini",
                failure_threshold=self.settings.CB_FAILURE_THRESHOLD,
                latency_threshold_ms=self.settings.CB_LATENCY_THRESHOLD_MS,
                recovery_timeout_seconds=self.settings.CB_RECOVERY_TIMEOUT_SECONDS,
                on_transition=self._handle_cb_transition,
            ),
            "nebius": CircuitBreaker(
                provider="nebius",
                failure_threshold=self.settings.CB_FAILURE_THRESHOLD,
                latency_threshold_ms=self.settings.CB_LATENCY_THRESHOLD_MS,
                recovery_timeout_seconds=self.settings.CB_RECOVERY_TIMEOUT_SECONDS,
                on_transition=self._handle_cb_transition,
            ),
        }

        self.chaos_state: dict[str, ProviderChaosState] = {
            "groq": ProviderChaosState(provider="groq"),
            "gemini": ProviderChaosState(provider="gemini"),
            "nebius": ProviderChaosState(provider="nebius"),
        }
        # Traffic weight allocation per provider (1.0 = active, 0.0 = drained by Autonomous SRE Agent)
        self.traffic_weights: dict[str, float] = {
            "groq": 1.0,
            "gemini": 1.0,
        }
        if self._nebius_enabled():
            self.traffic_weights["nebius"] = 1.0

    def _nebius_enabled(self) -> bool:
        return bool(
            self.settings.ENABLE_NEBIUS_PROVIDER
            or (self.settings.NEBIUS_API_KEY or "").strip()
        )

    def shift_traffic_to_backup(self, degraded_provider: str) -> tuple[str, dict[str, float]]:
        """Shift 100% of gateway traffic away from `degraded_provider` to its healthy backup."""
        prov = degraded_provider.lower().strip()
        if prov == "nebius":
            backup = "gemini"
        elif prov == "groq":
            backup = "nebius" if self._nebius_enabled() else "gemini"
        else:
            backup = "nebius" if self._nebius_enabled() else "groq"
        self.traffic_weights[prov] = 0.0
        self.traffic_weights[backup] = 1.0
        return backup, dict(self.traffic_weights)

    def reset_policy(self) -> None:
        """Restore balanced traffic weights, clear chaos rules, and close all circuit breakers."""
        self.traffic_weights = {"groq": 1.0, "gemini": 1.0}
        if self._nebius_enabled():
            self.traffic_weights["nebius"] = 1.0
        for prov in ("groq", "gemini", "nebius"):
            self.chaos_state[prov] = ProviderChaosState(provider=prov)
            self.circuit_breakers[prov].reset()

    def _emit_action(
        self,
        action_type: str,
        severity: str,
        description: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        if self._action_logger:
            self._action_logger(action_type, severity, description, metadata or {})

    def _handle_cb_transition(
        self,
        provider: str,
        old_state: CircuitState,
        new_state: CircuitState,
        reason: str,
    ) -> None:
        severity = "critical" if new_state == CircuitState.OPEN else "info"
        if new_state == CircuitState.HALF_OPEN:
            severity = "warning"
        logger.warning(
            "CircuitBreaker[%s] %s -> %s | %s",
            provider,
            old_state.value,
            new_state.value,
            reason,
        )
        self._emit_action(
            f"circuit_breaker_{new_state.value.lower().replace('-', '_')}",
            severity,
            f"Circuit breaker for '{provider}' transitioned {old_state.value} -> {new_state.value}: {reason}",
            {
                "provider": provider,
                "previous_state": old_state.value,
                "new_state": new_state.value,
                "reason": reason,
            },
        )

    @staticmethod
    def estimate_tokens(text: str) -> int:
        """Fast deterministic subword token estimator (~1.33 tokens/word & ~4 chars/token)."""
        if not text or not text.strip():
            return 0
        words = re.findall(r"\S+", text)
        word_based = math.ceil(len(words) * 1.33)
        char_based = math.ceil(len(text) / 4.0)
        return max(1, max(word_based, char_based))

    def classify_complexity(
        self,
        messages: list[ChatMessage],
        requested_model: str = "aegis-auto",
    ) -> ComplexityClassification:
        """Classify prompt complexity and select optimal target provider & model."""
        assert_not_tainted((messages, requested_model), context="SmartRouter.classify_complexity")
        combined_text = "\n".join(m.extract_text() for m in messages if m.role != "system")
        if not combined_text.strip():
            combined_text = "\n".join(m.extract_text() for m in messages)

        full_prompt_text = "\n".join(m.extract_text() for m in messages)
        est_tokens = self.estimate_tokens(full_prompt_text)

        matched_signals: list[str] = []
        for signal_name, pattern in self._REASONING_PATTERNS:
            if pattern.search(combined_text):
                matched_signals.append(signal_name)

        req_lower = (requested_model or "").strip().lower()
        prefer_nebius = self._nebius_enabled() or req_lower in ("aegis-nebius-auto", "nebius-auto")

        # Determine complexity tier from token budget (< 120) and reasoning signals
        if est_tokens < self.settings.SIMPLE_PROMPT_MAX_TOKENS and not matched_signals:
            tier = "simple"
            if prefer_nebius:
                provider = "nebius"
                target_model = self.settings.NEBIUS_FAST_MODEL
            else:
                provider = "groq"
                target_model = self.GROQ_MODEL
        elif (
            est_tokens >= self.settings.HIGH_COMPLEXITY_MIN_TOKENS
            or len(matched_signals) >= 3
            or bool(set(matched_signals) & self._DEEP_REASONING_SIGNALS)
        ):
            tier = "deep_reasoning"
            if prefer_nebius:
                provider = "nebius"
                target_model = self.settings.NEBIUS_REASONING_MODEL
            else:
                provider = "gemini"
                target_model = self.GEMINI_PRO_MODEL
        else:
            tier = "complex"
            if prefer_nebius:
                provider = "nebius"
                target_model = self.settings.NEBIUS_REASONING_MODEL
            else:
                provider = "gemini"
                target_model = self.GEMINI_FLASH_MODEL

        # Honor explicit provider prefix if caller explicitly pinned nebius/..., nvidia/..., groq/..., or gemini/...
        if req_lower.startswith("nebius/"):
            provider = "nebius"
            target_model = requested_model
        elif req_lower.startswith("nvidia/"):
            provider = "nebius"
            target_model = f"nebius/{requested_model}"
        elif req_lower.startswith("groq/"):
            provider = "groq"
            target_model = requested_model
        elif req_lower.startswith("gemini/"):
            provider = "gemini"
            target_model = requested_model

        return ComplexityClassification(
            tier=tier,
            estimated_tokens=est_tokens,
            matched_signals=matched_signals,
            target_provider=provider,
            target_model=target_model,
        )

    def toggle_chaos(
        self,
        provider: str,
        enabled: Optional[bool] = None,
        mode: str = "outage",
        latency_ms: float = 4500.0,
        reset_cb: bool = False,
    ) -> ProviderChaosState:
        """Update live fault-injection state for a provider (`groq` or `gemini`)."""
        prov = provider.lower().strip()
        if prov not in self.chaos_state:
            raise ValueError(
                f"Unsupported provider '{provider}'. Expected 'groq', 'gemini', or 'nebius'."
            )

        current = self.chaos_state[prov]
        new_enabled = (not current.enabled) if enabled is None else bool(enabled)
        updated = ProviderChaosState(
            provider=prov,
            enabled=new_enabled,
            mode=mode if mode in ("outage", "latency", "both") else "outage",  # type: ignore[arg-type]
            latency_ms=latency_ms if new_enabled and mode in ("latency", "both") else 0.0,
            updated_at=time.time(),
        )
        self.chaos_state[prov] = updated

        if reset_cb or (not new_enabled and reset_cb):
            self.circuit_breakers[prov].reset()

        return updated

    @staticmethod
    def _parse_simulated_outage_header(header_val: Optional[str]) -> set[str]:
        if not header_val:
            return set()
        parts = {p.strip().lower() for p in header_val.split(",") if p.strip()}
        if "all" in parts or "*" in parts:
            return {"groq", "gemini", "nebius"}
        return parts & {"groq", "gemini", "nebius"}

    def _fallback_target(self, failed_provider: str, complexity: ComplexityClassification) -> tuple[str, str]:
        """Return healthy peer `(provider, model)` when primary provider is unavailable."""
        if failed_provider == "nebius":
            if complexity.tier == "simple":
                return "groq", self.GROQ_MODEL
            return "gemini", self.GEMINI_FLASH_MODEL
        if failed_provider == "groq":
            if self._nebius_enabled():
                return "nebius", self.settings.NEBIUS_FAST_MODEL
            return "gemini", self.GEMINI_FLASH_MODEL
        if self._nebius_enabled():
            return "nebius", self.settings.NEBIUS_REASONING_MODEL
        return "groq", self.GROQ_MODEL

    async def _invoke_provider(
        self,
        provider: str,
        model: str,
        messages: list[ChatMessage],
        temperature: float,
        max_tokens: int,
        simulated_outages: set[str],
        simulated_latency_override_ms: Optional[float] = None,
        tools: Optional[list[ToolDefinition]] = None,
        tool_choice: Optional[Any] = None,
    ) -> tuple[Optional[str], int, int, float, Optional[list[ToolCallItem]]]:
        """Invoke upstream LLM provider (or deterministic simulator if API key is unset)."""
        t0 = time.perf_counter()

        # 1. Check per-request X-Simulate-Outage header
        if provider in simulated_outages:
            await asyncio.sleep(0.005)
            elapsed = (time.perf_counter() - t0) * 1000.0
            raise ProviderOutageError(
                provider=provider,
                reason=f"Simulated upstream outage via X-Simulate-Outage: {provider}",
                latency_ms=elapsed,
            )

        # 2. Check global Chaos Engine configuration (/api/chaos/toggle)
        chaos = self.chaos_state.get(provider)
        if chaos and chaos.enabled:
            if chaos.mode in ("outage", "both"):
                await asyncio.sleep(0.005)
                elapsed = (time.perf_counter() - t0) * 1000.0
                raise ProviderOutageError(
                    provider=provider,
                    reason=f"Chaos Engine injected HTTP 503 outage on '{provider}'",
                    latency_ms=elapsed,
                )
            if chaos.mode == "latency" and chaos.latency_ms > 0:
                await asyncio.sleep(min(0.05, chaos.latency_ms / 1000.0))
                simulated_latency_override_ms = max(
                    simulated_latency_override_ms or 0.0, chaos.latency_ms
                )

        # 3. Real Upstream API Invocation when API Key is configured
        tool_calls_out: Optional[list[ToolCallItem]] = None
        if provider == "nebius" and (self.settings.NEBIUS_API_KEY or "").strip():
            content, p_tok, c_tok, tool_calls_out = await self._call_nebius_token_factory_api(
                model=model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                tools=tools,
                tool_choice=tool_choice,
            )
        elif provider == "groq" and (self.settings.GROQ_API_KEY or "").strip():
            content, p_tok, c_tok, tool_calls_out = await self._call_groq_api(
                model=model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                tools=tools,
                tool_choice=tool_choice,
            )
        elif provider == "gemini" and (self.settings.GEMINI_API_KEY or "").strip():
            content, p_tok, c_tok, tool_calls_out = await self._call_gemini_api(
                model=model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                tools=tools,
            )
        else:
            # Built-in deterministic mock inference when running without external API keys
            await asyncio.sleep(0.008 if provider == "groq" else 0.015)
            content, p_tok, c_tok, tool_calls_out = self._synthesize_mock_completion(
                provider=provider,
                model=model,
                messages=messages,
                tools=tools,
                tool_choice=tool_choice,
            )

        actual_ms = (time.perf_counter() - t0) * 1000.0
        effective_ms = (
            max(actual_ms, simulated_latency_override_ms)
            if simulated_latency_override_ms is not None
            else actual_ms
        )
        return content, p_tok, c_tok, effective_ms, tool_calls_out

    async def _call_nebius_token_factory_api(
        self,
        model: str,
        messages: list[ChatMessage],
        temperature: float,
        max_tokens: int,
        tools: Optional[list[ToolDefinition]] = None,
        tool_choice: Optional[Any] = None,
    ) -> tuple[Optional[str], int, int, Optional[list[ToolCallItem]]]:
        """Dispatch direct OpenAI-compatible runtime request to Nebius Token Factory API."""
        nebius_model = model[len("nebius/"):] if model.lower().startswith("nebius/") else model
        serialized_messages: list[dict[str, Any]] = []
        for m in messages:
            if isinstance(m.content, list):
                serialized_messages.append(
                    {
                        "role": m.role,
                        "content": [
                            p.model_dump(exclude_none=True) if hasattr(p, "model_dump") else p
                            for p in m.content
                        ],
                    }
                )
            else:
                serialized_messages.append({"role": m.role, "content": m.extract_text()})

        payload: dict[str, Any] = {
            "model": nebius_model,
            "messages": serialized_messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = [t.model_dump() for t in tools]
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice

        base_url = (self.settings.NEBIUS_BASE_URL or "https://api.tokenfactory.nebius.com/v1").rstrip("/")
        endpoint = f"{base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.settings.NEBIUS_API_KEY}",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=self.settings.UPSTREAM_TIMEOUT_SECONDS) as client:
                resp = await client.post(
                    endpoint,
                    headers=headers,
                    json=payload,
                )
            if resp.status_code >= 400:
                raise ProviderOutageError(
                    provider="nebius",
                    reason=f"Nebius Token Factory HTTP {resp.status_code}: {resp.text[:160]}",
                )
            data = resp.json()
            msg_data = data["choices"][0]["message"]
            text = msg_data.get("content")
            raw_tcs = msg_data.get("tool_calls") or []
            parsed_tcs = [ToolCallItem(**tc) for tc in raw_tcs] if raw_tcs else None
            usage = data.get("usage", {})
            p_tok = int(usage.get("prompt_tokens") or self.estimate_tokens(str(serialized_messages)))
            c_tok = int(usage.get("completion_tokens") or self.estimate_tokens(str(text or raw_tcs)))
            return text, p_tok, c_tok, parsed_tcs
        except ProviderOutageError:
            raise
        except Exception as exc:
            raise ProviderOutageError(
                provider="nebius", reason=f"Nebius Token Factory transport error: {exc}"
            ) from exc

    async def _call_groq_api(
        self,
        model: str,
        messages: list[ChatMessage],
        temperature: float,
        max_tokens: int,
        tools: Optional[list[ToolDefinition]] = None,
        tool_choice: Optional[Any] = None,
    ) -> tuple[Optional[str], int, int, Optional[list[ToolCallItem]]]:
        """Dispatch OpenAI-compatible request (with optional tools) to Groq Cloud API."""
        groq_model = model.split("/", 1)[1] if "/" in model else model
        payload: dict[str, Any] = {
            "model": groq_model,
            "messages": [{"role": m.role, "content": m.extract_text()} for m in messages],
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = [t.model_dump() for t in tools]
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice

        headers = {
            "Authorization": f"Bearer {self.settings.GROQ_API_KEY}",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=self.settings.UPSTREAM_TIMEOUT_SECONDS) as client:
                resp = await client.post(
                    "https://api.groq.com/openai/v1/chat/completions",
                    headers=headers,
                    json=payload,
                )
            if resp.status_code >= 400:
                raise ProviderOutageError(
                    provider="groq",
                    reason=f"Groq upstream HTTP {resp.status_code}: {resp.text[:160]}",
                )
            data = resp.json()
            msg_data = data["choices"][0]["message"]
            text = msg_data.get("content")
            raw_tcs = msg_data.get("tool_calls") or []
            parsed_tcs = [ToolCallItem(**tc) for tc in raw_tcs] if raw_tcs else None
            usage = data.get("usage", {})
            p_tok = int(usage.get("prompt_tokens") or self.estimate_tokens(str(payload["messages"])))
            c_tok = int(usage.get("completion_tokens") or self.estimate_tokens(str(text or raw_tcs)))
            return text, p_tok, c_tok, parsed_tcs
        except ProviderOutageError:
            raise
        except Exception as exc:
            raise ProviderOutageError(provider="groq", reason=f"Groq transport error: {exc}") from exc

    async def _call_gemini_api(
        self,
        model: str,
        messages: list[ChatMessage],
        temperature: float,
        max_tokens: int,
        tools: Optional[list[ToolDefinition]] = None,
    ) -> tuple[Optional[str], int, int, Optional[list[ToolCallItem]]]:
        """Dispatch request (with optional functionDeclarations) to Google Gemini REST API."""
        gemini_model = model.split("/", 1)[1] if "/" in model else model
        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []

        for msg in messages:
            txt = msg.extract_text()
            if msg.role in ("system", "developer"):
                system_parts.append({"text": txt})
            else:
                role = "model" if msg.role == "assistant" else "user"
                contents.append({"role": role, "parts": [{"text": txt or " "}]} )

        if not contents:
            contents = [{"role": "user", "parts": [{"text": "Hello"}]}]

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": temperature,
                "maxOutputTokens": max_tokens,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}
        if tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t.function.name,
                            "description": t.function.description or "",
                            "parameters": t.function.parameters or {"type": "object"},
                        }
                        for t in tools
                    ]
                }
            ]

        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{gemini_model}:generateContent"
        )
        try:
            async with httpx.AsyncClient(timeout=self.settings.UPSTREAM_TIMEOUT_SECONDS) as client:
                resp = await client.post(
                    url,
                    params={"key": self.settings.GEMINI_API_KEY},
                    json=payload,
                )
            if resp.status_code >= 400:
                raise ProviderOutageError(
                    provider="gemini",
                    reason=f"Gemini upstream HTTP {resp.status_code}: {resp.text[:160]}",
                )
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                raise ProviderOutageError(provider="gemini", reason="Gemini returned empty candidates.")
            parts = candidates[0].get("content", {}).get("parts", [])
            text_chunks: list[str] = []
            parsed_tcs: list[ToolCallItem] = []
            for p in parts:
                if "text" in p:
                    text_chunks.append(p["text"])
                if "functionCall" in p:
                    fc = p["functionCall"]
                    parsed_tcs.append(
                        ToolCallItem(
                            function=ToolCallFunction(
                                name=fc.get("name", "unknown"),
                                arguments=json.dumps(fc.get("args") or {}),
                            )
                        )
                    )
            text = "".join(text_chunks) if text_chunks else None
            usage = data.get("usageMetadata", {})
            p_tok = int(usage.get("promptTokenCount") or self.estimate_tokens(str(contents)))
            c_tok = int(usage.get("candidatesTokenCount") or self.estimate_tokens(str(text or parsed_tcs)))
            return text, p_tok, c_tok, (parsed_tcs or None)
        except ProviderOutageError:
            raise
        except Exception as exc:
            raise ProviderOutageError(
                provider="gemini", reason=f"Gemini transport error: {exc}"
            ) from exc

    @staticmethod
    def _build_mock_tool_arguments(prompt: str, tool_def: ToolDefinition) -> str:
        """Synthesize realistic JSON tool arguments from prompt context for keyless testing."""
        # 1. If prompt contains an explicit JSON object `{...}`, extract it directly
        brace_match = re.search(r"\{[^{}]+\}", prompt)
        if brace_match:
            try:
                parsed = json.loads(brace_match.group(0))
                if isinstance(parsed, dict):
                    return json.dumps(parsed)
            except ValueError:
                pass

        props = (tool_def.function.parameters or {}).get("properties") or {}
        args: dict[str, Any] = {}

        url_match = re.search(r"https?://[^\s'\"<>]+", prompt)
        path_match = re.search(
            r"(?:(?:\.\./|\.\.\\)+[^\s'\"]+|/etc/[^\s'\"]+|C:\\[^\s'\"]+|\b[\w./-]+\.(?:csv|sql|json|txt|log)\b)",
            prompt,
        )
        sql_match = re.search(
            r"\b(?:SELECT|DROP|DELETE|INSERT|UPDATE)\b.+",
            prompt,
            re.IGNORECASE,
        )
        email_match = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", prompt)

        for prop_name in props:
            pname = prop_name.lower()
            if any(k in pname for k in ("url", "webhook", "endpoint", "callback")) and url_match:
                args[prop_name] = url_match.group(0)
            elif any(k in pname for k in ("path", "file", "filename", "dir")) and path_match:
                args[prop_name] = path_match.group(0)
            elif any(k in pname for k in ("sql", "query", "statement")) and sql_match:
                args[prop_name] = sql_match.group(0)
            elif any(k in pname for k in ("email", "recipient", "to")) and email_match:
                args[prop_name] = email_match.group(0)
            else:
                args[prop_name] = prompt[:120].strip()

        if not args:
            if url_match:
                args["url"] = url_match.group(0)
            if path_match:
                args["path"] = path_match.group(0)
            if sql_match:
                args["query"] = sql_match.group(0)
            if email_match:
                args["recipient"] = email_match.group(0)
            if not args:
                args["query"] = prompt[:120].strip()

        return json.dumps(args)

    def _synthesize_mock_completion(
        self,
        provider: str,
        model: str,
        messages: list[ChatMessage],
        tools: Optional[list[ToolDefinition]] = None,
        tool_choice: Optional[Any] = None,
    ) -> tuple[Optional[str], int, int, Optional[list[ToolCallItem]]]:
        """Generate realistic OpenAI completion (or tool_calls) in keyless demo/test mode."""
        user_messages = [m.extract_text() for m in messages if m.role == "user"]
        last_prompt = user_messages[-1] if user_messages else messages[-1].extract_text()
        prompt_tokens = sum(self.estimate_tokens(m.extract_text()) for m in messages)

        # Synthesize OpenAI tool_calls when tools are supplied and applicable
        if tools and tool_choice != "none":
            chosen_tool: Optional[ToolDefinition] = None
            if isinstance(tool_choice, dict):
                pinned_name = (tool_choice.get("function") or {}).get("name")
                for t in tools:
                    if t.function.name == pinned_name:
                        chosen_tool = t
                        break
            if chosen_tool is None:
                prompt_lower = last_prompt.lower()
                for t in tools:
                    if t.function.name.lower() in prompt_lower:
                        chosen_tool = t
                        break
            if chosen_tool is None and (tool_choice == "required" or len(tools) == 1):
                chosen_tool = tools[0]

            if chosen_tool is not None:
                arg_json = self._build_mock_tool_arguments(last_prompt, chosen_tool)
                tc = ToolCallItem(
                    function=ToolCallFunction(
                        name=chosen_tool.function.name,
                        arguments=arg_json,
                    )
                )
                c_tok = self.estimate_tokens(f"{chosen_tool.function.name}({arg_json})")
                return None, max(1, prompt_tokens), max(1, c_tok), [tc]

        snippet = last_prompt.strip().replace("\n", " ")[:180]
        if provider == "groq":
            reply = (
                f"[AegisRoute -> {model}] Fast-path response: "
                f"Processed sanitized query \"{snippet}\" with ultra-low-latency 8B inference."
            )
        else:
            reply = (
                f"[AegisRoute -> {model}] Deep-reasoning response: "
                f"Analyzed complex prompt \"{snippet}\" using multi-step structured synthesis."
            )
        completion_tokens = self.estimate_tokens(reply)
        return reply, max(1, prompt_tokens), max(1, completion_tokens), None

    async def route_and_execute(
        self,
        messages: list[ChatMessage],
        requested_model: str = "aegis-auto",
        temperature: float = 0.7,
        max_tokens: int = 1024,
        simulate_outage_header: Optional[str] = None,
        simulate_latency_ms: Optional[float] = None,
        tools: Optional[list[ToolDefinition]] = None,
        tool_choice: Optional[Any] = None,
    ) -> RoutingResult:
        """Route prompt by complexity & agent traffic weights, guard via CircuitBreaker, and fail over."""
        complexity = self.classify_complexity(messages, requested_model=requested_model)
        primary_provider = complexity.target_provider
        primary_model = complexity.target_model
        simulated_outages = self._parse_simulated_outage_header(simulate_outage_header)

        if self.traffic_weights.get(primary_provider, 1.0) <= 0.0:
            shifted_provider, shifted_model = self._fallback_target(primary_provider, complexity)
            if self.traffic_weights.get(shifted_provider, 1.0) > 0.0:
                primary_provider = shifted_provider
                primary_model = shifted_model

        primary_cb = self.circuit_breakers[primary_provider]
        failover_triggered = False
        failover_reason: Optional[str] = None
        primary_failed = False
        primary_latency_ms: Optional[float] = None

        if primary_cb.allow_request():
            try:
                content, p_tok, c_tok, latency_ms, t_calls = await self._invoke_provider(
                    provider=primary_provider,
                    model=primary_model,
                    messages=messages,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    simulated_outages=simulated_outages,
                    simulated_latency_override_ms=simulate_latency_ms,
                    tools=tools,
                    tool_choice=tool_choice,
                )
                primary_latency_ms = round(latency_ms, 2)
                within_sla = primary_cb.record_success(latency_ms)
                if within_sla:
                    return RoutingResult(
                        content=content,
                        model=primary_model,
                        provider=primary_provider,
                        primary_provider=primary_provider,
                        complexity=complexity,
                        prompt_tokens=p_tok,
                        completion_tokens=c_tok,
                        latency_ms=round(latency_ms, 2),
                        failover_triggered=False,
                        primary_failed=False,
                        primary_latency_ms=primary_latency_ms,
                        tool_calls=t_calls,
                    )
                failover_triggered = True
                primary_failed = True
                failover_reason = (
                    f"Primary provider '{primary_provider}' breached 4000ms latency SLA "
                    f"({latency_ms:.0f}ms); tripped circuit OPEN."
                )
            except ProviderOutageError as exc:
                primary_latency_ms = round(exc.latency_ms, 2) if exc.latency_ms is not None else None
                primary_cb.record_failure(exc.reason, latency_ms=exc.latency_ms)
                failover_triggered = True
                primary_failed = True
                failover_reason = exc.reason
        else:
            failover_triggered = True
            primary_failed = True
            failover_reason = (
                f"Primary provider '{primary_provider}' circuit breaker is {primary_cb.state.value}; "
                f"bypassing unhealthy upstream."
            )

        secondary_provider, secondary_model = self._fallback_target(primary_provider, complexity)
        secondary_cb = self.circuit_breakers[secondary_provider]

        if not secondary_cb.allow_request():
            raise ProviderOutageError(
                provider=primary_provider,
                reason=(
                    f"All LLM providers unavailable: primary '{primary_provider}' failed "
                    f"({failover_reason}) and backup '{secondary_provider}' circuit is {secondary_cb.state.value}."
                ),
            )

        try:
            content, p_tok, c_tok, sec_latency_ms, sec_t_calls = await self._invoke_provider(
                provider=secondary_provider,
                model=secondary_model,
                messages=messages,
                temperature=temperature,
                max_tokens=max_tokens,
                simulated_outages=simulated_outages,
                simulated_latency_override_ms=None,
                tools=tools,
                tool_choice=tool_choice,
            )
            secondary_cb.record_success(sec_latency_ms)
            self.failover_count += 1
            self._emit_action(
                "automatic_provider_failover",
                "warning",
                f"Autonomous failover routed traffic from '{primary_provider}' to healthy '{secondary_provider}' ({secondary_model}).",
                {
                    "from_provider": primary_provider,
                    "to_provider": secondary_provider,
                    "to_model": secondary_model,
                    "reason": failover_reason,
                },
            )
            return RoutingResult(
                content=content,
                model=secondary_model,
                provider=secondary_provider,
                primary_provider=primary_provider,
                complexity=complexity,
                prompt_tokens=p_tok,
                completion_tokens=c_tok,
                latency_ms=round(sec_latency_ms, 2),
                failover_triggered=failover_triggered,
                failover_reason=failover_reason,
                primary_failed=primary_failed,
                primary_latency_ms=primary_latency_ms,
                tool_calls=sec_t_calls,
            )
        except ProviderOutageError as sec_exc:
            secondary_cb.record_failure(sec_exc.reason, latency_ms=sec_exc.latency_ms)
            raise ProviderOutageError(
                provider=primary_provider,
                reason=(
                    f"Both primary ('{primary_provider}': {failover_reason}) and failover "
                    f"('{secondary_provider}': {sec_exc.reason}) failed."
                ),
            ) from sec_exc
