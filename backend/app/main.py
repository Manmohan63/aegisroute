"""AegisRoute FastAPI Application: OpenAI-Compatible AI Gateway & Security Firewall.

Exposes:
- `POST /v1/chat/completions`: Drop-in OpenAI Chat Completions endpoint guarded by
  `SecurityGuard` (PII redaction + prompt injection HTTP 403 firewall), accelerated by
  `SemanticCache` (cosine >= 0.92 + negation guard), and orchestrated by `SmartRouter`
  (token/reasoning complexity classifier + tri-state circuit breakers + auto-failover).
- `GET /api/metrics`: Real-time time-series telemetry, cost savings ($), cache hit rate (%),
  blocked attack logs, circuit breaker states, and autonomous agent actions.
- `POST /api/chaos/toggle`: Live chaos engineering controls to inject provider outages or
  >4000ms latency spikes from a dashboard UI during demos.
"""

from __future__ import annotations

from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import logging
import time
from typing import Any, AsyncIterator, Optional
import uuid

from fastapi import Body, FastAPI, Header, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.agent import AutonomousSREAgent
from app.cache import SemanticCache
from app.config import Settings, get_settings
from app.models import (
    AegisGatewayMetadata,
    AgentLogsResponse,
    AgentResetRequest,
    AssistantMessage,
    AutonomousAgentAction,
    ChaosToggleRequest,
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
    MetricsResponse,
    RequestLogEntry,
)
from app.router import ProviderOutageError, SmartRouter
from app.security import SecurityGuard

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)
logger = logging.getLogger("aegisroute.main")


class GatewayState:
    """Container holding gateway subsystems and bounded real-time telemetry buffers."""

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self.time_series: deque[RequestLogEntry] = deque(maxlen=500)
        self.autonomous_actions: deque[AutonomousAgentAction] = deque(maxlen=250)
        self.total_requests: int = 0
        self.successful_requests: int = 0
        self.blocked_attacks: int = 0
        self.total_cost_saved_usd: float = 0.0
        self._latency_sum_ms: float = 0.0

        self.security = SecurityGuard(settings=self.settings)
        self.cache = SemanticCache(settings=self.settings)
        self.router = SmartRouter(
            settings=self.settings,
            action_logger=self._record_router_action,
        )
        self.agent = AutonomousSREAgent(gateway=self)

    def record_action(
        self,
        agent: str,
        action_type: str,
        severity: str,
        description: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> None:
        action = AutonomousAgentAction(
            timestamp=time.time(),
            iso_time=datetime.now(timezone.utc).isoformat(),
            agent=agent,  # type: ignore[arg-type]
            action_type=action_type,
            severity=severity,  # type: ignore[arg-type]
            description=description,
            metadata=metadata or {},
        )
        self.autonomous_actions.appendleft(action)

    def _record_router_action(
        self,
        action_type: str,
        severity: str,
        description: str,
        metadata: dict[str, Any],
    ) -> None:
        self.record_action("SmartRouter", action_type, severity, description, metadata)

    def record_request_log(self, entry: RequestLogEntry) -> None:
        self.total_requests += 1
        if entry.status_code < 400:
            self.successful_requests += 1
        self._latency_sum_ms += entry.latency_ms
        self.total_cost_saved_usd = round(self.total_cost_saved_usd + entry.cost_saved_usd, 8)
        self.time_series.append(entry)

    @property
    def average_latency_ms(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return round(self._latency_sum_ms / self.total_requests, 2)


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    """Application factory enabling isolated GatewayState instances in unit tests."""
    cfg = settings or get_settings()
    gateway = GatewayState(settings=cfg)

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        logger.info(
            "Starting %s v%s (cache_threshold=%.2f, injection_threshold=%.2f)",
            cfg.APP_NAME,
            cfg.APP_VERSION,
            cfg.CACHE_SIMILARITY_THRESHOLD,
            cfg.INJECTION_RISK_THRESHOLD,
        )
        await gateway.agent.start()
        try:
            yield
        finally:
            await gateway.agent.stop()
            logger.info("Shutting down %s", cfg.APP_NAME)

    app_instance = FastAPI(
        title=cfg.APP_NAME,
        version=cfg.APP_VERSION,
        description=(
            "Production-grade OpenAI-compatible AI Gateway & Autonomous Security Firewall "
            "with PII Redaction, Prompt Injection Defense, Semantic Caching, Complexity "
            "Routing, and Self-Healing Circuit Breakers."
        ),
        lifespan=lifespan,
    )

    app_instance.state.gateway = gateway

    app_instance.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Aegis-Cache",
            "X-Aegis-Model",
            "X-Aegis-Latency-Ms",
            "X-Aegis-Cost-Saved",
            "X-Aegis-Failover",
            "X-Aegis-PII-Redacted",
            "X-Aegis-Risk-Score",
            "X-Aegis-Blocked",
        ],
    )

    @app_instance.get("/health")
    async def health_check(request: Request) -> dict[str, Any]:
        gw: GatewayState = request.app.state.gateway
        return {
            "status": "healthy",
            "service": gw.settings.APP_NAME,
            "version": gw.settings.APP_VERSION,
            "circuit_breakers": {
                name: cb.snapshot()["state"] for name, cb in gw.router.circuit_breakers.items()
            },
        }

    @app_instance.post("/v1/chat/completions", response_model=ChatCompletionResponse)
    async def chat_completions(
        payload: ChatCompletionRequest,
        request: Request,
        response: Response,
        x_simulate_outage: Optional[str] = Header(default=None, alias="X-Simulate-Outage"),
        x_simulate_latency_ms: Optional[float] = Header(
            default=None, alias="X-Simulate-Latency-Ms"
        ),
        x_aegis_bypass_cache: Optional[str] = Header(
            default=None, alias="X-Aegis-Bypass-Cache"
        ),
    ) -> Any:
        """OpenAI-compatible Chat Completions endpoint with security, semantic cache & routing."""
        gw: GatewayState = request.app.state.gateway
        t_start = time.perf_counter()
        req_id = f"chatcmpl-aegis-{uuid.uuid4().hex[:16]}"
        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Inspect full conversation payload for Prompt Injection / Jailbreak attacks
        combined_raw_prompt = "\n".join(m.extract_text() for m in payload.messages)
        injection_scan = gw.security.score_prompt_injection(combined_raw_prompt)

        if injection_scan.blocked:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            gw.blocked_attacks += 1
            safe_preview, _ = gw.security.redact_pii(combined_raw_prompt)

            gw.record_action(
                agent="SecurityGuard",
                action_type="prompt_injection_blocked",
                severity="critical",
                description=(
                    f"Blocked adversarial request (risk_score={injection_scan.risk_score:.2f} "
                    f">= {gw.security.active_risk_threshold:.2f}) matching {injection_scan.matched_rules}."
                ),
                metadata={
                    "request_id": req_id,
                    "risk_score": injection_scan.risk_score,
                    "threshold": gw.security.active_risk_threshold,
                    "matched_rules": injection_scan.matched_rules,
                },
            )
            gw.record_request_log(
                RequestLogEntry(
                    id=req_id,
                    timestamp=time.time(),
                    iso_time=now_iso,
                    prompt_preview=safe_preview[:120],
                    model="security-firewall/blocked",
                    provider="security-firewall",
                    prompt_tokens=SmartRouter.estimate_tokens(combined_raw_prompt),
                    cache_status="BLOCKED",
                    latency_ms=elapsed_ms,
                    cost_saved_usd=0.0,
                    status_code=status.HTTP_403_FORBIDDEN,
                    risk_score=injection_scan.risk_score,
                    complexity_tier="blocked",
                )
            )
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={
                    "error": {
                        "message": (
                            f"Request blocked by AegisRoute SecurityGuard: prompt injection or "
                            f"jailbreak detected (risk_score={injection_scan.risk_score:.2f})."
                        ),
                        "type": "security_violation",
                        "code": "prompt_injection_blocked",
                        "risk_score": injection_scan.risk_score,
                        "matched_rules": injection_scan.matched_rules,
                    }
                },
                headers={
                    "X-Aegis-Cache": "MISS",
                    "X-Aegis-Model": "security-firewall/blocked",
                    "X-Aegis-Latency-Ms": f"{elapsed_ms:.2f}",
                    "X-Aegis-Cost-Saved": "0.000000",
                    "X-Aegis-Blocked": "true",
                    "X-Aegis-Risk-Score": f"{injection_scan.risk_score:.4f}",
                },
            )

        # 2. Redact PII across every message BEFORE semantic caching or upstream LLM dispatch
        sanitized_messages: list[ChatMessage] = []
        all_redacted_entities: list[dict[str, Any]] = []
        for msg in payload.messages:
            masked_text, entities = gw.security.redact_pii(msg.extract_text())
            sanitized_messages.append(msg.with_text(masked_text))
            all_redacted_entities.extend(entities)

        redacted_placeholders = [e["placeholder"] for e in all_redacted_entities]
        if all_redacted_entities:
            gw.record_action(
                agent="SecurityGuard",
                action_type="pii_redacted",
                severity="warning",
                description=(
                    f"Redacted {len(all_redacted_entities)} sensitive PII token(s) "
                    f"({sorted(set(redacted_placeholders))}) prior to cache/LLM dispatch."
                ),
                metadata={
                    "request_id": req_id,
                    "count": len(all_redacted_entities),
                    "types": [e["type"] for e in all_redacted_entities],
                },
            )

        # Build canonical sanitized prompt key for SemanticCache lookup
        if len(sanitized_messages) == 1:
            cache_query = sanitized_messages[0].extract_text()
        else:
            cache_query = "\n".join(
                f"{m.role}: {m.extract_text()}" for m in sanitized_messages
            )

        # Bypass cache when chaos simulation headers are explicitly supplied so live outage
        # tests deterministically exercise SmartRouter and CircuitBreaker transitions.
        bypass_cache = (
            (x_aegis_bypass_cache or "").lower() == "true"
            or bool(x_simulate_outage)
            or (x_simulate_latency_ms is not None)
        )

        # 3. Semantic Cache Lookup (Cosine >= active_similarity_threshold + Polarity/Negation Guard)
        if not bypass_cache:
            cache_result = await gw.cache.lookup(cache_query)
            if cache_result.hit and cache_result.entry is not None:
                elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
                cached_payload = cache_result.entry.response_payload
                cached_model = cache_result.entry.model
                cached_provider = cached_model.split("/", 1)[0] if "/" in cached_model else "groq"
                usage_dict = cached_payload.get("usage", {})
                p_tok = int(usage_dict.get("prompt_tokens", SmartRouter.estimate_tokens(cache_query)))
                c_tok = int(usage_dict.get("completion_tokens", 24))
                cost_saved = gw.settings.estimate_cost_saved(
                    model=cached_model,
                    prompt_tokens=p_tok,
                    completion_tokens=c_tok,
                    cache_hit=True,
                )

                gw.record_action(
                    agent="SemanticCache",
                    action_type="semantic_cache_hit",
                    severity="info",
                    description=(
                        f"Served semantic cache HIT (similarity={cache_result.similarity:.4f} >= "
                        f"{gw.cache.active_similarity_threshold:.2f}) in {elapsed_ms:.2f}ms, "
                        f"saving ${cost_saved:.6f}."
                    ),
                    metadata={
                        "request_id": req_id,
                        "similarity": cache_result.similarity,
                        "backend": cache_result.backend,
                        "cost_saved_usd": cost_saved,
                    },
                )

                gw.record_request_log(
                    RequestLogEntry(
                        id=req_id,
                        timestamp=time.time(),
                        iso_time=now_iso,
                        prompt_preview=cache_query[:120],
                        model=cached_model,
                        provider=cached_provider,
                        prompt_tokens=p_tok,
                        cache_status="HIT",
                        latency_ms=elapsed_ms,
                        cost_saved_usd=cost_saved,
                        status_code=status.HTTP_200_OK,
                        risk_score=injection_scan.risk_score,
                        pii_redacted=redacted_placeholders,
                        failover=False,
                        complexity_tier="cached",
                    )
                )

                response.headers["X-Aegis-Cache"] = "HIT"
                response.headers["X-Aegis-Model"] = cached_model
                response.headers["X-Aegis-Latency-Ms"] = f"{elapsed_ms:.2f}"
                response.headers["X-Aegis-Cost-Saved"] = f"{cost_saved:.6f}"
                response.headers["X-Aegis-Failover"] = "false"
                response.headers["X-Aegis-PII-Redacted"] = str(len(all_redacted_entities))
                response.headers["X-Aegis-Risk-Score"] = f"{injection_scan.risk_score:.4f}"

                return ChatCompletionResponse(
                    id=req_id,
                    model=cached_model,
                    choices=[
                        ChatCompletionChoice(
                            index=0,
                            message=AssistantMessage(content=cached_payload["content"]),
                            finish_reason="stop",
                        )
                    ],
                    usage=ChatCompletionUsage(
                        prompt_tokens=p_tok,
                        completion_tokens=c_tok,
                        total_tokens=p_tok + c_tok,
                    ),
                    aegis=AegisGatewayMetadata(
                        cache_status="HIT",
                        cache_similarity=cache_result.similarity,
                        routed_model=cached_model,
                        complexity_tier="cached",
                        estimated_prompt_tokens=p_tok,
                        latency_ms=elapsed_ms,
                        cost_saved_usd=cost_saved,
                        pii_redacted_count=len(all_redacted_entities),
                        pii_entities=redacted_placeholders,
                        risk_score=injection_scan.risk_score,
                        failover_triggered=False,
                    ),
                )

        # 4. SmartRouter Execution with Complexity Classification & Circuit Breaker Failover
        try:
            route_result = await gw.router.route_and_execute(
                messages=sanitized_messages,
                requested_model=payload.model,
                temperature=payload.temperature if payload.temperature is not None else 0.7,
                max_tokens=payload.max_tokens if payload.max_tokens is not None else 1024,
                simulate_outage_header=x_simulate_outage,
                simulate_latency_ms=x_simulate_latency_ms,
            )
        except ProviderOutageError as exc:
            elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
            failed_prov = exc.provider if exc.provider in ("groq", "gemini") else "groq"
            gw.record_request_log(
                RequestLogEntry(
                    id=req_id,
                    timestamp=time.time(),
                    iso_time=now_iso,
                    prompt_preview=cache_query[:120],
                    model="unavailable",
                    provider=failed_prov,
                    primary_provider=failed_prov,
                    primary_failed=True,
                    primary_latency_ms=elapsed_ms,
                    prompt_tokens=SmartRouter.estimate_tokens(cache_query),
                    cache_status="MISS",
                    latency_ms=elapsed_ms,
                    cost_saved_usd=0.0,
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    risk_score=injection_scan.risk_score,
                    pii_redacted=redacted_placeholders,
                    failover=True,
                    complexity_tier="unavailable",
                )
            )
            return JSONResponse(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                content={
                    "error": {
                        "message": str(exc),
                        "type": "upstream_unavailable",
                        "code": "all_providers_unhealthy",
                    }
                },
                headers={
                    "X-Aegis-Cache": "MISS",
                    "X-Aegis-Model": "unavailable",
                    "X-Aegis-Latency-Ms": f"{elapsed_ms:.2f}",
                    "X-Aegis-Cost-Saved": "0.000000",
                    "X-Aegis-Failover": "true",
                },
            )

        total_latency_ms = round(
            max(route_result.latency_ms, (time.perf_counter() - t_start) * 1000.0), 2
        )
        cost_saved = gw.settings.estimate_cost_saved(
            model=route_result.model,
            prompt_tokens=route_result.prompt_tokens,
            completion_tokens=route_result.completion_tokens,
            cache_hit=False,
        )

        # Persist successful completion into SemanticCache (unless chaos simulation was active)
        if not bypass_cache:
            await gw.cache.store(
                prompt=cache_query,
                response_payload={
                    "content": route_result.content,
                    "usage": {
                        "prompt_tokens": route_result.prompt_tokens,
                        "completion_tokens": route_result.completion_tokens,
                        "total_tokens": route_result.prompt_tokens + route_result.completion_tokens,
                    },
                },
                model=route_result.model,
            )

        gw.record_request_log(
            RequestLogEntry(
                id=req_id,
                timestamp=time.time(),
                iso_time=now_iso,
                prompt_preview=cache_query[:120],
                model=route_result.model,
                provider=route_result.provider,
                primary_provider=route_result.primary_provider,
                primary_failed=route_result.primary_failed,
                primary_latency_ms=route_result.primary_latency_ms,
                prompt_tokens=route_result.prompt_tokens,
                cache_status="MISS",
                latency_ms=total_latency_ms,
                cost_saved_usd=cost_saved,
                status_code=status.HTTP_200_OK,
                risk_score=injection_scan.risk_score,
                pii_redacted=redacted_placeholders,
                failover=route_result.failover_triggered,
                complexity_tier=route_result.complexity.tier,
            )
        )

        response.headers["X-Aegis-Cache"] = "MISS"
        response.headers["X-Aegis-Model"] = route_result.model
        response.headers["X-Aegis-Latency-Ms"] = f"{total_latency_ms:.2f}"
        response.headers["X-Aegis-Cost-Saved"] = f"{cost_saved:.6f}"
        response.headers["X-Aegis-Failover"] = (
            "true" if route_result.failover_triggered else "false"
        )
        response.headers["X-Aegis-PII-Redacted"] = str(len(all_redacted_entities))
        response.headers["X-Aegis-Risk-Score"] = f"{injection_scan.risk_score:.4f}"

        return ChatCompletionResponse(
            id=req_id,
            model=route_result.model,
            choices=[
                ChatCompletionChoice(
                    index=0,
                    message=AssistantMessage(content=route_result.content),
                    finish_reason="stop",
                )
            ],
            usage=ChatCompletionUsage(
                prompt_tokens=route_result.prompt_tokens,
                completion_tokens=route_result.completion_tokens,
                total_tokens=route_result.prompt_tokens + route_result.completion_tokens,
            ),
            aegis=AegisGatewayMetadata(
                cache_status="MISS",
                routed_model=route_result.model,
                complexity_tier=route_result.complexity.tier,
                estimated_prompt_tokens=route_result.complexity.estimated_tokens,
                latency_ms=total_latency_ms,
                cost_saved_usd=cost_saved,
                pii_redacted_count=len(all_redacted_entities),
                pii_entities=redacted_placeholders,
                risk_score=injection_scan.risk_score,
                failover_triggered=route_result.failover_triggered,
                primary_provider=route_result.primary_provider,
            ),
        )

    @app_instance.get("/api/metrics", response_model=MetricsResponse)
    async def get_metrics(request: Request) -> MetricsResponse:
        """Return real-time gateway metrics, cost savings, cache hit rate, CB states & agent actions."""
        gw: GatewayState = request.app.state.gateway
        return MetricsResponse(
            total_requests=gw.total_requests,
            successful_requests=gw.successful_requests,
            blocked_attacks=gw.blocked_attacks,
            cache_hits=gw.cache.hits,
            cache_misses=gw.cache.misses,
            cache_hit_rate=gw.cache.hit_rate_pct,
            total_cost_saved_usd=round(gw.total_cost_saved_usd, 6),
            pii_redactions_total=gw.security.total_pii_redacted,
            failover_count=gw.router.failover_count,
            average_latency_ms=gw.average_latency_ms,
            circuit_breakers={
                name: cb.snapshot() for name, cb in gw.router.circuit_breakers.items()
            },
            chaos_state=gw.router.chaos_state,
            active_agent_policies=gw.agent.active_policies_snapshot(),
            time_series=list(gw.time_series),
            blocked_payloads=list(gw.security.blocked_events),
            autonomous_agent_actions=list(gw.autonomous_actions),
        )

    @app_instance.get("/api/agent/logs", response_model=AgentLogsResponse)
    async def get_agent_logs(request: Request) -> AgentLogsResponse:
        """Return live Autonomous SRE & Security Agent status, Incident Root-Cause Cards, and decision logs."""
        gw: GatewayState = request.app.state.gateway
        return gw.agent.get_logs_response()

    @app_instance.post("/api/agent/reset")
    async def reset_agent_state(
        request: Request,
        payload: Optional[AgentResetRequest] = Body(default=None),
    ) -> dict[str, Any]:
        """Reset autonomous agent thresholds, traffic weights, incident cards, and circuit breakers before a demo."""
        gw: GatewayState = request.app.state.gateway
        clear_telemetry = payload.clear_telemetry if payload is not None else False
        return await gw.agent.reset(clear_telemetry=clear_telemetry)

    @app_instance.post("/api/chaos/toggle")
    async def toggle_chaos(payload: ChaosToggleRequest, request: Request) -> dict[str, Any]:
        """Toggle simulated provider outages or >4000ms latency spikes from the UI."""
        gw: GatewayState = request.app.state.gateway
        effective_enabled = payload.enabled if payload.enabled is not None else payload.outage

        updated = gw.router.toggle_chaos(
            provider=payload.provider,
            enabled=effective_enabled,
            mode=payload.mode,
            latency_ms=payload.latency_ms,
            reset_cb=payload.reset_circuit_breaker,
        )

        gw.record_action(
            agent="ChaosEngine",
            action_type="chaos_toggled",
            severity="warning" if updated.enabled else "info",
            description=(
                f"Chaos simulation {'ENABLED' if updated.enabled else 'DISABLED'} for "
                f"'{updated.provider}' (mode={updated.mode}, latency_ms={updated.latency_ms:.0f})."
            ),
            metadata=updated.model_dump(),
        )

        return {
            "status": "ok",
            "updated_provider": updated.model_dump(),
            "chaos_state": {k: v.model_dump() for k, v in gw.router.chaos_state.items()},
            "circuit_breakers": {
                name: cb.snapshot() for name, cb in gw.router.circuit_breakers.items()
            },
        }

    return app_instance


app = create_app()
