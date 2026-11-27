"""AutonomousSREAgent: Closed-Loop Site-Reliability, Security & FinOps Control Plane.

Architectural Rationale:
------------------------
Traditional API gateways rely on static thresholds that require human operators on pager
duty to diagnose upstream brownouts, coordinated jailbreak waves, or token-spend spikes.
`AutonomousSREAgent` runs an asynchronous 5-second feedback control loop inside FastAPI's
`lifespan`, inspecting a sliding window of the last 50 telemetry events to enact three
deterministic self-protecting policies:

1. Trigger A — Upstream Degradation (Error Rate > 30% OR p95 Latency > 2500ms):
   Per-request circuit breakers only trip after 3 consecutive errors or >4000ms stalls,
   meaning intermittent 35% HTTP 5xx brownouts or 2800ms gray-failure tail latency can
   silently degrade UX without tripping consecutive-failure counters. When the rolling
   window shows >30% error rate or nearest-rank p95 > 2500ms, the agent drains the
   degraded provider (`weight = 0.0`), shifts 100% of traffic (`weight = 1.0`) to the
   healthy peer provider, and emits a structured Incident Root-Cause Card.

2. Trigger B — Adversarial Spike (>= 3 Prompt Injection Attempts in 60s):
   Coordinated red-team or automated jailbreak campaigns typically probe boundary rules
   rapidly before crafting a bypass just below the standard 0.75 risk floor. Detecting
   >= 3 adversarial attempts within a 60-second sliding window automatically transitions
   `SecurityGuard` into "High Alert Mode" (`threshold: 0.75 -> 0.55`), blocking moderate
   reconnaissance probes (such as system-prompt boundary queries scoring ~0.60).

3. Trigger C — Cost Anomaly (>= 3x Jump in Average Prompt Token Length):
   Sudden RAG context bloat or verbose agentic loops can triple average input token size,
   causing linear spikes in inference spend. When rolling prompt token averages jump >= 3x
   over baseline, the agent relaxes `SemanticCache` similarity from `0.92` to `0.89`
   (still protected by `has_polarity_conflict` negation/antonym checks), capturing broader
   paraphrase clusters and summarizing projected USD savings.
"""

from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime, timezone
import logging
import math
import time
from typing import TYPE_CHECKING, Any, Optional

from app.models import (
    ActiveAgentPolicies,
    AgentDecisionLog,
    AgentLogsResponse,
    IncidentRootCauseCard,
    RequestLogEntry,
)

if TYPE_CHECKING:
    from app.main import GatewayState

logger = logging.getLogger("aegisroute.agent")


class AutonomousSREAgent:
    """Async background SRE, Security & FinOps agent running inside FastAPI lifespan."""

    def __init__(self, gateway: "GatewayState") -> None:
        self.gateway = gateway
        self.settings = gateway.settings

        self._task: Optional[asyncio.Task[None]] = None
        self._stop_event = asyncio.Event()
        self.running: bool = False

        self.inspection_cycles: int = 0
        self.last_inspected_at: Optional[str] = None
        self.reset_watermark_ts: float = 0.0

        # Active dynamic state tracked across evaluation cycles
        self.degraded_providers: set[str] = set()
        self.baseline_prompt_tokens: Optional[float] = None

        self.logs: deque[AgentDecisionLog] = deque(maxlen=200)
        self.incident_cards: deque[IncidentRootCauseCard] = deque(maxlen=100)

    async def start(self) -> None:
        """Launch the 5-second async control loop when FastAPI starts up."""
        if not self.settings.AGENT_ENABLED or self.running:
            return
        self._stop_event.clear()
        self.running = True
        self._task = asyncio.create_task(self._run_loop(), name="aegisroute-sre-agent")
        logger.info(
            "AutonomousSREAgent started (interval=%.2fs, window=%d events).",
            self.settings.AGENT_POLL_INTERVAL_SECONDS,
            self.settings.AGENT_TELEMETRY_WINDOW,
        )

    async def stop(self) -> None:
        """Gracefully cancel and await the background loop during FastAPI shutdown."""
        self.running = False
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        logger.info("AutonomousSREAgent stopped cleanly.")

    async def _run_loop(self) -> None:
        """Continuous background loop inspecting telemetry every 5 seconds."""
        interval = self.settings.AGENT_POLL_INTERVAL_SECONDS
        try:
            while not self._stop_event.is_set():
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
                    break
                except asyncio.TimeoutError:
                    pass

                try:
                    await self.evaluate_once()
                except Exception as exc:
                    logger.exception("AutonomousSREAgent cycle error: %s", exc)
        except asyncio.CancelledError:
            raise

    @staticmethod
    def _nearest_rank_p95(values: list[float]) -> float:
        """Compute standard nearest-rank 95th percentile latency in milliseconds."""
        if not values:
            return 0.0
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
        return round(ordered[idx], 2)

    async def evaluate_once(self) -> list[AgentDecisionLog]:
        """Inspect the last 50 post-reset telemetry events and evaluate Triggers A, B & C."""
        now_ts = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        self.inspection_cycles += 1
        self.last_inspected_at = now_iso

        window_limit = self.settings.AGENT_TELEMETRY_WINDOW
        raw_recent = list(self.gateway.time_series)[-window_limit:]
        events = [e for e in raw_recent if e.timestamp >= self.reset_watermark_ts]

        emitted: list[AgentDecisionLog] = []

        # Trigger A: Upstream Degradation (Error rate > 30% or p95 latency > 2500ms)
        emitted.extend(self._check_upstream_degradation(events, now_ts, now_iso))

        # Trigger B: Adversarial Spike (>= 3 prompt injection attempts within 60s)
        trig_b = self._check_adversarial_spike(events, now_ts, now_iso)
        if trig_b is not None:
            emitted.append(trig_b)

        # Trigger C: Cost Anomaly (Average prompt token length jumps >= 3x)
        trig_c = self._check_cost_anomaly(events, now_ts, now_iso)
        if trig_c is not None:
            emitted.append(trig_c)

        return emitted

    def _check_upstream_degradation(
        self,
        events: list[RequestLogEntry],
        now_ts: float,
        now_iso: str,
    ) -> list[AgentDecisionLog]:
        """Trigger A: Detect provider error rate > 30% or p95 > 2500ms & shift 100% traffic."""
        decisions: list[AgentDecisionLog] = []

        # Collect upstream attempt outcomes per primary provider (skip cache HITs & firewall BLOCKs)
        provider_Samples: dict[str, list[tuple[bool, float]]] = {"groq": [], "gemini": []}
        for ev in events:
            if ev.cache_status in ("HIT", "BLOCKED"):
                continue
            target_prov = (ev.primary_provider or ev.provider or "").lower().strip()
            if target_prov not in provider_Samples:
                continue
            failed = bool(ev.primary_failed or ev.status_code >= 500)
            lat_ms = (
                ev.primary_latency_ms
                if ev.primary_latency_ms is not None
                else ev.latency_ms
            )
            provider_Samples[target_prov].append((failed, float(lat_ms)))

        for prov in ("groq", "gemini"):
            if prov in self.degraded_providers:
                continue

            samples = provider_Samples[prov]
            n = len(samples)
            if n == 0:
                continue

            errors = sum(1 for is_err, _ in samples if is_err)
            error_rate = errors / n
            latencies = [lat for _, lat in samples]
            p95_ms = self._nearest_rank_p95(latencies)

            breach_error = n >= 2 and error_rate > self.settings.AGENT_ERROR_RATE_THRESHOLD
            breach_latency = p95_ms > self.settings.AGENT_P95_LATENCY_THRESHOLD_MS

            if not (breach_error or breach_latency):
                continue

            # Avoid draining the last healthy provider if peer was already marked degraded
            peer = "gemini" if prov == "groq" else "groq"
            if peer in self.degraded_providers:
                self.degraded_providers.discard(peer)

            backup_prov, updated_weights = self.gateway.router.shift_traffic_to_backup(prov)
            self.degraded_providers.add(prov)

            reasons: list[str] = []
            if breach_error:
                reasons.append(
                    f"error rate {error_rate * 100.0:.1f}% exceeded {self.settings.AGENT_ERROR_RATE_THRESHOLD * 100.0:.0f}% SLO ({errors}/{n} failed)"
                )
            if breach_latency:
                reasons.append(
                    f"p95 latency {p95_ms:.0f}ms exceeded {self.settings.AGENT_P95_LATENCY_THRESHOLD_MS:.0f}ms SLO"
                )
            anomaly_text = " and ".join(reasons)

            card = IncidentRootCauseCard(
                timestamp=now_ts,
                iso_time=now_iso,
                severity="critical",
                degraded_provider=prov,
                backup_provider=backup_prov,
                observed_error_rate_pct=round(error_rate * 100.0, 2),
                observed_p95_latency_ms=p95_ms,
                sample_size=n,
                anomaly_summary=f"Upstream degradation detected on '{prov}': {anomaly_text}.",
                root_cause_analysis=(
                    f"Rolling inspection of the last {len(events)} gateway telemetry events showed "
                    f"sustained upstream instability on '{prov}' (error_rate={error_rate * 100.0:.1f}%, "
                    f"p95={p95_ms:.0f}ms across {n} upstream dispatches). Draining '{prov}' prevents "
                    f"retry amplification and tail-latency queuing."
                ),
                action_taken=(
                    f"Shifted traffic weight 100% to healthy backup provider '{backup_prov}' "
                    f"(weights: {prov}=0%, {backup_prov}=100%)."
                ),
                traffic_weights=updated_weights,
            )
            self.incident_cards.appendleft(card)

            decision = AgentDecisionLog(
                timestamp=now_ts,
                iso_time=now_iso,
                trigger="TRIGGER_A_UPSTREAM_DEGRADATION",
                title=f"Upstream Degradation on '{prov}' — 100% Traffic Shifted to '{backup_prov}'",
                severity="critical",
                summary=card.anomaly_summary,
                action_taken=card.action_taken,
                metrics_snapshot={
                    "degraded_provider": prov,
                    "backup_provider": backup_prov,
                    "error_rate_pct": card.observed_error_rate_pct,
                    "p95_latency_ms": p95_ms,
                    "sample_size": n,
                    "traffic_weights": updated_weights,
                },
                incident_card=card,
            )
            self.logs.appendleft(decision)
            decisions.append(decision)

            self.gateway.record_action(
                agent="SREAgent",
                action_type="trigger_a_traffic_shift",
                severity="critical",
                description=f"{card.anomaly_summary} {card.action_taken}",
                metadata=card.model_dump(),
            )
            logger.warning("Trigger A fired: %s | %s", card.anomaly_summary, card.action_taken)

        return decisions

    def _check_adversarial_spike(
        self,
        events: list[RequestLogEntry],
        now_ts: float,
        now_iso: str,
    ) -> Optional[AgentDecisionLog]:
        """Trigger B: If >= 3 prompt injection attempts occur in 60s, tighten threshold 0.75 -> 0.55."""
        if self.gateway.security.high_alert_mode:
            return None

        window_floor = max(
            self.reset_watermark_ts,
            now_ts - self.settings.AGENT_ADVERSARIAL_WINDOW_SECONDS,
        )

        sec_attempts = sum(
            1 for ts in self.gateway.security.injection_attempt_timestamps if ts >= window_floor
        )
        telemetry_attempts = sum(
            1
            for ev in events
            if ev.timestamp >= window_floor
            and (
                ev.cache_status == "BLOCKED"
                or ev.status_code == 403
                or ev.risk_score >= self.settings.AGENT_HIGH_ALERT_RISK_THRESHOLD
            )
        )
        spike_count = max(sec_attempts, telemetry_attempts)

        if spike_count < self.settings.AGENT_ADVERSARIAL_SPIKE_COUNT:
            return None

        prev_threshold = self.gateway.security.active_risk_threshold
        new_threshold = self.settings.AGENT_HIGH_ALERT_RISK_THRESHOLD
        self.gateway.security.set_risk_threshold(new_threshold, high_alert=True)

        summary = (
            f"Detected {spike_count} prompt injection attempts within "
            f"{self.settings.AGENT_ADVERSARIAL_WINDOW_SECONDS:.0f}s "
            f"(threshold >= {self.settings.AGENT_ADVERSARIAL_SPIKE_COUNT})."
        )
        action_taken = (
            f"Activated High Alert Mode: tightened SecurityGuard risk threshold from "
            f"{prev_threshold:.2f} to {new_threshold:.2f} to block low-signal reconnaissance probes."
        )

        decision = AgentDecisionLog(
            timestamp=now_ts,
            iso_time=now_iso,
            trigger="TRIGGER_B_ADVERSARIAL_SPIKE",
            title="High Alert Mode Activated — Security Risk Threshold Tightened (0.75 -> 0.55)",
            severity="critical",
            summary=summary,
            action_taken=action_taken,
            metrics_snapshot={
                "injection_attempts_60s": spike_count,
                "window_seconds": self.settings.AGENT_ADVERSARIAL_WINDOW_SECONDS,
                "previous_risk_threshold": prev_threshold,
                "new_risk_threshold": new_threshold,
                "high_alert_mode": True,
            },
        )
        self.logs.appendleft(decision)
        self.gateway.record_action(
            agent="SREAgent",
            action_type="trigger_b_high_alert_mode",
            severity="critical",
            description=f"{summary} {action_taken}",
            metadata=decision.metrics_snapshot,
        )
        logger.warning("Trigger B fired: %s | %s", summary, action_taken)
        return decision

    def _check_cost_anomaly(
        self,
        events: list[RequestLogEntry],
        now_ts: float,
        now_iso: str,
    ) -> Optional[AgentDecisionLog]:
        """Trigger C: If average prompt token length jumps >= 3x, lower cache threshold to 0.89."""
        if self.gateway.cache.aggressive_caching_mode:
            return None

        valid_tokens = [
            ev.prompt_tokens
            for ev in events
            if ev.cache_status != "BLOCKED" and ev.prompt_tokens > 0
        ]
        if len(valid_tokens) < 3:
            return None

        # Lock baseline from early normal-sized requests if not yet established
        if self.baseline_prompt_tokens is None:
            early_cohort = valid_tokens[: max(2, len(valid_tokens) // 2)]
            early_avg = sum(early_cohort) / len(early_cohort)
            if early_avg < self.settings.SIMPLE_PROMPT_MAX_TOKENS:
                self.baseline_prompt_tokens = round(early_avg, 2)

        # Determine effective baseline (locked baseline or first-half cohort of current window)
        split_idx = max(1, len(valid_tokens) // 2)
        first_half_avg = sum(valid_tokens[:split_idx]) / split_idx
        recent_half_avg = sum(valid_tokens[split_idx:]) / max(1, len(valid_tokens) - split_idx)
        overall_avg = sum(valid_tokens) / len(valid_tokens)

        effective_baseline = (
            self.baseline_prompt_tokens
            if self.baseline_prompt_tokens is not None
            else first_half_avg
        )
        if effective_baseline <= 0:
            return None

        observed_avg = max(recent_half_avg, overall_avg)
        jump_ratio = observed_avg / effective_baseline

        if jump_ratio < self.settings.AGENT_TOKEN_SPIKE_MULTIPLIER:
            return None

        prev_cache_threshold = self.gateway.cache.active_similarity_threshold
        new_cache_threshold = self.settings.AGENT_AGGRESSIVE_CACHE_THRESHOLD
        self.gateway.cache.set_similarity_threshold(new_cache_threshold, aggressive=True)

        # Estimate FinOps savings impact per 1,000 requests at frontier rates
        # Relaxing cosine similarity from 0.92 -> 0.89 typically unlocks ~25-30% additional paraphrase hits
        incremental_hit_gain = 0.28
        projected_saved_per_1k_usd = round(
            ((observed_avg * 1000.0) / 1_000_000.0)
            * self.settings.BASELINE_INPUT_COST_PER_1M
            * incremental_hit_gain,
            4,
        )

        summary = (
            f"Cost anomaly detected: average prompt length jumped {jump_ratio:.2f}x "
            f"(from {effective_baseline:.1f} baseline tokens to {observed_avg:.1f} avg tokens)."
        )
        action_taken = (
            f"Enabled Aggressive Semantic Caching (similarity threshold lowered from "
            f"{prev_cache_threshold:.2f} to {new_cache_threshold:.2f}); projected to save "
            f"~${projected_saved_per_1k_usd:.4f} per 1,000 high-token requests (~28% broader paraphrase hit capture)."
        )

        decision = AgentDecisionLog(
            timestamp=now_ts,
            iso_time=now_iso,
            trigger="TRIGGER_C_COST_ANOMALY",
            title="Aggressive Semantic Caching Enabled — Prompt Token Jump >= 3x (Threshold 0.92 -> 0.89)",
            severity="warning",
            summary=summary,
            action_taken=action_taken,
            metrics_snapshot={
                "baseline_prompt_tokens": round(effective_baseline, 2),
                "observed_avg_prompt_tokens": round(observed_avg, 2),
                "token_jump_multiplier": round(jump_ratio, 2),
                "previous_cache_threshold": prev_cache_threshold,
                "new_cache_threshold": new_cache_threshold,
                "projected_savings_per_1k_requests_usd": projected_saved_per_1k_usd,
            },
        )
        self.logs.appendleft(decision)
        self.gateway.record_action(
            agent="SREAgent",
            action_type="trigger_c_aggressive_caching",
            severity="warning",
            description=f"{summary} {action_taken}",
            metadata=decision.metrics_snapshot,
        )
        logger.warning("Trigger C fired: %s | %s", summary, action_taken)
        return decision

    def active_policies_snapshot(self) -> ActiveAgentPolicies:
        """Build serializable snapshot of all live SRE & Security policies."""
        return ActiveAgentPolicies(
            traffic_weights=dict(self.gateway.router.traffic_weights),
            degraded_providers=sorted(self.degraded_providers),
            high_alert_mode=self.gateway.security.high_alert_mode,
            injection_risk_threshold=self.gateway.security.active_risk_threshold,
            aggressive_caching_mode=self.gateway.cache.aggressive_caching_mode,
            cache_similarity_threshold=self.gateway.cache.active_similarity_threshold,
            baseline_prompt_tokens=self.baseline_prompt_tokens,
        )

    def get_logs_response(self) -> AgentLogsResponse:
        """Return full payload for GET /api/agent/logs."""
        return AgentLogsResponse(
            agent_running=self.running,
            poll_interval_seconds=self.settings.AGENT_POLL_INTERVAL_SECONDS,
            telemetry_window_size=self.settings.AGENT_TELEMETRY_WINDOW,
            inspection_cycles=self.inspection_cycles,
            last_inspected_at=self.last_inspected_at,
            active_policies=self.active_policies_snapshot(),
            incident_cards=list(self.incident_cards),
            logs=list(self.logs),
        )

    async def reset(self, clear_telemetry: bool = False) -> dict[str, Any]:
        """Reset all autonomous thresholds, traffic weights, circuit breakers, and incident logs."""
        self.reset_watermark_ts = time.time()
        self.degraded_providers.clear()
        self.baseline_prompt_tokens = None
        self.logs.clear()
        self.incident_cards.clear()

        self.gateway.security.reset_policy()
        self.gateway.tool_firewall.reset_runtime_rules()
        self.gateway.cache.reset_policy()
        self.gateway.router.reset_policy()
        self.gateway.forecaster.reset()
        self.gateway.runbooks.reset()

        if clear_telemetry:
            self.gateway.time_series.clear()
            self.gateway.autonomous_actions.clear()
            self.gateway.security.blocked_events.clear()
            self.gateway.tenants.reset()
            await self.gateway.cache.clear()

        now_iso = datetime.now(timezone.utc).isoformat()
        self.gateway.record_action(
            agent="SREAgent",
            action_type="agent_state_reset",
            severity="info",
            description=(
                "Autonomous SRE & Security Agent reset to baseline policies "
                "(risk_threshold=0.75, cache_threshold=0.92, traffic_weights=100%/100%)."
            ),
            metadata={"reset_at": now_iso, "clear_telemetry": clear_telemetry},
        )

        return {
            "status": "reset",
            "reset_at": now_iso,
            "active_policies": self.active_policies_snapshot().model_dump(),
            "circuit_breakers": {
                name: cb.snapshot() for name, cb in self.gateway.router.circuit_breakers.items()
            },
        }
