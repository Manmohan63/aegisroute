"""Multi-Tenant MSP Isolation, Quota Governance & SLA Tracking (`X-Tenant-ID`).

Architectural Rationale:
------------------------
Enterprise AI Managed Service Providers (MSPs) serve heterogeneous regulated clients
through shared gateway infrastructure while guaranteeing strict logical isolation:
1. Pre-Seeded Enterprise Profiles:
   - `finbank-prod`: Tier-1 banking workload requiring strict `500ms` latency SLAs,
     full model access (`Groq 8B`, `Gemini 2.5 Flash/Pro`), `250,000` token quota,
     and `$500/mo` budget ceiling.
   - `medcore-eu`: European clinical documentation workload with `1200ms` latency SLA,
     `150,000` token quota, and `$300/mo` budget ceiling.
   - `retailflow-in`: High-concurrency e-commerce support assistant with `2000ms` SLA,
     cost-governed model allowlist (`groq/llama-3.1-8b-instant`, `gemini/gemini-2.5-flash`
     only — blocking expensive `pro` tier), `80,000` token quota, and `$100/mo` budget cap.
2. Noisy-Neighbor & Cache Isolation:
   Each tenant maintains isolated sliding-window rate counters, token/spend ledgers,
   and tenant-namespaced semantic vector cache keys so one client's cached completions
   or traffic spikes never leak into or starve another tenant.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import time
from typing import Any, Optional

from fastapi import HTTPException, status


@dataclass
class TenantTelemetryPoint:
    """Single per-tenant request sample used for SLA accounting & capacity forecasting."""

    timestamp: float
    tokens: int
    cumulative_tokens: int
    spend_usd: float
    latency_ms: float
    status_code: int
    model: str
    prompt_cluster: str


@dataclass
class TenantConfig:
    """Enterprise MSP tenant contract, quotas, SLA targets, and active runbook state."""

    tenant_id: str
    display_name: str
    tier: str
    token_quota: int
    sla_latency_ms: float
    allowed_models: list[str]
    monthly_budget_usd: float
    rate_limit_rpm: int = 120

    # Live runtime usage ledger
    tokens_used: int = 0
    monthly_spend_usd: float = 0.0
    total_requests: int = 0
    sla_breaches: int = 0
    rate_limit_429s: int = 0

    # Autonomous Runbook Remediation State
    throttled: bool = False
    effective_rate_limit_rpm: Optional[int] = None
    backup_route_provisioned: bool = False
    preferred_backup_model: Optional[str] = None
    cache_ttl_seconds_override: Optional[int] = None
    aggressive_cache_enabled: bool = False

    # Sliding telemetry buffers
    request_timestamps: deque[float] = field(default_factory=lambda: deque(maxlen=600))
    telemetry: deque[TenantTelemetryPoint] = field(default_factory=lambda: deque(maxlen=300))

    @property
    def remaining_tokens(self) -> int:
        return max(0, self.token_quota - self.tokens_used)

    @property
    def quota_utilization_pct(self) -> float:
        if self.token_quota <= 0:
            return 100.0
        return round((self.tokens_used / self.token_quota) * 100.0, 2)

    @property
    def budget_utilization_pct(self) -> float:
        if self.monthly_budget_usd <= 0:
            return 100.0
        return round((self.monthly_spend_usd / self.monthly_budget_usd) * 100.0, 2)

    @property
    def sla_compliance_pct(self) -> float:
        ok_reqs = max(0, self.total_requests - self.rate_limit_429s)
        if ok_reqs == 0:
            return 100.0
        compliant = max(0, ok_reqs - self.sla_breaches)
        return round((compliant / ok_reqs) * 100.0, 2)

    def current_rpm(self, now: Optional[float] = None) -> int:
        ts_now = now if now is not None else time.time()
        cutoff = ts_now - 60.0
        while self.request_timestamps and self.request_timestamps[0] < cutoff:
            self.request_timestamps.popleft()
        return len(self.request_timestamps)

    def live_rps(self, now: Optional[float] = None) -> float:
        ts_now = now if now is not None else time.time()
        recent_10s = sum(1 for ts in self.request_timestamps if ts >= ts_now - 10.0)
        if recent_10s > 0:
            return round(recent_10s / 10.0, 2)
        return round(self.current_rpm(now=ts_now) / 60.0, 2)

    def p95_latency_ms(self) -> float:
        lats = sorted(pt.latency_ms for pt in list(self.telemetry)[-50:])
        if not lats:
            return 0.0
        idx = min(len(lats) - 1, max(0, int((0.95 * len(lats)) + 0.9999) - 1))
        return round(lats[idx], 2)

    def to_dict(self, forecast: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        active_rpm_cap = (
            self.effective_rate_limit_rpm
            if self.effective_rate_limit_rpm is not None
            else self.rate_limit_rpm
        )
        return {
            "tenant_id": self.tenant_id,
            "display_name": self.display_name,
            "tier": self.tier,
            "sla_latency_ms": self.sla_latency_ms,
            "p95_latency_ms": self.p95_latency_ms(),
            "sla_compliance_pct": self.sla_compliance_pct,
            "sla_breaches": self.sla_breaches,
            "token_quota": self.token_quota,
            "tokens_used": self.tokens_used,
            "remaining_tokens": self.remaining_tokens,
            "quota_utilization_pct": self.quota_utilization_pct,
            "monthly_budget_usd": self.monthly_budget_usd,
            "monthly_spend_usd": round(self.monthly_spend_usd, 6),
            "budget_utilization_pct": self.budget_utilization_pct,
            "allowed_models": list(self.allowed_models),
            "rate_limit_rpm": active_rpm_cap,
            "current_rpm": self.current_rpm(),
            "live_rps": self.live_rps(),
            "total_requests": self.total_requests,
            "rate_limit_429s": self.rate_limit_429s,
            "remediations": {
                "throttled": self.throttled,
                "backup_route_provisioned": self.backup_route_provisioned,
                "preferred_backup_model": self.preferred_backup_model,
                "cache_ttl_seconds_override": self.cache_ttl_seconds_override,
                "aggressive_cache_enabled": self.aggressive_cache_enabled,
            },
            "capacity_forecast": forecast,
        }


class TenantQuotaError(Exception):
    """Domain exception raised when a tenant breaches rate limit, token quota, or budget."""

    def __init__(
        self,
        tenant_id: str,
        status_code: int,
        code: str,
        message: str,
    ) -> None:
        super().__init__(message)
        self.tenant_id = tenant_id
        self.status_code = status_code
        self.code = code
        self.message = message


class TenantManager:
    """Registry and enforcement engine for multi-tenant MSP governance."""

    ALL_MODELS = [
        "groq/llama-3.1-8b-instant",
        "gemini/gemini-2.5-flash",
        "gemini/gemini-2.5-pro",
    ]

    # Model unit pricing (USD per 1M tokens) for tenant spend accounting
    _MODEL_RATES_PER_1M: dict[str, tuple[float, float]] = {
        "groq/llama-3.1-8b-instant": (0.05, 0.08),
        "gemini/gemini-2.5-flash": (0.15, 0.60),
        "gemini/gemini-2.5-pro": (1.25, 5.00),
    }

    def __init__(self) -> None:
        self.tenants: dict[str, TenantConfig] = {}
        self.seed_default_tenants()

    def seed_default_tenants(self) -> None:
        """Pre-seed the 3 enterprise MSP client profiles."""
        self.tenants = {
            "finbank-prod": TenantConfig(
                tenant_id="finbank-prod",
                display_name="FinBank Global Core Banking (Prod)",
                tier="enterprise-platinum",
                token_quota=12_000,
                sla_latency_ms=500.0,
                allowed_models=list(self.ALL_MODELS),
                monthly_budget_usd=500.0,
                rate_limit_rpm=120,
            ),
            "medcore-eu": TenantConfig(
                tenant_id="medcore-eu",
                display_name="MedCore Clinical Diagnostics EU",
                tier="enterprise-hipaa-gdpr",
                token_quota=15_000,
                sla_latency_ms=1200.0,
                allowed_models=list(self.ALL_MODELS),
                monthly_budget_usd=300.0,
                rate_limit_rpm=90,
            ),
            "retailflow-in": TenantConfig(
                tenant_id="retailflow-in",
                display_name="RetailFlow Commerce Assistant (IN)",
                tier="growth-managed",
                token_quota=10_000,
                sla_latency_ms=2000.0,
                allowed_models=[
                    "groq/llama-3.1-8b-instant",
                    "gemini/gemini-2.5-flash",
                ],
                monthly_budget_usd=100.0,
                rate_limit_rpm=60,
            ),
        }

    def register_or_update_tenant(self, config: TenantConfig) -> TenantConfig:
        """Register a custom MSP tenant or update an existing tenant profile."""
        self.tenants[config.tenant_id] = config
        return config

    def get_tenant(self, tenant_id: Optional[str]) -> Optional[TenantConfig]:
        """Resolve an `X-Tenant-ID` header value to a managed `TenantConfig`."""
        if not tenant_id:
            return None
        key = tenant_id.strip().lower()
        if not key:
            return None
        if key not in self.tenants:
            raise TenantQuotaError(
                tenant_id=key,
                status_code=status.HTTP_404_NOT_FOUND,
                code="unknown_tenant",
                message=(
                    f"Unknown X-Tenant-ID '{key}'. Managed MSP tenants: "
                    f"{sorted(self.tenants.keys())}."
                ),
            )
        return self.tenants[key]

    @staticmethod
    def _extract_prompt_cluster(prompt: str) -> str:
        """Derive a concise 4-word topic signature for root-cause correlation."""
        words = [w.lower() for w in prompt.split() if len(w) > 2][:4]
        return " ".join(words) if words else "general-inference"

    def compute_request_spend_usd(
        self,
        model: str,
        prompt_tokens: int,
        completion_tokens: int,
        cache_hit: bool = False,
    ) -> float:
        """Calculate actual billable inference spend for a tenant request."""
        if cache_hit:
            return 0.0
        in_rate, out_rate = self._MODEL_RATES_PER_1M.get(
            model, (0.15, 0.60)
        )
        spend = (prompt_tokens / 1_000_000.0) * in_rate + (
            completion_tokens / 1_000_000.0
        ) * out_rate
        return round(spend, 8)

    def authorize_request(
        self,
        tenant: TenantConfig,
        requested_model: str,
        estimated_prompt_tokens: int,
        now: Optional[float] = None,
    ) -> None:
        """Enforce tenant rate limits, token quotas, monthly budget caps, and model allowlists."""
        from app.provenance import assert_not_tainted

        assert_not_tainted(
            (tenant.tenant_id, requested_model),
            context="TenantManager.authorize_request",
        )
        ts_now = now if now is not None else time.time()

        # 1. Explicit model allowlist check when caller pins a provider/model (e.g. gemini/gemini-2.5-pro)
        req_clean = (requested_model or "").strip().lower()
        if req_clean.startswith(("groq/", "gemini/")):
            allowed_lower = {m.lower() for m in tenant.allowed_models}
            if req_clean not in allowed_lower:
                raise TenantQuotaError(
                    tenant_id=tenant.tenant_id,
                    status_code=status.HTTP_403_FORBIDDEN,
                    code="model_not_allowed_for_tenant",
                    message=(
                        f"Model '{requested_model}' is not permitted for tenant "
                        f"'{tenant.tenant_id}'. Allowed models: {tenant.allowed_models}."
                    ),
                )

        # 2. Sliding 60-second RPM rate-limit check
        rpm_limit = (
            tenant.effective_rate_limit_rpm
            if tenant.effective_rate_limit_rpm is not None
            else tenant.rate_limit_rpm
        )
        if tenant.current_rpm(now=ts_now) >= rpm_limit:
            tenant.total_requests += 1
            tenant.rate_limit_429s += 1
            raise TenantQuotaError(
                tenant_id=tenant.tenant_id,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="tenant_rate_limit_exceeded",
                message=(
                    f"Tenant '{tenant.tenant_id}' exceeded rate limit of {rpm_limit} RPM."
                ),
            )

        # 3. Token quota ceiling check
        if tenant.tokens_used >= tenant.token_quota or (
            tenant.tokens_used + max(1, estimated_prompt_tokens) > tenant.token_quota
        ):
            tenant.total_requests += 1
            tenant.rate_limit_429s += 1
            raise TenantQuotaError(
                tenant_id=tenant.tenant_id,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="tenant_token_quota_exceeded",
                message=(
                    f"Tenant '{tenant.tenant_id}' exhausted token quota "
                    f"({tenant.tokens_used}/{tenant.token_quota} tokens used; "
                    f"request requires ~{estimated_prompt_tokens} prompt tokens)."
                ),
            )

        # 4. Monthly USD budget cap check
        if tenant.monthly_spend_usd >= tenant.monthly_budget_usd:
            tenant.total_requests += 1
            tenant.rate_limit_429s += 1
            raise TenantQuotaError(
                tenant_id=tenant.tenant_id,
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                code="tenant_monthly_budget_exceeded",
                message=(
                    f"Tenant '{tenant.tenant_id}' reached monthly budget cap "
                    f"(${tenant.monthly_spend_usd:.4f} / ${tenant.monthly_budget_usd:.2f})."
                ),
            )

    def select_allowed_model(self, tenant: TenantConfig, candidate_model: str) -> str:
        """Ensure SmartRouter's chosen model respects the tenant's allowlist & backup route."""
        if tenant.backup_route_provisioned and tenant.preferred_backup_model:
            if tenant.preferred_backup_model in tenant.allowed_models:
                return tenant.preferred_backup_model

        if candidate_model in tenant.allowed_models:
            return candidate_model

        # Downgrade to fastest/highest-capability allowed model for this tenant
        if "gemini/gemini-2.5-flash" in tenant.allowed_models:
            return "gemini/gemini-2.5-flash"
        return tenant.allowed_models[0]

    def record_usage(
        self,
        tenant: TenantConfig,
        prompt_tokens: int,
        completion_tokens: int,
        latency_ms: float,
        model: str,
        prompt_preview: str,
        status_code: int = 200,
        cache_hit: bool = False,
        timestamp: Optional[float] = None,
    ) -> tuple[bool, TenantTelemetryPoint]:
        """Update tenant token/spend ledgers, check SLA target, and append telemetry."""
        ts = timestamp if timestamp is not None else time.time()
        total_tok = max(0, prompt_tokens + completion_tokens)
        spend = self.compute_request_spend_usd(
            model=model,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            cache_hit=cache_hit,
        )

        tenant.total_requests += 1
        tenant.request_timestamps.append(ts)
        if not cache_hit:
            tenant.tokens_used += total_tok
        tenant.monthly_spend_usd = round(tenant.monthly_spend_usd + spend, 8)

        sla_breached = status_code < 400 and latency_ms > tenant.sla_latency_ms
        if sla_breached:
            tenant.sla_breaches += 1

        point = TenantTelemetryPoint(
            timestamp=ts,
            tokens=0 if cache_hit else total_tok,
            cumulative_tokens=tenant.tokens_used,
            spend_usd=spend,
            latency_ms=latency_ms,
            status_code=status_code,
            model=model,
            prompt_cluster=self._extract_prompt_cluster(prompt_preview),
        )
        tenant.telemetry.append(point)
        return sla_breached, point

    def reset(self) -> None:
        """Reset all MSP tenants back to clean pre-seeded state."""
        self.seed_default_tenants()


def quota_error_to_http_exception(err: TenantQuotaError) -> HTTPException:
    """Convert a domain `TenantQuotaError` into a structured FastAPI `HTTPException`."""
    return HTTPException(
        status_code=err.status_code,
        detail={
            "error": {
                "message": err.message,
                "type": "msp_tenant_policy_violation",
                "code": err.code,
                "tenant_id": err.tenant_id,
            }
        },
    )
