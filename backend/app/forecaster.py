"""Predictive Capacity & Cost-Crunch Forecaster (OLS Regression + Holt Smoothing).

Architectural Rationale:
------------------------
Reactive 429 errors violate enterprise MSP SLAs because downstream client workflows
fail only *after* a token quota, RPM ceiling, or monthly budget cap is exhausted.
`CapacityForecaster` predicts exhaustion up to **60 minutes ahead** by combining two
complementary time-series estimators over each tenant's sliding telemetry window:

1. Sliding-Window Ordinary Least Squares (OLS) Linear Regression:
   Fits cumulative token consumption $y(t) = \beta_0 + \beta_1 t$ over the recent
   telemetry window to estimate sustained linear burn velocity ($\beta_1$ tokens/sec)
   and goodness-of-fit ($R^2$).

2. Holt's Double Exponential Smoothing ($\alpha = 0.60, \beta = 0.30$):
   Tracks both exponentially weighted level $L_k$ and trend acceleration $T_k$ across
   inter-arrival burn rates so sudden multi-agent loops or traffic surges are detected
   immediately before OLS averages fully catch up.

Blending `0.55 * Holt_EWMA + 0.45 * OLS` yields a noise-resistant yet responsive
`predicted_breach_in_minutes`. Whenever exhaustion of token quota, RPM rate limit, or
monthly USD budget is projected within `<= 60.0` minutes, a `CAPACITY_CRUNCH_WARNING`
is emitted so `RunbookExecutor` can remediate proactively.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import time
from typing import Any, Literal, Optional
import uuid

from app.tenants import TenantConfig


BreachResource = Literal["token_quota", "rate_limit_rpm", "monthly_budget"]


@dataclass
class CapacityForecast:
    """Per-tenant 60-minute predictive telemetry forecast."""

    tenant_id: str
    sample_count: int
    status: Literal["HEALTHY", "CAPACITY_CRUNCH_WARNING", "EXHAUSTED"]
    ols_tokens_per_min: float
    ewma_tokens_per_min: float
    blended_tokens_per_min: float
    regression_r2: float
    predicted_quota_breach_minutes: Optional[float]
    predicted_budget_breach_minutes: Optional[float]
    predicted_rpm_breach_minutes: Optional[float]
    primary_risk_resource: Optional[BreachResource]
    warning_active: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CapacityCrunchWarning:
    """Proactive alert emitted when a tenant is projected to breach limits within 60 minutes."""

    warning_id: str
    event_type: Literal["CAPACITY_CRUNCH_WARNING"]
    timestamp: float
    iso_time: str
    tenant_id: str
    breach_resource: BreachResource
    predicted_breach_minutes: float
    utilization_pct: float
    blended_tokens_per_min: float
    regression_r2: float
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CapacityForecaster:
    """Sliding-window OLS + Holt exponential smoothing forecaster for MSP tenants."""

    HORIZON_MINUTES: float = 60.0
    MIN_SAMPLES: int = 3
    WINDOW_SIZE: int = 50
    HOLT_ALPHA: float = 0.60
    HOLT_BETA: float = 0.30

    def __init__(self, horizon_minutes: float = 60.0) -> None:
        self.horizon_minutes = horizon_minutes
        self.warnings: deque[CapacityCrunchWarning] = deque(maxlen=200)
        self._active_warned_tenants: set[tuple[str, BreachResource]] = set()

    @staticmethod
    def _ols_slope_and_r2(times: list[float], values: list[float]) -> tuple[float, float]:
        """Compute Ordinary Least Squares slope (units/sec) and R^2 goodness-of-fit."""
        n = len(times)
        if n < 2:
            return 0.0, 0.0

        t0 = times[0]
        xs = [t - t0 for t in times]
        span = xs[-1] - xs[0]
        if span < 1.0:
            # Sub-second burst: normalize over 1.0s floor to avoid singular division
            delta_y = max(0.0, values[-1] - values[0])
            return delta_y / 1.0, 1.0 if delta_y > 0 else 0.0

        mean_x = sum(xs) / n
        mean_y = sum(values) / n

        ss_xx = sum((x - mean_x) ** 2 for x in xs)
        if ss_xx <= 1e-12:
            return 0.0, 0.0

        ss_xy = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, values))
        slope = max(0.0, ss_xy / ss_xx)

        ss_yy = sum((y - mean_y) ** 2 for y in values)
        if ss_yy <= 1e-12:
            r2 = 1.0 if slope == 0.0 else 0.0
        else:
            r2 = max(0.0, min(1.0, (ss_xy ** 2) / (ss_xx * ss_yy)))

        return slope, round(r2, 4)

    def _holt_smoothed_rate_per_min(
        self,
        times: list[float],
        deltas: list[float],
    ) -> float:
        """Apply Holt's double exponential smoothing over instantaneous per-minute burn rates."""
        if len(times) < 2:
            return 0.0

        rates_per_min: list[float] = []
        for i in range(1, len(times)):
            dt = max(0.25, times[i] - times[i - 1])
            rates_per_min.append((max(0.0, deltas[i]) / dt) * 60.0)

        if not rates_per_min:
            return 0.0

        level = rates_per_min[0]
        trend = (rates_per_min[1] - rates_per_min[0]) if len(rates_per_min) >= 2 else 0.0

        for r in rates_per_min[1:]:
            prev_level = level
            level = self.HOLT_ALPHA * r + (1.0 - self.HOLT_ALPHA) * (level + trend)
            trend = self.HOLT_BETA * (level - prev_level) + (1.0 - self.HOLT_BETA) * trend

        return max(0.0, level + trend)

    def forecast_tenant(self, tenant: TenantConfig, now: Optional[float] = None) -> CapacityForecast:
        """Compute 60-minute capacity & budget forecast for a single tenant."""
        ts_now = now if now is not None else time.time()
        samples = list(tenant.telemetry)[-self.WINDOW_SIZE :]
        n = len(samples)

        if tenant.remaining_tokens == 0 or tenant.monthly_spend_usd >= tenant.monthly_budget_usd:
            return CapacityForecast(
                tenant_id=tenant.tenant_id,
                sample_count=n,
                status="EXHAUSTED",
                ols_tokens_per_min=0.0,
                ewma_tokens_per_min=0.0,
                blended_tokens_per_min=0.0,
                regression_r2=1.0,
                predicted_quota_breach_minutes=0.0,
                predicted_budget_breach_minutes=0.0
                if tenant.monthly_spend_usd >= tenant.monthly_budget_usd
                else None,
                predicted_rpm_breach_minutes=None,
                primary_risk_resource="token_quota"
                if tenant.remaining_tokens == 0
                else "monthly_budget",
                warning_active=True,
            )

        if n < self.MIN_SAMPLES:
            return CapacityForecast(
                tenant_id=tenant.tenant_id,
                sample_count=n,
                status="HEALTHY",
                ols_tokens_per_min=0.0,
                ewma_tokens_per_min=0.0,
                blended_tokens_per_min=0.0,
                regression_r2=0.0,
                predicted_quota_breach_minutes=None,
                predicted_budget_breach_minutes=None,
                predicted_rpm_breach_minutes=None,
                primary_risk_resource=None,
                warning_active=False,
            )

        times = [s.timestamp for s in samples]
        cum_tokens = [float(s.cumulative_tokens) for s in samples]
        tok_deltas = [float(s.tokens) for s in samples]
        spend_deltas = [float(s.spend_usd) for s in samples]

        ols_slope_sec, r2 = self._ols_slope_and_r2(times, cum_tokens)
        ols_tok_min = ols_slope_sec * 60.0
        ewma_tok_min = self._holt_smoothed_rate_per_min(times, tok_deltas)

        span_seconds = times[-1] - times[0]
        if span_seconds >= 5.0:
            blended_tok_min = 0.55 * ewma_tok_min + 0.45 * ols_tok_min
        else:
            # For sub-5s synthetic bursts, only project sustained crunch if utilization >= 15%
            blended_tok_min = (
                (0.55 * ewma_tok_min + 0.45 * ols_tok_min)
                if tenant.quota_utilization_pct >= 15.0
                else ols_tok_min * 0.05
            )

        quota_mins: Optional[float] = None
        if blended_tok_min > 1e-6:
            quota_mins = round(tenant.remaining_tokens / blended_tok_min, 2)

        # Spend burn forecast
        ewma_spend_min = self._holt_smoothed_rate_per_min(times, spend_deltas)
        remaining_budget = max(0.0, tenant.monthly_budget_usd - tenant.monthly_spend_usd)
        budget_mins: Optional[float] = None
        if ewma_spend_min > 1e-9 and (span_seconds >= 5.0 or tenant.budget_utilization_pct >= 15.0):
            budget_mins = round(remaining_budget / ewma_spend_min, 2)

        # RPM rate-limit forecast
        rpm_limit = (
            tenant.effective_rate_limit_rpm
            if tenant.effective_rate_limit_rpm is not None
            else tenant.rate_limit_rpm
        )
        curr_rpm = tenant.current_rpm(now=ts_now)
        rpm_mins: Optional[float] = None
        if curr_rpm >= rpm_limit:
            rpm_mins = 0.0
        elif curr_rpm >= max(3, int(0.75 * rpm_limit)):
            # Estimate minutes to RPM saturation from recent arrival acceleration
            effective_span_min = max(0.25, span_seconds / 60.0)
            rpm_accel = (n / effective_span_min) - (curr_rpm * 0.5)
            if rpm_accel > 0:
                rpm_mins = round(max(0.5, (rpm_limit - curr_rpm) / rpm_accel), 2)

        # Identify earliest impending breach within the 60-minute horizon
        candidates: list[tuple[float, BreachResource]] = []
        if quota_mins is not None and quota_mins <= self.horizon_minutes:
            candidates.append((quota_mins, "token_quota"))
        if budget_mins is not None and budget_mins <= self.horizon_minutes:
            candidates.append((budget_mins, "monthly_budget"))
        if rpm_mins is not None and rpm_mins <= self.horizon_minutes:
            candidates.append((rpm_mins, "rate_limit_rpm"))

        if candidates:
            candidates.sort(key=lambda item: item[0])
            primary_resource = candidates[0][1]
            status_val: Literal["HEALTHY", "CAPACITY_CRUNCH_WARNING", "EXHAUSTED"] = (
                "CAPACITY_CRUNCH_WARNING"
            )
            warn = True
        else:
            primary_resource = None
            status_val = "HEALTHY"
            warn = False

        return CapacityForecast(
            tenant_id=tenant.tenant_id,
            sample_count=n,
            status=status_val,
            ols_tokens_per_min=round(ols_tok_min, 2),
            ewma_tokens_per_min=round(ewma_tok_min, 2),
            blended_tokens_per_min=round(blended_tok_min, 2),
            regression_r2=r2,
            predicted_quota_breach_minutes=quota_mins,
            predicted_budget_breach_minutes=budget_mins,
            predicted_rpm_breach_minutes=rpm_mins,
            primary_risk_resource=primary_resource,
            warning_active=warn,
        )

    def evaluate_and_warn(
        self,
        tenant: TenantConfig,
        now: Optional[float] = None,
    ) -> tuple[CapacityForecast, Optional[CapacityCrunchWarning]]:
        """Run forecast and emit a `CAPACITY_CRUNCH_WARNING` event on impending breach."""
        ts_now = now if now is not None else time.time()
        forecast = self.forecast_tenant(tenant, now=ts_now)

        if not forecast.warning_active or forecast.primary_risk_resource is None:
            return forecast, None

        resource = forecast.primary_risk_resource
        dedup_key = (tenant.tenant_id, resource)
        if dedup_key in self._active_warned_tenants:
            return forecast, None

        self._active_warned_tenants.add(dedup_key)

        if resource == "token_quota":
            breach_mins = forecast.predicted_quota_breach_minutes or 0.0
            util = tenant.quota_utilization_pct
        elif resource == "monthly_budget":
            breach_mins = forecast.predicted_budget_breach_minutes or 0.0
            util = tenant.budget_utilization_pct
        else:
            breach_mins = forecast.predicted_rpm_breach_minutes or 0.0
            rpm_cap = tenant.effective_rate_limit_rpm or tenant.rate_limit_rpm
            util = round((tenant.current_rpm(now=ts_now) / max(1, rpm_cap)) * 100.0, 2)

        summary = (
            f"CAPACITY_CRUNCH_WARNING for tenant '{tenant.tenant_id}': {resource} projected "
            f"to breach in {breach_mins:.1f} minutes (current utilization={util:.1f}%, "
            f"blended_burn={forecast.blended_tokens_per_min:.1f} tok/min, R^2={forecast.regression_r2:.2f})."
        )

        warning = CapacityCrunchWarning(
            warning_id=f"crunch-{uuid.uuid4().hex[:8]}",
            event_type="CAPACITY_CRUNCH_WARNING",
            timestamp=ts_now,
            iso_time=datetime.now(timezone.utc).isoformat(),
            tenant_id=tenant.tenant_id,
            breach_resource=resource,
            predicted_breach_minutes=breach_mins,
            utilization_pct=util,
            blended_tokens_per_min=forecast.blended_tokens_per_min,
            regression_r2=forecast.regression_r2,
            summary=summary,
        )
        self.warnings.appendleft(warning)
        return forecast, warning

    def reset(self) -> None:
        """Clear emitted warnings and deduplication state."""
        self.warnings.clear()
        self._active_warned_tenants.clear()
