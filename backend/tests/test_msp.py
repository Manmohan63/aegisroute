"""Unit and integration tests for AegisRoute Multi-Tenant MSP Platform.

Covers:
1. Pre-seeded MSP tenants (`finbank-prod`, `medcore-eu`, `retailflow-in`), model allowlists & cache isolation.
2. Per-tenant token quota & budget enforcement (HTTP 429) + noisy-neighbor runbook throttling.
3. Predictive CapacityForecaster (OLS linear regression + Holt exponential smoothing) emitting CAPACITY_CRUNCH_WARNING <= 60 min.
4. Autonomous RunbookExecutor Markdown Incident Reports (Root Cause Correlation, Automated Remediation Executed, Estimated SLA Downtime Prevented) & /api/msp/tenants + /api/msp/incidents endpoints.
"""

from __future__ import annotations

from httpx import ASGITransport, AsyncClient
import pytest

from app.config import Settings
from app.forecaster import CapacityForecaster
from app.main import GatewayState, create_app
from app.tenants import TenantConfig, TenantManager


@pytest.fixture
def msp_settings() -> Settings:
    return Settings(
        GEMINI_API_KEY=None,
        GROQ_API_KEY=None,
        REDIS_URL=None,
        AGENT_ENABLED=False,
    )


@pytest.fixture
async def msp_client(msp_settings: Settings) -> AsyncClient:
    app = create_app(settings=msp_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        yield ac


async def test_preseeded_msp_tenants_and_strict_cache_isolation(
    msp_client: AsyncClient,
) -> None:
    resp = await msp_client.get("/api/msp/tenants")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_tenants"] == 3
    tenant_ids = {t["tenant_id"] for t in data["tenants"]}
    assert tenant_ids == {"finbank-prod", "medcore-eu", "retailflow-in"}

    # Verify strict multi-tenant semantic cache isolation
    prompt = "What is our wire transfer settlement cutoff window?"
    r_fin_1 = await msp_client.post(
        "/v1/chat/completions",
        headers={"X-Tenant-ID": "finbank-prod"},
        json={"messages": [{"role": "user", "content": prompt}]},
    )
    assert r_fin_1.status_code == 200
    assert r_fin_1.headers["X-Aegis-Cache"] == "MISS"
    assert r_fin_1.headers["X-Aegis-Tenant"] == "finbank-prod"

    # Same tenant (`finbank-prod`) gets instant HIT
    r_fin_2 = await msp_client.post(
        "/v1/chat/completions",
        headers={"X-Tenant-ID": "finbank-prod"},
        json={"messages": [{"role": "user", "content": prompt}]},
    )
    assert r_fin_2.headers["X-Aegis-Cache"] == "HIT"

    # Different tenant (`medcore-eu`) asking identical prompt MUST NOT read finbank's cache!
    r_med = await msp_client.post(
        "/v1/chat/completions",
        headers={"X-Tenant-ID": "medcore-eu"},
        json={"messages": [{"role": "user", "content": prompt}]},
    )
    assert r_med.status_code == 200
    assert r_med.headers["X-Aegis-Cache"] == "MISS"
    assert r_med.headers["X-Aegis-Tenant"] == "medcore-eu"

    # Model allowlist enforcement: `retailflow-in` is disallowed from pinning `gemini/gemini-2.5-pro`
    r_disallowed = await msp_client.post(
        "/v1/chat/completions",
        headers={"X-Tenant-ID": "retailflow-in"},
        json={
            "model": "gemini/gemini-2.5-pro",
            "messages": [{"role": "user", "content": "Hello"}],
        },
    )
    assert r_disallowed.status_code == 403
    assert r_disallowed.json()["error"]["code"] == "model_not_allowed_for_tenant"


async def test_tenant_token_quota_enforcement_and_429_runbook(
    msp_settings: Settings,
) -> None:
    app = create_app(settings=msp_settings)
    gw: GatewayState = app.state.gateway

    # Register tight-quota enterprise sandbox tenant (80 tokens max)
    gw.tenants.register_or_update_tenant(
        TenantConfig(
            tenant_id="sandbox-tight",
            display_name="Sandbox Tight Quota Client",
            tier="sandbox",
            token_quota=80,
            sla_latency_ms=1000.0,
            allowed_models=["groq/llama-3.1-8b-instant"],
            monthly_budget_usd=10.0,
            rate_limit_rpm=50,
        )
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        # Request 1 (~50 total prompt+completion tokens) succeeds
        r1 = await ac.post(
            "/v1/chat/completions",
            headers={"X-Tenant-ID": "sandbox-tight", "X-Aegis-Bypass-Cache": "true"},
            json={"messages": [{"role": "user", "content": "Check current order status"}]},
        )
        assert r1.status_code == 200

        # Request 2 + 3 exhausts the 80-token quota -> returns HTTP 429 Too Many Requests
        blocked_429 = False
        for i in range(4):
            resp = await ac.post(
                "/v1/chat/completions",
                headers={"X-Tenant-ID": "sandbox-tight", "X-Aegis-Bypass-Cache": "true"},
                json={
                    "messages": [
                        {
                            "role": "user",
                            "content": f"Detailed invoice reconciliation batch query number {i}",
                        }
                    ]
                },
            )
            if resp.status_code == 429:
                blocked_429 = True
                assert resp.json()["error"]["code"] == "tenant_token_quota_exceeded"
                break

        assert blocked_429 is True

        # Verify RunbookExecutor generated a structured Markdown Incident Report for the 429 burst
        inc_resp = await ac.get("/api/msp/incidents")
        assert inc_resp.status_code == 200
        inc_data = inc_resp.json()
        assert inc_data["total_incidents"] >= 1
        report = inc_data["incidents"][0]
        assert report["trigger_type"] == "RATE_LIMIT_429_BURST"
        assert report["tenant_id"] == "sandbox-tight"
        assert "### Root Cause Correlation" in report["markdown_report"]
        assert "### Automated Remediation Executed" in report["markdown_report"]
        assert "### Estimated SLA Downtime Prevented" in report["markdown_report"]


def test_capacity_forecaster_predicts_crunch_within_60_minutes() -> None:
    manager = TenantManager()
    forecaster = CapacityForecaster(horizon_minutes=60.0)

    # Configure tenant with 10,000 token quota; simulate steady burn of 250 tokens/minute
    # After 4 minutes (1,000 tokens used), remaining 9,000 tokens / 250 tok/min = 36.0 mins <= 60 mins!
    tenant = TenantConfig(
        tenant_id="finbank-forecast-test",
        display_name="FinBank Forecast Unit Test",
        tier="enterprise",
        token_quota=10_000,
        sla_latency_ms=500.0,
        allowed_models=["groq/llama-3.1-8b-instant"],
        monthly_budget_usd=200.0,
    )
    manager.register_or_update_tenant(tenant)

    base_ts = 1_700_000_000.0
    for minute in range(5):
        manager.record_usage(
            tenant=tenant,
            prompt_tokens=150,
            completion_tokens=100,  # 250 tokens per minute
            latency_ms=45.0,
            model="groq/llama-3.1-8b-instant",
            prompt_preview="quarterly risk portfolio Monte Carlo simulation",
            timestamp=base_ts + (minute * 60.0),
        )

    forecast, warning = forecaster.evaluate_and_warn(tenant, now=base_ts + 240.0)

    assert forecast.status == "CAPACITY_CRUNCH_WARNING"
    assert forecast.warning_active is True
    assert forecast.primary_risk_resource == "token_quota"
    assert forecast.regression_r2 >= 0.99
    assert forecast.predicted_quota_breach_minutes is not None
    assert 30.0 <= forecast.predicted_quota_breach_minutes <= 40.0

    assert warning is not None
    assert warning.event_type == "CAPACITY_CRUNCH_WARNING"
    assert warning.tenant_id == "finbank-forecast-test"


async def test_differentiated_sla_targets_and_capacity_crunch_e2e_runbooks(
    msp_settings: Settings,
) -> None:
    app = create_app(settings=msp_settings)
    gw: GatewayState = app.state.gateway

    # Register a tenant with 300-token quota so 3 live requests (~160 tokens) cross >50% utilization
    # and trigger proactive CAPACITY_CRUNCH_WARNING + Runbook remediation BEFORE hitting 429!
    gw.tenants.register_or_update_tenant(
        TenantConfig(
            tenant_id="crunch-live",
            display_name="Live Crunch Demo Tenant",
            tier="growth",
            token_quota=300,
            sla_latency_ms=1500.0,
            allowed_models=["groq/llama-3.1-8b-instant", "gemini/gemini-2.5-flash"],
            monthly_budget_usd=50.0,
        )
    )

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as ac:
        # 1. Verify differentiated SLA enforcement: 750ms breaches finbank-prod (500ms) but NOT retailflow-in (2000ms)
        r_retail = await ac.post(
            "/v1/chat/completions",
            headers={
                "X-Tenant-ID": "retailflow-in",
                "X-Simulate-Latency-Ms": "750",
            },
            json={"messages": [{"role": "user", "content": "Track parcel #88412"}]},
        )
        assert r_retail.status_code == 200
        assert gw.tenants.tenants["retailflow-in"].sla_breaches == 0

        r_finbank = await ac.post(
            "/v1/chat/completions",
            headers={
                "X-Tenant-ID": "finbank-prod",
                "X-Simulate-Latency-Ms": "750",
            },
            json={"messages": [{"role": "user", "content": "Execute FX quote EUR/USD"}]},
        )
        assert r_finbank.status_code == 200
        assert gw.tenants.tenants["finbank-prod"].sla_breaches == 1
        assert gw.tenants.tenants["finbank-prod"].backup_route_provisioned is True

        # 2. Trigger live E2E CAPACITY_CRUNCH_WARNING before quota failure on `crunch-live`
        for idx in range(3):
            r_crunch = await ac.post(
                "/v1/chat/completions",
                headers={"X-Tenant-ID": "crunch-live", "X-Aegis-Bypass-Cache": "true"},
                json={"messages": [{"role": "user", "content": f"Batch analytics summary {idx}"}]},
            )
            assert r_crunch.status_code == 200

        incidents_payload = (await ac.get("/api/msp/incidents")).json()
        assert len(incidents_payload["active_capacity_warnings"]) >= 1
        trigger_types = {inc["trigger_type"] for inc in incidents_payload["incidents"]}
        assert "LATENCY_SLA_SPIKE" in trigger_types
        assert "CAPACITY_CRUNCH_WARNING" in trigger_types
        assert incidents_payload["total_sla_downtime_prevented_minutes"] >= 25.0
