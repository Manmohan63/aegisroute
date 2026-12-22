"""Verification suite for direct Nebius Token Factory & NVIDIA Nemotron 3.5 Super VL routing."""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock, patch

from httpx import ASGITransport, AsyncClient
import pytest

from app.config import Settings
from app.main import create_app


class _DummyNebiusHTTPResponse:
    def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = str(payload)

    def json(self) -> dict[str, Any]:
        return self._payload


@pytest.mark.asyncio
async def test_nebius_status_endpoint_and_complexity_tiering() -> None:
    settings = Settings(
        ENABLE_NEBIUS_PROVIDER=True,
        NEBIUS_API_KEY=None,
        GEMINI_API_KEY=None,
        GROQ_API_KEY=None,
        REDIS_URL=None,
    )
    app = create_app(settings=settings)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        status_resp = await client.get("/api/nebius/status")
        assert status_resp.status_code == 200
        status_data = status_resp.json()
        assert status_data["provider"] == "nebius"
        assert status_data["direct_endpoint"] == "https://api.tokenfactory.nebius.com/v1/chat/completions"
        assert status_data["default_routing_active"] is True
        assert status_data["nvidia_nemotron_enabled"] is True

        # 1. Short simple query (<120 tokens) routes to Nebius fast Llama 8B tier
        r_fast = await client.post(
            "/v1/chat/completions",
            json={
                "model": "aegis-auto",
                "messages": [{"role": "user", "content": "What is HTTP 429?"}],
            },
        )
        assert r_fast.status_code == 200
        fast_body = r_fast.json()
        assert fast_body["aegis"]["complexity_tier"] == "simple"
        assert fast_body["model"] == "nebius/meta-llama/Meta-Llama-3.1-8B-Instruct-fast"

        # 2. Complex architectural reasoning query escalates to NVIDIA Nemotron 3.5 Super VL on Nebius
        r_nemotron = await client.post(
            "/v1/chat/completions",
            json={
                "model": "aegis-auto",
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            "Design a distributed microservices architecture step by step and "
                            "analyze the trade-offs between Raft consensus and Paxos under network partitions."
                        ),
                    }
                ],
            },
        )
        assert r_nemotron.status_code == 200
        nem_body = r_nemotron.json()
        assert nem_body["model"] == "nebius/nvidia/Nemotron-3.5-Super-VL"
        assert nem_body["aegis"]["cost_saved_usd"] > 0


@pytest.mark.asyncio
async def test_nebius_direct_token_factory_http_invocation_and_failover() -> None:
    settings = Settings(
        ENABLE_NEBIUS_PROVIDER=True,
        NEBIUS_API_KEY="nebius-test-key-not-real",
        NEBIUS_BASE_URL="https://api.tokenfactory.nebius.com/v1",
        GEMINI_API_KEY=None,
        GROQ_API_KEY=None,
        REDIS_URL=None,
        CB_FAILURE_THRESHOLD=2,
    )
    app = create_app(settings=settings)
    captured_calls: list[dict[str, Any]] = []

    class _FakeUpstreamClient:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        async def __aenter__(self) -> "_FakeUpstreamClient":
            return self

        async def __aexit__(self, *args: Any) -> None:
            return None

        async def post(self, url: str, headers: dict[str, str], json: dict[str, Any]) -> _DummyNebiusHTTPResponse:
            captured_calls.append({"url": url, "headers": headers, "json": json})
            return _DummyNebiusHTTPResponse(
                200,
                {
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": "Verified direct response from Nebius Token Factory Nemotron 3.5 Super VL.",
                            }
                        }
                    ],
                    "usage": {"prompt_tokens": 28, "completion_tokens": 14},
                },
            )

    with patch("app.router.httpx.AsyncClient", new=_FakeUpstreamClient):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            resp = await client.post(
                "/v1/chat/completions",
                json={
                    "model": "nvidia/Nemotron-3.5-Super-VL",
                    "messages": [
                        {
                            "role": "user",
                            "content": "Summarize document telemetry for ops@company.org.",
                        }
                    ],
                },
            )
            assert resp.status_code == 200
            data = resp.json()
            assert "Nebius Token Factory Nemotron 3.5 Super VL" in data["choices"][0]["message"]["content"]
            assert len(captured_calls) == 1
            assert captured_calls[0]["url"] == "https://api.tokenfactory.nebius.com/v1/chat/completions"
            assert captured_calls[0]["json"]["model"] == "nvidia/Nemotron-3.5-Super-VL"
            # Verify PII redaction fired BEFORE sending payload to Nebius Token Factory
            sent_text = captured_calls[0]["json"]["messages"][0]["content"]
            assert "ops@company.org" not in sent_text
            assert "[REDACTED_EMAIL]" in sent_text

            # Verify automatic failover if Nebius Token Factory experiences an outage
            failover_resp = await client.post(
                "/v1/chat/completions",
                headers={"X-Simulate-Outage": "nebius"},
                json={
                    "model": "nvidia/Nemotron-3.5-Super-VL",
                    "messages": [{"role": "user", "content": "Check failover health."}],
                },
            )
            assert failover_resp.status_code == 200
            fo_data = failover_resp.json()
            assert fo_data["aegis"]["failover_triggered"] is True
            assert fo_data["aegis"]["primary_provider"] == "nebius"
