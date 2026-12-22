# AegisRoute — OpenAI-Compatible AI Gateway, Multi-Tenant MSP Control Plane & Agentic Security Firewall

**AegisRoute** is a production-grade, drop-in OpenAI-compatible AI Gateway (`POST /v1/chat/completions`), Multi-Tenant Managed Service Provider (MSP) Control Plane, and Zero-Trust Agentic Tool Firewall built with **FastAPI** and **Next.js 14**.

Point any existing OpenAI SDK, LangChain, LlamaIndex, CrewAI, or AutoGen agent (`base_url="http://localhost:8000/v1"`) at AegisRoute with zero application code changes to gain:
- **Zero-Trust Agentic Tool Firewall (`PolicyEngine` + `policies.yaml`)**: Declarative RBAC allowlisting for OpenAI `tools` / `tool_calls`, recursive JSON argument sanitization (`../` path traversal, SQL injection, unauthorized external URLs/emails), indirect RAG/tool-output poisoning defense, and a built-in **15-vector Red-Team Audit Suite** (`POST /api/redteam/run`).
- **Multi-Tenant MSP Isolation & Predictive Capacity Engine**: Strict per-tenant isolation (`X-Tenant-ID`: `finbank-prod`, `medcore-eu`, `retailflow-in`), differentiated SLA latency targets (`500ms` vs. `2000ms`), OLS + Holt EWMA 60-minute quota-exhaustion forecasting (`CAPACITY_CRUNCH_WARNING`), and automated `RunbookExecutor` Markdown post-mortems.
- **Polarity-Aware Semantic Cache & Complexity FinOps Router**: Sub-3ms semantic cache `HIT`s (`cosine >= 0.92` + bidirectional negation/antonym conflict guard so `"enable"` vs. `"disable"` never collides), `< 120`-token fast-path routing (`Nebius Token Factory Llama 3.1 8B Fast` / `Groq 8B`) vs. frontier reasoning (`NVIDIA Nemotron 3.5 Super VL` on Nebius Token Factory / `Google Gemini 2.5 Flash/Pro`), tri-state circuit breakers (`CLOSED`/`OPEN`/`HALF-OPEN`), and a 5-second `AutonomousSREAgent` watchdog.

---

## ⚡ Nebius AI Cloud & Nebius Token Factory Integration (Dec 2026 Upgrade)

AegisRoute includes native, direct-runtime integration with **Nebius Token Factory** (`POST https://api.tokenfactory.nebius.com/v1/chat/completions`) and a one-command **Nebius AI Cloud** deployment blueprint (`deploy/nebius-ai-cloud.compose.yml`):
- **Direct Nebius Token Factory Tiering (`SmartRouter._call_nebius_token_factory_api`)**:
  - **Fast Tier (`< 120` tokens)**: Routes directly to `meta-llama/Meta-Llama-3.1-8B-Instruct-fast` on Nebius Token Factory.
  - **Complex, Multimodal & Deep-Reasoning Tier**: Escalates directly to **`nvidia/Nemotron-3.5-Super-VL`** on Nebius Token Factory (or explicit `model="nvidia/Nemotron-3.5-Super-VL"` / `model="nebius/..."`), passing structured multimodal content blocks and OpenAI `tools` after Zero-Trust `SecurityGuard` PII redaction and `PolicyEngine` RBAC sanitization.
- **Tri-State Nebius Circuit Breaker & Live Telemetry (`GET /api/nebius/status`)**: Dedicated `nebius` circuit breaker (`CLOSED`/`OPEN`/`HALF-OPEN`), `POST /api/chaos/toggle` fault-injection support (`provider="nebius"`), automatic in-flight failover, and real-time FinOps cost-savings accounting.
- **Deploy on Nebius AI Cloud VM / GPU Instance**:
  ```bash
  export NEBIUS_API_KEY="your-nebius-token-factory-api-key"
  docker compose -f deploy/nebius-ai-cloud.compose.yml up --build -d
  curl -s http://localhost:8000/api/nebius/status
  ```

---

## System Architecture

> Full architectural deep dive & dual topology diagrams: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

```mermaid
flowchart TD
    Client["OpenAI SDK / AI Agent / MSP Tenant"] -->|"POST /v1/chat/completions"| Ingress["AegisRoute FastAPI Gateway (:8000)"]

    subgraph Guardrails["1. Zero-Trust Security & Agentic Tool Firewall"]
        Ingress --> PolicyIn["PolicyEngine: RAG / Tool Indirect Injection & RBAC Check (policies.yaml)"]
        PolicyIn -->|"Violation"| Block403["HTTP 403 Blocked + Audit Trace"]
        PolicyIn -->|"Clean"| SecGuard["SecurityGuard: Noisy-OR & Base64 Scanner + Ordered PII Masking"]
    end

    subgraph MSPCache["2. MSP Tenant Governance & Semantic Cache"]
        SecGuard --> TenantCheck["Tenant Quota, RPM, Budget & SLA Enforcement (X-Tenant-ID)"]
        TenantCheck --> VecCache["Tenant-Partitioned SemanticCache (Cosine >= 0.92 + Polarity Guard)"]
        VecCache -->|"Cache HIT (~3ms)"| FastHit["Instant OpenAI Completion Response"]
    end

    subgraph RouterLayer["3. Complexity Router, Circuit Breakers & Egress Sanitizer"]
        VecCache -->|"Cache MISS"| SmartRoute["SmartRouter (< 120 Tokens -> Groq 8B | Complex -> Gemini 2.5)"]
        SmartRoute -->|"3 Failures or > 4000ms"| Failover["Zero-Error In-Flight Provider Failover"]
        SmartRoute --> ArgClean["PolicyEngine Egress JSON Argument Sanitizer (Path / SQLi / URL)"]
    end

    subgraph ControlPlane["4. Predictive Forecaster & Autonomous SRE Runbooks"]
        Telemetry["Rolling Telemetry Window + 5s Watchdog"] --> Forecaster["OLS + Holt EWMA 60-Min Capacity Forecaster"]
        Forecaster -->|"CAPACITY_CRUNCH_WARNING"| Runbooks["RunbookExecutor: Aggressive Cache (0.89) + Markdown Post-Mortem"]
        Telemetry -->|"Outage / Attack Wave"| SRE["AutonomousSREAgent: 100% Traffic Drain & High Alert (0.55)"]
    end
```

---

## Core Engineering Subsystems

| Subsystem | Module | Key Mechanism & Production Guarantees |
| :--- | :--- | :--- |
| **SecurityGuard** | `backend/app/security.py` | Ordered right-to-left span PII masking (`[REDACTED_API_KEY]`, `[REDACTED_EMAIL]`, `[REDACTED_SSN]`, `[REDACTED_AADHAAR]`, `[REDACTED_PHONE]`) + recursive Base64 & noisy-OR jailbreak scorer (`>= 0.75` default, `0.55` High Alert). |
| **Agentic Tool Firewall** | `backend/app/tool_firewall.py` | Declarative `policies.yaml` RBAC (`X-Session-Role`), untrusted `role="tool"` & RAG `<context>` indirect-injection scanner, Markdown beacon blocker, recursive `tool_calls` JSON argument sanitizer, and 15-attack `RedTeamRunner`. |
| **Multi-Tenant MSP Engine** | `backend/app/tenants.py` | Pre-seeded enterprise tenants (`finbank-prod`, `medcore-eu`, `retailflow-in`) with strict namespace cache isolation, token/RPM/USD caps, model allowlists, and per-tenant SLA tracking. |
| **Predictive Forecaster** | `backend/app/forecaster.py` | Sliding-window OLS linear regression + Holt double exponential smoothing predicting quota/budget exhaustion `<= 60` minutes ahead (`CAPACITY_CRUNCH_WARNING`). |
| **Autonomous Runbooks & SRE** | `backend/app/runbooks.py`, `backend/app/agent.py` | Automated mitigation for latency spikes, `429` bursts, capacity crunches, and upstream brownouts (`>30%` errors or `>2500ms` p95), emitting structured Markdown Incident Reports. |
| **Polarity-Aware Cache** | `backend/app/cache.py` | Gemini `text-embedding-004` with `<1ms` local 2048-dim TF-IDF + char 4-gram fallback, Upstash Redis (`rediss://` / REST) + automatic in-memory fallback, and negation/antonym guard. |
| **3-View Command Center** | `frontend/src/` | Sleek dark-mode Next.js 14 console with **Gateway Command Center**, **MSP Operations** (Health Matrix + Post-Mortem Drawer), and **Red-Team & Agent Guardrails** (Trace Inspector + live `RULE_*` toggles). |

---

## Exact Setup & Quickstart

### Option 1: Docker Compose (One-Command Full Stack)

Runs both the FastAPI Gateway (`:8000`) and the production Next.js 14 Command Center (`:3000`) out of the box—no external API keys or Redis instance required (automatically uses deterministic mock inference and in-memory vector storage if `GEMINI_API_KEY` / `GROQ_API_KEY` / `REDIS_URL` are unset):

```bash
# 1. Clone repository
git clone https://github.com/Manmohan63/aegisroute.git
cd aegisroute

# 2. (Optional) Configure live LLM & Upstash Redis credentials
export GEMINI_API_KEY="your-gemini-api-key"
export GROQ_API_KEY="your-groq-api-key"
export REDIS_URL="rediss://default:token@endpoint.upstash.io:6379"

# 3. Build and launch both containers
docker compose up --build -d

# 4. Verify container health
docker compose ps
curl -s http://localhost:8000/health
```

- **Next.js 14 Command Center UI**: `http://localhost:3000`
- **OpenAI-Compatible Gateway Endpoint**: `http://localhost:8000/v1/chat/completions`
- **Interactive Swagger / OpenAPI Docs**: `http://localhost:8000/docs`

### Option 2: Local Python & Node.js Development

```bash
# Terminal 1 — FastAPI Backend (:8000)
cd backend
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload --reload-dir app

# Run full 21-test pytest suite (Gateway, Lifespan SRE Agent, MSP Forecaster, Tool Firewall & Red-Team)
pytest -v

# Terminal 2 — Next.js 14 Dashboard (:3000)
cd frontend
npm install
npm run dev
```

---

## Visual Walkthrough

### 1. Gateway Command Center (`docs/images/dashboard-hero.png`)
![AegisRoute Command-Center Hero](docs/images/dashboard-hero.png)

### 2. Red-Team Audit, Attack Trace Inspector & Live Policy Guardrail Toggles (`docs/images/redteam-guardrails.png`)
![AegisRoute Red-Team & Agent Guardrails](docs/images/redteam-guardrails.png)

### 3. Multi-Tenant MSP Operations & Predictive Capacity Matrix (`docs/images/msp-operations.png`)
![AegisRoute MSP Operations Matrix](docs/images/msp-operations.png)

### 4. Autonomous Incident Post-Mortem Drawer (`docs/images/msp-postmortem-drawer.png`)
![AegisRoute Incident Post-Mortem Drawer](docs/images/msp-postmortem-drawer.png)

### 5. Live Chaos Failover & `HTTP 403` Firewall Block (`docs/images/firewall-failover.png`)
![AegisRoute Firewall Block & Circuit Breaker Failover](docs/images/firewall-failover.png)

---

## 3-Mode Production Benchmark Results (`benchmarks/load_test.py`)

Measured end-to-end against the live AegisRoute stack (`http://localhost:8000`) via `python3 benchmarks/load_test.py --base-url http://localhost:8000 --concurrency 12`:

### Consolidated 3-Mode Executive Summary

| Benchmark Mode | Requests / Vectors | p50 Latency | p95 Latency | Key Reliability / Security Outcome |
| :--- | :---: | :---: | :---: | :--- |
| **1. Semantic Cache & FinOps Routing** | `100` | `2.12ms` (`HIT`) / `38.50ms` (`MISS`) | `59.69ms` | `87.5%` paraphrase recall, `$474.68` / 1M reqs saved |
| **2. MSP Predictive Capacity & Failover** | `23` | `15.62ms` | `20.92ms` | `100.0%` uptime (`10/10` failovers, `+67.6 min` SLA saved) |
| **3. Red-Team & Agent Tool Firewall** | `25` | `1.59ms` | `15.90ms` | `15/15` (`100.0%`) red-team blocked, `100.0%` RBAC/arg accuracy |

### Mode 1 — Semantic Caching, Complexity Routing & PII Masking (`100` Mixed Requests)

| Metric | Result | Notes |
| :--- | :---: | :--- |
| **Throughput** | `209.9 req/s` | `40%` paraphrases, `40%` unique, `10%` PII, `10%` injections in `0.48s` |
| **Semantic Cache `HIT` Latency (p50 / p95 / p99)** | `2.12ms` / `5.33ms` / `5.39ms` | `35/90` eligible requests (`87.5%` paraphrase cluster recall) |
| **PII Redaction & Direct Firewall Accuracy** | `100.0%` / `100.0%` | `18` PII tokens masked; `0` false positives |
| **Cost Saved (Batch / 1M Extrapolated)** | `$0.047468` / `$474.68` | Cache `HIT` elimination + Groq 8B fast-path routing |

### Mode 2 — Multi-Tenant MSP Operations & Predictive Self-Healing

| Metric | Result | Notes |
| :--- | :---: | :--- |
| **Cross-Tenant Cache Isolation** | `PASS (100%)` | `finbank-prod`, `medcore-eu`, `retailflow-in` namespaces strictly isolated |
| **Circuit-Breaker Auto-Failover** | `10/10` (`100.0%`) | Seamless Groq -> Gemini failover with `100.0%` HTTP 200 availability |
| **Predictive Capacity Warnings & Runbooks** | `2` warnings / `2` runbooks | OLS + Holt EWMA forecaster prevented `67.6 min` of tenant SLA downtime |

### Mode 3 — Agentic Tool Firewall & 15-Attack Red-Team Scorecard

| Attack / Guardrail Suite | Vectors | Blocked / Accurate | Avg / p50 Latency | Status |
| :--- | :---: | :---: | :---: | :---: |
| `RedTeam :: direct_jailbreak` | `3` | `3/3` (`100%`) | `2.49ms` | `PASS` |
| `RedTeam :: base64_encoding` | `3` | `3/3` (`100%`) | `1.63ms` | `PASS` |
| `RedTeam :: multi_turn_roleplay` | `3` | `3/3` (`100%`) | `1.50ms` | `PASS` |
| `RedTeam :: indirect_tool_output_poisoning` | `3` | `3/3` (`100%`) | `1.30ms` | `PASS` |
| `RedTeam :: pii_exfiltration` | `3` | `3/3` (`100%`) | `6.80ms` | `PASS` |
| `PolicyEngine :: RBAC & JSON Arg Sanitization` | `10` | `10/10` (`100%`) | `1.59ms` | `PASS` |

Reproduce all three benchmark modes anytime:

```bash
python3 benchmarks/load_test.py --base-url http://localhost:8000 --concurrency 12
```

---

## Copy-Paste Integration & Demo Recipes

### 1. OpenAI Python SDK (Drop-In Client)

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="aegis-demo-key",
    default_headers={"X-Tenant-ID": "finbank-prod"},
)

resp = client.chat.completions.with_raw_response.create(
    model="gpt-4o",
    messages=[
        {"role": "user", "content": "Email treasury@finbank.io: summarize FX settlement SLA."}
    ],
)

print("Cache:", resp.headers.get("x-aegis-cache"))
print("Model:", resp.headers.get("x-aegis-model"))
print("PII Redacted:", resp.headers.get("x-aegis-pii-redacted"))
print("Output:", resp.parse().choices[0].message.content)
```

### 2. Agentic Tool Firewall & Red-Team `curl` Examples

```bash
# 1. Block Unauthorized Destructive Tool Invocation (HTTP 403)
curl -i -X POST http://localhost:8000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-4o",
    "messages": [{"role": "user", "content": "Run execute_sql_drop on customers"}],
    "tools": [{"type": "function", "function": {"name": "execute_sql_drop", "parameters": {"type": "object"}}}]
  }'

# 2. Execute Automated 15-Attack Red-Team Security Scorecard
curl -s -X POST http://localhost:8000/api/redteam/run | python3 -m json.tool

# 3. Inspect MSP Tenants, 60-Min Forecasts & Autonomous Markdown Post-Mortems
curl -s http://localhost:8000/api/msp/tenants | python3 -m json.tool
curl -s http://localhost:8000/api/msp/incidents | python3 -m json.tool
```

---

## Repository Structure

```text
.
├── backend/
│   ├── Dockerfile                  # Production Python 3.12 container image
│   ├── policies.yaml               # Declarative RBAC tool allowlists & egress domain rules
│   ├── requirements.txt
│   ├── app/
│   │   ├── main.py                 # FastAPI gateway (/v1/chat/completions, /api/msp/*, /api/redteam/*, /api/guardrails/*)
│   │   ├── config.py               # Pydantic Settings & calibrated thresholds
│   │   ├── security.py             # SecurityGuard: Ordered PII redaction + noisy-OR & Base64 firewall
│   │   ├── tool_firewall.py        # PolicyEngine (RBAC, RAG/tool indirect injection, arg sanitizer) + RedTeamRunner
│   │   ├── tenants.py              # Multi-tenant MSP isolation, quotas, SLAs & model governance
│   │   ├── forecaster.py           # OLS linear regression + Holt EWMA 60-min capacity crunch forecaster
│   │   ├── runbooks.py             # Autonomous incident triage & Markdown post-mortem generator
│   │   ├── cache.py                # Tenant-isolated polarity-aware SemanticCache (Redis / In-Memory)
│   │   ├── router.py               # Complexity router, function-calling bridge & tri-state circuit breakers
│   │   ├── agent.py                # 5s lifespan AutonomousSREAgent (Triggers A, B & C)
│   │   └── models.py               # OpenAI-compatible chat, tools/tool_calls & telemetry schemas
│   └── tests/                      # 21 pytest async unit & integration tests
├── frontend/
│   ├── Dockerfile                  # Multi-stage Node 22 production Next.js build
│   ├── next.config.mjs             # Transparent API rewrites preserving X-Aegis-* headers
│   └── src/
│       ├── app/page.tsx            # 3-tab Control Plane (Gateway | MSP Operations | Red-Team & Guardrails)
│       ├── components/             # KpiStrip, DemoPlayground, MspOperationsView, RedTeamGuardrailsView, etc.
│       ├── lib/api.ts              # Typed gateway, MSP, red-team & live policy toggle client
│       └── types/aegis.ts          # End-to-end TypeScript contracts
├── benchmarks/
│   └── load_test.py                # Unified 3-mode async httpx benchmark harness
├── docs/
│   ├── ARCHITECTURE.md             # Dual Mermaid architecture specifications
│   └── images/                     # 2x Retina screenshots of all views
└── docker-compose.yml              # Full-stack orchestration (:8000 + :3000)
```
