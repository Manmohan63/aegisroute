# AegisRoute System Architecture

AegisRoute sits transparently between any OpenAI-compatible client (`openai` Python/TypeScript SDK, LangChain, LlamaIndex, CrewAI, AutoGen, or raw REST) and upstream inference providers (`Groq` and `Google Gemini`), enforcing security, caching, intelligent cost/latency routing, and closed-loop SRE self-healing on every request.

---

## End-to-End Request & Control-Plane Topology

```mermaid
flowchart TD
    Client["Client Application / OpenAI SDK"] -->|"POST /v1/chat/completions"| Ingress["AegisRoute FastAPI Gateway (:8000)"]

    subgraph Firewall["1. Zero-Trust Input Firewall (app/security.py)"]
        Ingress --> InjScan["Noisy-OR Prompt Injection & Base64 Smuggling Scanner"]
        InjScan -->|"risk_score >= 0.75 (or 0.55 High Alert)"| Block403["HTTP 403 Blocked + Audit Telemetry"]
        InjScan -->|"Safe"| PIIRedact["Ordered Regex PII Redactor (API Key -> Email -> SSN -> Aadhaar -> Phone)"]
    end

    subgraph CacheLayer["2. Polarity-Aware Semantic Cache (app/cache.py)"]
        PIIRedact --> Embedder["Gemini text-embedding-004 / Local 2048d TF-IDF Subword Fallback"]
        Embedder --> PolarityGuard["Cosine >= 0.92 + Negation & Antonym Polarity Guard"]
        PolarityGuard -->|"Cache HIT"| FastReturn["Sub-3ms OpenAI Completion Response"]
        VectorStore["Upstash Redis (TLS/REST) or Bounded In-Memory Store"] <--> Embedder
    end

    subgraph RouterLayer["3. Complexity Router & Circuit Breakers (app/router.py)"]
        PolarityGuard -->|"Cache MISS"| Classifier["Token (< 120) & Reasoning/Code Signal Classifier"]
        Classifier -->|"Simple Fast-Path"| GroqCB["Groq Circuit Breaker (CLOSED / OPEN / HALF-OPEN)"]
        Classifier -->|"Complex / Deep Reasoning"| GeminiCB["Gemini Circuit Breaker (CLOSED / OPEN / HALF-OPEN)"]
        GroqCB -->|"Healthy"| GroqLLM["Groq Llama-3.1-8B-Instant"]
        GeminiCB -->|"Healthy"| GeminiLLM["Google Gemini 2.5 Flash / Pro"]
        GroqCB -.->|"3 Failures or > 4000ms SLA"| GeminiLLM
        GeminiCB -.->|"3 Failures or > 4000ms SLA"| GroqLLM
    end

    subgraph SRELoop["4. Autonomous SRE & Security Watchdog (app/agent.py)"]
        RingBuffer["Last 50 Telemetry Events"] -->|"Inspected Every 5s"| Watchdog["AutonomousSREAgent Lifespan Loop"]
        Watchdog -->|"Trigger A: Error > 30% or p95 > 2500ms"| Drain["Shift 100% Traffic Weight + Root-Cause Card"]
        Watchdog -->|"Trigger B: >= 3 Injections in 60s"| Tighten["High Alert Mode (Risk Floor 0.75 -> 0.55)"]
        Watchdog -->|"Trigger C: >= 3x Avg Prompt Tokens"| RelaxCache["Aggressive Semantic Caching (0.92 -> 0.89)"]
    end
```

---

## Threshold & Design Decisions

### 1. Security Firewall (`backend/app/security.py`)
- **Ordered Regex PII Sanitization**: Patterns execute from highest structural specificity (`API_KEY` -> `EMAIL` -> `SSN` -> `AADHAAR` -> `PHONE`) right-to-left over match spans so broad phone patterns never corrupt structured 12-digit Aadhaar or 9-digit SSN identifiers. Sanitization occurs **prior** to vector embedding and upstream dispatch so raw PII never enters Redis or third-party LLM logs.
- **Noisy-OR Adversarial Risk Scoring (`0.75` Default / `0.55` High Alert)**: Combines rule weights across instruction overrides, system-prompt exfiltration, DAN/persona jailbreaks, delimiter spoofing, and recursively decoded Base64 payloads via $R = 1 - \prod (1 - w_i)$.

### 2. Semantic Vector Cache (`backend/app/cache.py`)
- **Zero-Hang Tiered Embeddings**: Uses Gemini `text-embedding-004` (`1.5s` timeout budget) when `GEMINI_API_KEY` is configured and seamlessly falls back to a deterministic `<1ms` local 2048-dim L2-normalized IDF-weighted stem + character 4-gram vector space so container startup never stalls downloading multi-GB weights.
- **Antonym Proximity Defense (`cosine >= 0.92` + `has_polarity_conflict`)**: Dense embeddings routinely score `0.94+` similarity on opposite operational intents (`"How do I enable 2FA?"` vs. `"How do I disable 2FA?"`). AegisRoute enforces negation parity and bidirectional antonym/prefix checks alongside cosine thresholds.

### 3. Complexity Router & Circuit Breakers (`backend/app/router.py`)
- **120-Token Fast-Path Cutoff**: Short conversational turns and factual queries (`< 120` tokens with zero code/reasoning markers) route to `groq/llama-3.1-8b-instant` (~98% lower token spend), while multi-step reasoning, system design, and code synthesis escalate to `gemini/gemini-2.5-flash` or `gemini/gemini-2.5-pro`.
- **Tri-State Provider Resilience**: Each provider maintains an independent `CLOSED -> OPEN -> HALF-OPEN` state machine that trips `OPEN` after `3` consecutive failures or tail latency `> 4000ms`, failing over within the same HTTP request so client applications experience zero `5xx` errors.

### 4. Closed-Loop Autonomous SRE Agent (`backend/app/agent.py`)
- **5-Second Feedback Loop**: Runs inside FastAPI's async `lifespan`, evaluating the rolling 50-request telemetry ring buffer every `5s` to proactively mitigate gray-failure brownouts (`> 30%` error rate or `> 2500ms` p95 latency), coordinated red-team probing waves (`>= 3` injections in `60s`), and sudden RAG context cost spikes (`>= 3x` average prompt token length).
