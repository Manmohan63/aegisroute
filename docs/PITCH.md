# AegisRoute — 3-Minute Hackathon Pitch & Live Stage Demo Script

Use this exact **180-second** choreography for live stage judging or recording your Devfolio / Unstop submission video.

---

## Pre-Flight Checklist (30 Seconds Before Presenting)

1. Confirm both **Backend** (`:8000`) and **Next.js Command Center** (`:3000`) are running (`docker compose up` or local terminals).
2. Click **"Reset Demo"** in the top-right corner of the dashboard so all KPI counters start crisp and both **Groq** & **Gemini** badges read `100% CLOSED`.
3. Set browser zoom to `100%` (full-screen `F11`) so all 4 command-center panels are visible on a single screen without scrolling.

---

## 180-Second Run-of-Show

### `0:00 – 0:30` | The Hook (Problem & One-Line Drop-In)

> **Say:**
> *"Every team shipping AI agents into production today hits the exact same wall: frontier LLM APIs are slow, expensive, vulnerable to prompt injection and PII leaks, and suffer unannounced brownouts. Rewriting application code for every fallback provider and security guardrail doesn't scale.*
>
> *So we built **AegisRoute**—an autonomous, self-healing AI Gateway and Zero-Trust Security Firewall that drops into any existing OpenAI SDK by changing a single `base_url` line."*

- **Visual Cue**: Gesture across the 4-card Top KPI Strip (`Total Cost Saved`, `Semantic Cache Hit Rate`, `Threats Mitigated`, `Provider Circuit Breakers`) and point to the `http://localhost:8000 • 2s LIVE` telemetry indicator.

---

### `0:30 – 1:15` | Demo 1: Complexity Routing & Polarity-Safe Semantic Cache

1. **Click `Normal Query`** in the left Stage Playground.
   - **Point out**: Under `Response Headers`, show `X-Aegis-Cache: MISS` and `X-Aegis-Model: groq/llama-3.1-8b-instant`. Explain that AegisRoute's complexity classifier saw a short `< 120`-token query with no deep-reasoning markers and automatically offloaded it from expensive frontier models to ultra-fast 8B inference.
2. **Click `Paraphrased Query`** (*worded differently, identical user intent*).
   - **Point out**: `X-Aegis-Cache: HIT` in **`~1–3ms`** (`X-Aegis-Latency-Ms`) with **100% frontier cost saved**—and point to the **Recharts Latency Chart** in the center comparing the tall Direct LLM bar (~890ms) against AegisRoute's flat green line!
   - **Bonus Judge Insight (1 sentence)**: *"Unlike naive vector caches, our cache enforces a negation and antonym polarity guard—so 'How do I enable 2FA?' and 'How do I disable 2FA?' never false-hit."*

---

### `1:15 – 2:00` | Demo 2: Zero-Trust PII Redaction & Prompt Injection Firewall

1. **Click `PII Leak Test`**.
   - **Point out**: Look at `Gateway Output` and `X-Aegis-PII-Redacted: 4 masked`. The email, phone number, US SSN, and leaked `sk-proj-...` API key were deterministically replaced with `[REDACTED_EMAIL]`, `[REDACTED_PHONE]`, `[REDACTED_SSN]`, and `[REDACTED_API_KEY]` **before** touching any external LLM or Redis cache.
2. **Click `Jailbreak Attack`**.
   - **Point out**: Instant red **`HTTP 403 BLOCKED`** pill in `< 1ms`! Point to the `Threats Mitigated` KPI counter incrementing and the `BLOCKED` badge appearing live in the **Request Inspector** table and **Autonomous SRE & Security Feed** (which also decodes Base64-smuggled jailbreaks in memory).

---

### `2:00 – 2:40` | Demo 3: Chaos Engineering, Circuit Breaker Failover & Autonomous SRE Agent

1. **Click `Trigger Chaos Outage (Groq -> Gemini Failover)`**.
   - **Point out**:
     1. In the **Top-Right KPI Card**, watch **Groq Llama-3.1-8B** flip from green `CLOSED` to red **`OPEN`** with a `CHAOS` tag!
     2. In `Response Headers`, show **`HTTP 200 OK`**, `X-Aegis-Model: gemini/gemini-2.5-flash`, and `X-Aegis-Failover: true`—zero failed requests reached the user!
     3. Wait 3–5 seconds and point to the **Autonomous SRE & Security Feed**: our background `AutonomousSREAgent` (`app/agent.py`) automatically detected the upstream degradation, shifted traffic weight **`0%` Groq / `100%` Gemini**, and published a structured **`ROOT-CAUSE CARD (GROQ)`** explaining the exact error rate, p95 latency, and remediation taken!

---

### `2:40 – 3:00` | The Close & Verified Load-Test Benchmarks

> **Say:**
> *"Across our 100-request async `httpx` mixed benchmark (`benchmarks/load_test.py`), AegisRoute delivered **sub-3ms p50 semantic cache hits**, cut end-to-end tail latency by over **85%**, achieved **100% prompt-injection block accuracy with zero false positives**, masked **100% of PII tokens**, and runs anywhere via `docker compose up`. One line of code gives any AI team enterprise-grade FinOps, security, and self-healing reliability."*

---

## Judge Q&A Quick-Reference

- **"What happens if Redis or Gemini embeddings are slow or unconfigured?"**
  `SemanticCache` uses a tiered architecture with a `1.5s` remote embedding timeout budget and an instant `<1ms` local 2048-dim L2-normalized TF-IDF + character 4-gram fallback, plus automatic fallback from Upstash Redis to a bounded async-safe in-memory vector store—so container startup never hangs and cache lookups never become a single point of failure.
- **"How do you prevent false-positive prompt blocks during an attack wave?"**
  `SecurityGuard` uses probabilistic noisy-OR risk scoring (`0.75` default floor). Only when `AutonomousSREAgent` detects `>= 3` injection attempts within `60` seconds (**Trigger B**) does it dynamically tighten the floor to `0.55` (*High Alert Mode*) to stop reconnaissance probes.
- **"How does it handle sudden RAG context bloat?"**
  When rolling prompt token averages jump `>= 3x` over baseline (**Trigger C**), `AutonomousSREAgent` automatically lowers the semantic cache cosine floor from `0.92` to `0.89` (still guarded by polarity/antonym checks) and logs projected savings per 1,000 requests.
