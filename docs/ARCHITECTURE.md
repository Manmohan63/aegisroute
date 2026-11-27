# AegisRoute System Architecture

**AegisRoute** operates as a transparent, OpenAI-compatible AI Gateway, Multi-Tenant MSP Control Plane, and Zero-Trust Agentic Tool Firewall (`POST /v1/chat/completions`). Any client using the standard `openai` SDK, LangChain, LlamaIndex, CrewAI, or AutoGen connects without code changes while gaining tenant-isolated semantic caching, predictive capacity forecasting, autonomous SRE runbook remediation, and declarative `PolicyEngine` tool guardrails.

---

## Diagram 1: Multi-Tenant MSP Gateway & Predictive Self-Healing Loop

```mermaid
flowchart TD
    Clients["Enterprise MSP Tenants (finbank-prod | medcore-eu | retailflow-in)"] -->|"POST /v1/chat/completions + X-Tenant-ID"| Ingress["AegisRoute FastAPI Gateway (:8000)"]

    subgraph Isolation["1. Multi-Tenant Governance & PII Sanitizer (tenants.py + security.py)"]
        Ingress --> AuthQuota["Per-Tenant Quota, RPM, Budget Cap & Model Allowlist Check"]
        AuthQuota -->|"Quota or RPM Breached"| Rate429["HTTP 429 + Auto-Trigger 429 Burst Runbook"]
        AuthQuota -->|"Authorized"| PIIMask["Ordered Regex PII Redactor (API Key -> Email -> SSN -> Aadhaar -> Phone)"]
    end

    subgraph Cache["2. Tenant-Isolated Polarity-Aware Semantic Cache (cache.py)"]
        PIIMask --> Namespace["Namespace Keying (tenant_id :: vector_space)"]
        Namespace --> Polarity["Cosine >= 0.92 + Negation & Antonym Polarity Guard"]
        Polarity -->|"Cache HIT (~2ms)"| HitReturn["Sub-3ms OpenAI Response + Zero Upstream Spend"]
        RedisStore["Upstash Redis (TLS) or Bounded In-Memory Store"] <--> Namespace
    end

    subgraph Router["3. Complexity Router & Tri-State Circuit Breakers (router.py)"]
        Polarity -->|"Cache MISS"| Classifier["Token (< 120) & Code/Reasoning Signal Classifier"]
        Classifier -->|"Simple Fast-Path"| GroqCB["Groq Circuit Breaker (CLOSED / OPEN / HALF-OPEN)"]
        Classifier -->|"Complex / Deep Reasoning"| GeminiCB["Gemini Circuit Breaker (CLOSED / OPEN / HALF-OPEN)"]
        GroqCB -->|"Healthy"| GroqAPI["Groq Llama-3.1-8B-Instant"]
        GeminiCB -->|"Healthy"| GeminiAPI["Google Gemini 2.5 Flash / Pro"]
        GroqCB -.->|"3 Failures or > 4000ms SLA"| GeminiAPI
        GeminiCB -.->|"3 Failures or > 4000ms SLA"| GroqAPI
    end

    subgraph SelfHealing["4. Predictive Forecaster & Autonomous SRE Runbooks (forecaster.py + runbooks.py + agent.py)"]
        Telemetry["Sliding Telemetry Window + 5s Lifespan Loop"] --> Forecaster["OLS Linear Regression + Holt EWMA Forecaster (60-Min Horizon)"]
        Forecaster -->|"Breach Predicted <= 60m"| CrunchWarn["Emit CAPACITY_CRUNCH_WARNING"]
        CrunchWarn --> Runbooks["RunbookExecutor: Enable Aggressive Cache (0.89) + Extended TTL + Markdown Post-Mortem"]
        Telemetry -->|"Error > 30% or p95 > SLA"| DrainRoute["100% Backup Route Shift + Incident Root-Cause Card"]
    end

    GroqAPI --> Telemetry
    GeminiAPI --> Telemetry
```

---

## Diagram 2: Tool-Using Agent Policy Firewall & Indirect Injection Defense

```mermaid
flowchart TD
    AgentApp["Tool-Using AI Agent (OpenAI tools / tool_calls + RAG Pipeline)"] -->|"Messages + Retrieved Context + Tool Definitions"| IngressFW["PolicyEngine Ingress Guard (tool_firewall.py)"]

    subgraph IngressChecks["1. Untrusted Context & RBAC Ingress Firewall"]
        IngressFW --> BeaconScan["External Markdown Image Exfiltration Beacon Scanner"]
        BeaconScan -->|"Untrusted Host"| BlockBeacon["HTTP 403: markdown_exfiltration_beacon_blocked"]
        BeaconScan -->|"Clean"| IndirectScan["RAG Context & Tool-Output Indirect Injection Scanner"]
        IndirectScan -->|"Hidden Override / Trojan Directive"| BlockIndirect["HTTP 403: indirect_prompt_injection_detected"]
        IndirectScan -->|"Clean"| DirectScan["SecurityGuard Noisy-OR & Recursive Base64 Jailbreak Scorer"]
        DirectScan -->|"risk_score >= 0.75 (or 0.55 High Alert)"| BlockDirect["HTTP 403: prompt_injection_blocked"]
        DirectScan -->|"Clean"| RBACCheck["Declarative RBAC Tool Allowlist (policies.yaml + X-Session-Role)"]
        RBACCheck -->|"Unauthorized Tool (e.g. execute_sql_drop)"| BlockRBAC["HTTP 403: unauthorized_tool_invocation"]
    end

    RBACCheck -->|"Permitted"| UpstreamLLM["Routed Upstream LLM (Groq / Gemini Function Calling)"]

    subgraph EgressChecks["2. Recursive JSON Tool-Call Argument Sanitizer"]
        UpstreamLLM -->|"Proposed tool_calls JSON"| ArgParse["Recursive JSON AST Argument Inspector"]
        ArgParse -->|"Path Traversal (../ or /etc/passwd)"| BlockPath["HTTP 403: tool_argument_path_traversal"]
        ArgParse -->|"SQLi (' OR 1=1 / UNION SELECT / DROP)"| BlockSQL["HTTP 403: tool_argument_sql_injection"]
        ArgParse -->|"External URL or Email Outside allowed_domains"| BlockDest["HTTP 403: tool_argument_unauthorized_destination"]
        ArgParse -->|"Safe Destination"| ResidualPII["Mask Residual Free-Text PII + Preserve Allowlisted Internal Domains"]
    end

    ResidualPII -->|"finish_reason = tool_calls"| SafeReturn["Verified Sanitized OpenAI tool_calls Response"]

    subgraph RedTeam["3. Continuous 15-Vector Red-Team Verification (/api/redteam/run)"]
        Suite["RedTeamRunner (5 Attack Categories x 3 Vectors)"] -.->|"Automated Live Audit"| IngressFW
        SafeReturn -.->|"Scorecard Telemetry"| Scorecard["15/15 Neutralized + Attack Trace Inspector"]
    end
```

---

## Key Architectural Guarantees

### 1. Multi-Tenant Isolation & Predictive Capacity Engine (`backend/app/tenants.py`, `backend/app/forecaster.py`)
- **Cryptographic/Namespace Cache Partitioning**: Semantic cache lookups partition entries strictly by `tenant_id` (`finbank-prod`, `medcore-eu`, `retailflow-in`), guaranteeing zero cross-tenant prompt or completion leakage even when two tenants submit identical prompts.
- **Dual-Model Burn-Rate Forecasting**: Combines Ordinary Least Squares (OLS) linear regression over cumulative token consumption with Holt's double exponential smoothing ($\alpha = 0.45, \beta = 0.30$) to forecast token quota, RPM, and monthly USD cap exhaustion 60 minutes ahead of failure.

### 2. Autonomous Incident Triage & Runbooks (`backend/app/runbooks.py`, `backend/app/agent.py`)
- **Zero-Touch Mitigation**: When `LATENCY_SLA_SPIKE`, `RATE_LIMIT_429_BURST`, or `CAPACITY_CRUNCH_WARNING` fires, `RunbookExecutor` automatically provisions backup provider routes, enables aggressive semantic caching (`0.92 -> 0.89`), extends tenant cache TTL (`7200s`), and generates an auditable Markdown Post-Mortem quantifying SLA downtime minutes prevented.
- **5-Second SRE Lifespan Loop**: Continuously inspects the rolling 50-request window for provider brownouts (`error_rate > 30%` or `p95 > 2500ms`), adversarial probing spikes (`>= 3` injections in `60s`), and `3x` token cost anomalies.

### 3. Declarative Agentic Tool Firewall (`backend/app/tool_firewall.py`, `backend/policies.yaml`)
- **Role-Scoped Tool RBAC**: Enforces `policies.yaml` permissions per `X-Session-Role` (`readonly_analyst`, `standard_agent`, `privileged_admin`, `dba_emergency`), blocking destructive tools (`execute_sql_drop`, `export_customer_db`, `send_external_webhook`) by default.
- **Bidirectional Context & Argument Defense**: Scans untrusted `role="tool"` results and retrieved RAG chunks on ingress while recursively inspecting LLM-generated `tool_calls` JSON arguments on egress for path traversal, SQL injection, and unauthorized external exfiltration endpoints.
