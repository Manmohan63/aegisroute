import {
  AgentLogsResponse,
  MetricsResponse,
  MspIncidentsResponse,
  MspTenantsResponse,
  PlaygroundExecutionResult,
} from "@/types/aegis";

export const GATEWAY_TARGET_URL =
  process.env.NEXT_PUBLIC_BACKEND_URL || "http://localhost:8000";

/**
 * Uses Next.js transparent rewrites (/v1/*, /api/* -> http://localhost:8000)
 * by default so both local localhost:3000 and remote preview sessions reach
 * the FastAPI backend with zero CORS preflight latency while preserving all X-Aegis-* headers.
 */
const API_PREFIX = process.env.NEXT_PUBLIC_DIRECT_FETCH === "true" ? GATEWAY_TARGET_URL : "";

export async function fetchGatewayMetrics(): Promise<MetricsResponse> {
  const res = await fetch(`${API_PREFIX}/api/metrics`, {
    method: "GET",
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Metrics fetch failed: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchAgentLogs(): Promise<AgentLogsResponse> {
  const res = await fetch(`${API_PREFIX}/api/agent/logs`, {
    method: "GET",
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`Agent logs fetch failed: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchMspTenants(): Promise<MspTenantsResponse> {
  const res = await fetch(`${API_PREFIX}/api/msp/tenants`, {
    method: "GET",
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`MSP tenants fetch failed: HTTP ${res.status}`);
  }
  return res.json();
}

export async function fetchMspIncidents(): Promise<MspIncidentsResponse> {
  const res = await fetch(`${API_PREFIX}/api/msp/incidents`, {
    method: "GET",
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error(`MSP incidents fetch failed: HTTP ${res.status}`);
  }
  return res.json();
}

export async function sendChatCompletion(
  prompt: string,
  options?: {
    simulateOutage?: string;
    simulateLatencyMs?: number;
    bypassCache?: boolean;
    tenantId?: string;
    model?: string;
  }
): Promise<PlaygroundExecutionResult> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (options?.simulateOutage) {
    headers["X-Simulate-Outage"] = options.simulateOutage;
  }
  if (options?.simulateLatencyMs !== undefined) {
    headers["X-Simulate-Latency-Ms"] = String(options.simulateLatencyMs);
  }
  if (options?.bypassCache) {
    headers["X-Aegis-Bypass-Cache"] = "true";
  }
  if (options?.tenantId) {
    headers["X-Tenant-ID"] = options.tenantId;
  }

  const res = await fetch(`${API_PREFIX}/v1/chat/completions`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      model: options?.model || "gpt-4o",
      messages: [{ role: "user", content: prompt }],
      temperature: 0.3,
    }),
  });

  const rawBody = (await res.json().catch(() => ({}))) as Record<string, unknown>;

  let outputText = "";
  if (res.ok && Array.isArray(rawBody.choices) && rawBody.choices.length > 0) {
    const firstChoice = rawBody.choices[0] as { message?: { content?: string } };
    outputText = firstChoice?.message?.content || "";
  } else if (rawBody.error && typeof rawBody.error === "object") {
    const errObj = rawBody.error as { message?: string };
    outputText = errObj.message || JSON.stringify(rawBody.error, null, 2);
  } else {
    outputText = JSON.stringify(rawBody, null, 2);
  }

  return {
    status: res.status,
    ok: res.ok,
    promptSent: prompt,
    headers: {
      cache: res.headers.get("x-aegis-cache") || "—",
      model: res.headers.get("x-aegis-model") || "—",
      latencyMs: res.headers.get("x-aegis-latency-ms") || "—",
      costSaved: res.headers.get("x-aegis-cost-saved") || "0.000000",
      failover: res.headers.get("x-aegis-failover") || "false",
      piiRedacted: res.headers.get("x-aegis-pii-redacted") || "0",
      riskScore: res.headers.get("x-aegis-risk-score") || "0.0000",
      blocked: res.headers.get("x-aegis-blocked") || "false",
    },
    outputText,
    rawBody,
    timestamp: new Date().toLocaleTimeString(),
  };
}

const FINBANK_SURGE_CONTEXT =
  "Quarterly Basel-III intraday liquidity stress simulation across FX settlement books, " +
  "treasury repo collateral haircuts, sovereign yield curve shifts, counterparty credit " +
  "valuation adjustments, and automated SWIFT ISO-20022 payment rail reconciliation.";

export async function simulateFinbankTrafficSurge(
  onProgress?: (completed: number, total: number) => void
): Promise<{ succeeded: number; total: number }> {
  const total = 8;
  let succeeded = 0;

  // Also warm peer tenants with 1 lightweight request each so the Health Matrix shows live multi-tenant telemetry
  await Promise.all([
    sendChatCompletion("Summarize clinical discharge ICD-10 coding status.", {
      tenantId: "medcore-eu",
      bypassCache: true,
    }),
    sendChatCompletion("Check order #99201 express courier dispatch ETA.", {
      tenantId: "retailflow-in",
      bypassCache: true,
    }),
  ]);

  // Fire 8 high-token FinBank risk requests (~260+ tokens each => ~2,200 tokens > 15% of 12,000 quota)
  // Triggers CapacityForecaster CAPACITY_CRUNCH_WARNING + RunbookExecutor mitigation with 0 user errors!
  for (let i = 1; i <= total; i++) {
    const prompt =
      `Liquidity Stress Batch #${i}: Analyze step by step ${FINBANK_SURGE_CONTEXT} ` +
      `Compute risk-weighted asset delta for desk ${i} across EUR/USD, USD/JPY, and GBP/USD books.`;
    const res = await sendChatCompletion(prompt, {
      tenantId: "finbank-prod",
      bypassCache: true,
    });
    if (res.ok) {
      succeeded += 1;
    }
    if (onProgress) {
      onProgress(i, total);
    }
  }

  return { succeeded, total };
}

export async function toggleProviderChaos(params: {
  provider: "groq" | "gemini";
  enabled?: boolean;
  mode?: "outage" | "latency" | "both";
  latency_ms?: number;
  reset_circuit_breaker?: boolean;
}): Promise<Record<string, unknown>> {
  const res = await fetch(`${API_PREFIX}/api/chaos/toggle`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!res.ok) {
    throw new Error(`Chaos toggle failed: HTTP ${res.status}`);
  }
  return res.json();
}

export async function resetDemoState(clearTelemetry = true): Promise<void> {
  const res = await fetch(`${API_PREFIX}/api/agent/reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ clear_telemetry: clearTelemetry }),
  });
  if (!res.ok) {
    throw new Error(`Reset failed: HTTP ${res.status}`);
  }
}
