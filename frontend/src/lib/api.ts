import {
  AgentLogsResponse,
  MetricsResponse,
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

export async function sendChatCompletion(
  prompt: string,
  options?: {
    simulateOutage?: string;
    bypassCache?: boolean;
    model?: string;
  }
): Promise<PlaygroundExecutionResult> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
  };
  if (options?.simulateOutage) {
    headers["X-Simulate-Outage"] = options.simulateOutage;
  }
  if (options?.bypassCache) {
    headers["X-Aegis-Bypass-Cache"] = "true";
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
