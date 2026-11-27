"use client";

import React from "react";
import {
  Activity,
  DollarSign,
  ShieldAlert,
  Zap,
} from "lucide-react";
import { AgentLogsResponse, MetricsResponse } from "@/types/aegis";

interface KpiStripProps {
  metrics: MetricsResponse | null;
  agentLogs: AgentLogsResponse | null;
}

export function KpiStrip({ metrics, agentLogs }: KpiStripProps) {
  const timeSeries = metrics?.time_series ?? [];

  // Compute average HIT vs MISS latency (ms) directly from live telemetry
  const hitLatencies = timeSeries
    .filter((e) => e.cache_status === "HIT")
    .map((e) => e.latency_ms);
  const missLatencies = timeSeries
    .filter((e) => e.cache_status === "MISS" && e.status_code < 400)
    .map((e) => e.latency_ms);

  const avgHitMs =
    hitLatencies.length > 0
      ? (hitLatencies.reduce((a, b) => a + b, 0) / hitLatencies.length).toFixed(1)
      : "0.0";
  const avgMissMs =
    missLatencies.length > 0
      ? (missLatencies.reduce((a, b) => a + b, 0) / missLatencies.length).toFixed(1)
      : "0.0";

  // Compute Frontier Token Reduction % (tokens served via Semantic Cache HIT + fast 8B offload)
  const nonBlocked = timeSeries.filter((e) => e.cache_status !== "BLOCKED");
  const totalTokens = nonBlocked.reduce((acc, e) => acc + Math.max(12, e.prompt_tokens), 0);
  const reducedTokens = nonBlocked.reduce((acc, e) => {
    const tok = Math.max(12, e.prompt_tokens);
    if (e.cache_status === "HIT") return acc + tok;
    if (e.model.includes("groq")) return acc + tok * 0.85;
    return acc;
  }, 0);
  const tokenReductionPct =
    totalTokens > 0 ? Math.min(99.9, (reducedTokens / totalTokens) * 100).toFixed(1) : "0.0";

  const totalCostSaved = metrics ? metrics.total_cost_saved_usd : 0;
  const hitRatePct = metrics ? metrics.cache_hit_rate.toFixed(1) : "0.0";
  const blockedInjections = metrics?.blocked_attacks ?? 0;
  const piiMasked = metrics?.pii_redactions_total ?? 0;
  const totalThreats = blockedInjections + piiMasked;

  const groqCb = metrics?.circuit_breakers?.groq;
  const geminiCb = metrics?.circuit_breakers?.gemini;
  const policies = agentLogs?.active_policies ?? metrics?.active_agent_policies;

  const renderCbBadge = (providerLabel: string, providerKey: "groq" | "gemini") => {
    const cb = providerKey === "groq" ? groqCb : geminiCb;
    const state = cb?.state || "CLOSED";
    const chaosEnabled = metrics?.chaos_state?.[providerKey]?.enabled ?? false;
    const weight =
      policies?.traffic_weights?.[providerKey] !== undefined
        ? Math.round(policies.traffic_weights[providerKey] * 100)
        : 100;

    const badgeClasses =
      state === "CLOSED"
        ? "bg-emerald-500/10 text-emerald-400 border-emerald-500/20"
        : state === "HALF-OPEN"
        ? "bg-amber-500/10 text-amber-400 border-amber-500/25"
        : "bg-rose-500/15 text-rose-400 border-rose-500/30";

    const dotClasses =
      state === "CLOSED"
        ? "bg-emerald-400"
        : state === "HALF-OPEN"
        ? "bg-amber-400 animate-pulse"
        : "bg-rose-400 animate-ping";

    return (
      <div
        key={providerKey}
        id={`kpi-provider-${providerKey}`}
        className="flex items-center justify-between px-2.5 py-1.5 rounded-md bg-[#090c11] border border-white/[0.06]"
      >
        <div className="flex items-center gap-2 min-w-0">
          <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${dotClasses}`} />
          <span className="text-xs font-medium text-slate-200 truncate">{providerLabel}</span>
          {chaosEnabled && (
            <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300">
              CHAOS
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <span className="text-[11px] font-mono text-slate-500 tabular-metric">{weight}%</span>
          <span
            className={`text-[10px] font-mono font-semibold px-1.5 py-0.5 rounded border ${badgeClasses}`}
          >
            {state}
          </span>
        </div>
      </div>
    );
  };

  return (
    <section
      id="kpi-strip"
      aria-label="Gateway Key Performance Indicators"
      className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5"
    >
      {/* Card 1: Total Cost Saved & Token Reduction */}
      <div id="kpi-card-cost" className="aegis-panel p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Total Cost Saved
          </span>
          <div className="h-7 w-7 rounded-md bg-emerald-500/10 flex items-center justify-center text-emerald-400">
            <DollarSign className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline justify-between gap-2">
          <span className="text-2xl font-mono font-semibold text-slate-50 tabular-metric">
            ${totalCostSaved.toFixed(5)}
          </span>
          <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 tabular-metric">
            {tokenReductionPct}% Frontier Offload
          </span>
        </div>
        <div className="mt-2 text-[11px] text-slate-500 flex items-center justify-between">
          <span>vs. Direct Frontier Baseline</span>
          <span className="font-mono text-slate-400 tabular-metric">
            {metrics?.total_requests ?? 0} reqs
          </span>
        </div>
      </div>

      {/* Card 2: Semantic Cache Hit Rate & HIT vs MISS Latency */}
      <div id="kpi-card-cache" className="aegis-panel p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Semantic Cache Hit Rate
          </span>
          <div className="h-7 w-7 rounded-md bg-sky-500/10 flex items-center justify-center text-sky-400">
            <Zap className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline justify-between gap-2">
          <span className="text-2xl font-mono font-semibold text-slate-50 tabular-metric">
            {hitRatePct}%
          </span>
          <span className="text-[11px] font-mono text-slate-400 tabular-metric">
            {metrics?.cache_hits ?? 0} HIT / {metrics?.cache_misses ?? 0} MISS
          </span>
        </div>
        <div className="mt-2 flex items-center justify-between text-[11px] font-mono">
          <span className="text-emerald-400 tabular-metric">HIT avg: {avgHitMs}ms</span>
          <span className="text-slate-600">•</span>
          <span className="text-slate-400 tabular-metric">MISS avg: {avgMissMs}ms</span>
        </div>
      </div>

      {/* Card 3: Threats Blocked (Injections + PII Redactions) */}
      <div id="kpi-card-security" className="aegis-panel p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between">
          <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Threats Mitigated
          </span>
          <div className="h-7 w-7 rounded-md bg-rose-500/10 flex items-center justify-center text-rose-400">
            <ShieldAlert className="h-4 w-4" />
          </div>
        </div>
        <div className="mt-3 flex items-baseline justify-between gap-2">
          <span className="text-2xl font-mono font-semibold text-slate-50 tabular-metric">
            {totalThreats}
          </span>
          <span
            className={`text-[11px] font-mono px-2 py-0.5 rounded tabular-metric ${
              policies?.high_alert_mode
                ? "bg-rose-500/15 text-rose-300"
                : "bg-white/[0.05] text-slate-300"
            }`}
          >
            Floor: {(policies?.injection_risk_threshold ?? 0.75).toFixed(2)}
          </span>
        </div>
        <div className="mt-2 flex items-center justify-between text-[11px] font-mono">
          <span className="text-rose-400 tabular-metric">{blockedInjections} Blocked (403)</span>
          <span className="text-slate-600">•</span>
          <span className="text-amber-400 tabular-metric">{piiMasked} PII Masked</span>
        </div>
      </div>

      {/* Card 4: Provider Health & Circuit Breaker Badges */}
      <div id="kpi-card-providers" className="aegis-panel p-4 flex flex-col justify-between">
        <div className="flex items-center justify-between mb-2">
          <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
            Provider Circuit Breakers
          </span>
          <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
            <Activity className="h-3.5 w-3.5 text-emerald-400" />
            <span className="tabular-metric">{metrics?.failover_count ?? 0} failovers</span>
          </div>
        </div>
        <div className="space-y-1.5">
          {renderCbBadge("Groq Llama-3.1-8B", "groq")}
          {renderCbBadge("Gemini 2.5 Flash/Pro", "gemini")}
        </div>
      </div>
    </section>
  );
}
