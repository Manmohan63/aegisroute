"use client";

import React, { useState } from "react";
import {
  AlertTriangle,
  Building2,
  ChevronRight,
  Clock,
  FileWarning,
  Gauge,
  Loader2,
  ShieldCheck,
  TrendingUp,
  Zap,
} from "lucide-react";
import {
  sendChatCompletion,
  simulateFinbankTrafficSurge,
} from "@/lib/api";
import {
  MspIncidentReport,
  MspIncidentsResponse,
  MspTenantsResponse,
} from "@/types/aegis";
import { IncidentPostMortemDrawer } from "./IncidentPostMortemDrawer";

interface MspOperationsViewProps {
  tenantsData: MspTenantsResponse | null;
  incidentsData: MspIncidentsResponse | null;
  onRefresh: () => Promise<void>;
}

export function MspOperationsView({
  tenantsData,
  incidentsData,
  onRefresh,
}: MspOperationsViewProps) {
  const [surging, setSurging] = useState(false);
  const [surgeProgress, setSurgeProgress] = useState<string | null>(null);
  const [spikingSla, setSpikingSla] = useState(false);
  const [selectedIncident, setSelectedIncident] = useState<MspIncidentReport | null>(null);

  const tenants = tenantsData?.tenants ?? [];
  const incidents = incidentsData?.incidents ?? [];
  const crunchWarnings = incidentsData?.active_capacity_warnings ?? [];
  const downtimeSaved = incidentsData?.total_sla_downtime_prevented_minutes ?? 0;

  const handleTrafficSurge = async () => {
    setSurging(true);
    setSurgeProgress("0/8");
    try {
      const res = await simulateFinbankTrafficSurge((done, total) => {
        setSurgeProgress(`${done}/${total}`);
      });
      await onRefresh();
      setSurgeProgress(`${res.succeeded}/${res.total} 200 OK • Crunch Mitigated`);
      setTimeout(() => setSurgeProgress(null), 4000);
    } finally {
      setSurging(false);
    }
  };

  const handleSimulateFinbankSlaSpike = async () => {
    setSpikingSla(true);
    try {
      await sendChatCompletion(
        "Execute real-time EUR/USD cross-border settlement liquidity check.",
        {
          tenantId: "finbank-prod",
          simulateLatencyMs: 780, // Exceeds finbank-prod 500ms SLA -> triggers LATENCY_SLA_SPIKE runbook!
          bypassCache: true,
        }
      );
      await onRefresh();
    } finally {
      setSpikingSla(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {/* Top MSP Control & Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3.5">
        <div className="aegis-panel p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Managed MSP Clients
            </span>
            <Building2 className="h-4 w-4 text-sky-400" />
          </div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-2xl font-mono font-semibold text-slate-50 tabular-metric">
              {tenants.length}
            </span>
            <span className="text-[11px] font-mono text-emerald-400">
              100% Cache Isolated
            </span>
          </div>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Keyed via `X-Tenant-ID` header
          </p>
        </div>

        <div className="aegis-panel p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              60-Min Capacity Warnings
            </span>
            <TrendingUp className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-2xl font-mono font-semibold text-slate-50 tabular-metric">
              {crunchWarnings.length}
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              OLS + Holt Smoothing
            </span>
          </div>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Proactive quota &amp; budget crunch alerts
          </p>
        </div>

        <div className="aegis-panel p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
              Autonomous Runbooks Fired
            </span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2.5 flex items-baseline justify-between">
            <span className="text-2xl font-mono font-semibold text-slate-50 tabular-metric">
              {incidents.length}
            </span>
            <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 tabular-metric">
              +{downtimeSaved.toFixed(1)}m SLA Saved
            </span>
          </div>
          <p className="mt-1.5 text-[11px] text-slate-500">
            Click any incident below for Post-Mortem
          </p>
        </div>

        {/* Live Stage Surge Trigger Card */}
        <div className="aegis-panel p-4 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium uppercase tracking-wider text-amber-300">
              Live Forecaster Demo
            </span>
            {surgeProgress && (
              <span className="text-[10px] font-mono text-emerald-400">{surgeProgress}</span>
            )}
          </div>

          <button
            id="btn-simulate-traffic-surge"
            type="button"
            disabled={surging || spikingSla}
            onClick={handleTrafficSurge}
            className="w-full flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-slate-100 hover:bg-white text-slate-950 font-semibold text-xs transition-colors disabled:opacity-50"
          >
            {surging ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Zap className="h-3.5 w-3.5 text-amber-600" />
            )}
            Simulate Traffic Surge (`finbank-prod`)
          </button>

          <button
            id="btn-simulate-sla-spike"
            type="button"
            disabled={surging || spikingSla}
            onClick={handleSimulateFinbankSlaSpike}
            className="w-full flex items-center justify-center gap-1.5 px-2.5 py-1.5 rounded-md bg-[#0b0f16] hover:bg-[#131a26] border border-white/[0.08] text-[11px] font-mono text-slate-300 transition-colors disabled:opacity-50"
          >
            {spikingSla ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : (
              <Gauge className="h-3 w-3 text-sky-400" />
            )}
            Test 780ms SLA Spike (`finbank-prod` 500ms SLA)
          </button>
        </div>
      </div>

      {/* Section 1: Multi-Tenant Health Matrix */}
      <section
        id="msp-health-matrix"
        aria-label="Multi-Tenant Health Matrix"
        className="aegis-panel p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-3">
          <div className="flex items-center gap-2">
            <Building2 className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100 tracking-tight">
              Multi-Tenant Health &amp; Predictive Capacity Matrix
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            GET /api/msp/tenants • Sliding OLS + Holt Exponential Smoothing
          </span>
        </div>

        <div className="overflow-x-auto rounded-lg border border-white/[0.06] bg-[#080b10]">
          <table className="w-full text-left border-collapse">
            <thead className="bg-[#0d121a] border-b border-white/[0.06] text-[10px] font-mono uppercase text-slate-400">
              <tr>
                <th className="py-2.5 px-3.5">MSP Client &amp; Active Mitigations</th>
                <th className="py-2.5 px-3 text-right">Live RPS / RPM</th>
                <th className="py-2.5 px-3">p95 Latency vs. SLA Target</th>
                <th className="py-2.5 px-3 min-w-[210px]">Quota &amp; Budget Burn</th>
                <th className="py-2.5 px-3.5 text-right">Predicted Time-to-Exhaustion</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05] text-xs">
              {tenants.map((t) => {
                const fc = t.capacity_forecast;
                const p95OverSla = t.p95_latency_ms > t.sla_latency_ms;
                const breachMins = fc?.predicted_quota_breach_minutes;
                const isCrunch = fc?.status === "CAPACITY_CRUNCH_WARNING" || fc?.status === "EXHAUSTED";

                return (
                  <tr
                    key={t.tenant_id}
                    id={`tenant-row-${t.tenant_id}`}
                    className="hover:bg-white/[0.02] transition-colors"
                  >
                    {/* Client + Active Runbook Pills */}
                    <td className="py-3.5 px-3.5">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-slate-100">{t.display_name}</span>
                        <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white/[0.06] text-slate-300">
                          {t.tenant_id}
                        </span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-[10px] font-mono">
                        <span className="text-slate-500">
                          {t.allowed_models.length} allowed models
                        </span>
                        {t.remediations.aggressive_cache_enabled && (
                          <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/25">
                            0.89 Agg. Cache
                          </span>
                        )}
                        {t.remediations.cache_ttl_seconds_override && (
                          <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/25">
                            TTL {t.remediations.cache_ttl_seconds_override}s
                          </span>
                        )}
                        {t.remediations.backup_route_provisioned && (
                          <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/25">
                            Fast-Path Route
                          </span>
                        )}
                        {t.remediations.throttled && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/25">
                            Throttled ({t.rate_limit_rpm} RPM)
                          </span>
                        )}
                      </div>
                    </td>

                    {/* Live RPS / RPM */}
                    <td className="py-3.5 px-3 text-right font-mono tabular-metric whitespace-nowrap">
                      <div className="text-sm font-semibold text-slate-100">
                        {t.live_rps.toFixed(2)} req/s
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {t.current_rpm} / {t.rate_limit_rpm} RPM
                      </div>
                    </td>

                    {/* p95 Latency vs SLA Target */}
                    <td className="py-3.5 px-3 font-mono tabular-metric whitespace-nowrap">
                      <div className="flex items-center gap-2">
                        <span
                          className={
                            p95OverSla
                              ? "text-rose-400 font-semibold"
                              : "text-emerald-400 font-semibold"
                          }
                        >
                          {t.p95_latency_ms.toFixed(1)}ms
                        </span>
                        <span className="text-slate-500">/ {t.sla_latency_ms.toFixed(0)}ms SLA</span>
                      </div>
                      <div className="mt-1 text-[11px] text-slate-400">
                        SLA Compliance:{" "}
                        <span
                          className={
                            t.sla_compliance_pct < 99
                              ? "text-amber-300"
                              : "text-emerald-400"
                          }
                        >
                          {t.sla_compliance_pct.toFixed(1)}%
                        </span>
                      </div>
                    </td>

                    {/* Token Quota & Budget Burn Progress Bars */}
                    <td className="py-3.5 px-3">
                      <div className="space-y-2">
                        <div>
                          <div className="flex justify-between text-[10px] font-mono mb-1">
                            <span className="text-slate-400">
                              Tokens: {t.tokens_used.toLocaleString()} / {t.token_quota.toLocaleString()}
                            </span>
                            <span className="text-slate-200 tabular-metric">
                              {t.quota_utilization_pct.toFixed(1)}%
                            </span>
                          </div>
                          <div className="h-1.5 w-full rounded-full bg-white/[0.07] overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all duration-300 ${
                                t.quota_utilization_pct >= 80
                                  ? "bg-rose-400"
                                  : isCrunch
                                  ? "bg-amber-400"
                                  : "bg-emerald-400"
                              }`}
                              style={{
                                width: `${Math.min(100, Math.max(2, t.quota_utilization_pct))}%`,
                              }}
                            />
                          </div>
                        </div>

                        <div className="flex justify-between text-[10px] font-mono text-slate-500">
                          <span>
                            Budget: ${t.monthly_spend_usd.toFixed(4)} / ${t.monthly_budget_usd.toFixed(0)}
                          </span>
                          <span>{t.total_requests} reqs</span>
                        </div>
                      </div>
                    </td>

                    {/* Predicted Time-to-Quota-Exhaustion */}
                    <td className="py-3.5 px-3.5 text-right font-mono tabular-metric whitespace-nowrap">
                      {isCrunch ? (
                        <div className="inline-flex flex-col items-end">
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30 text-xs font-semibold">
                            <AlertTriangle className="h-3.5 w-3.5" />
                            {breachMins !== null && breachMins !== undefined
                              ? `~${breachMins.toFixed(1)} min`
                              : "CRUNCH"}
                          </span>
                          <span className="text-[10px] text-slate-400 mt-1">
                            {fc?.blended_tokens_per_min.toFixed(0)} tok/min (R²={fc?.regression_r2.toFixed(2)})
                          </span>
                        </div>
                      ) : (
                        <div className="inline-flex flex-col items-end">
                          <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 text-[11px] font-semibold">
                            &gt; 60 min (Healthy)
                          </span>
                          <span className="text-[10px] text-slate-500 mt-1">
                            {fc && fc.sample_count >= 3
                              ? `${fc.blended_tokens_per_min.toFixed(0)} tok/min`
                              : "Nominal burn"}
                          </span>
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 3: Autonomous Incident & Runbook Ledger (Click to Open Post-Mortem Drawer) */}
      <section
        id="msp-incident-ledger"
        aria-label="Autonomous Incident and Runbook Ledger"
        className="aegis-panel p-4 space-y-3"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-3">
          <div className="flex items-center gap-2">
            <FileWarning className="h-4 w-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-slate-100 tracking-tight">
              Autonomous Incident Triage &amp; Executed Runbooks
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Click any incident row to inspect Root-Cause Post-Mortem &amp; Remediation Timeline
          </span>
        </div>

        {incidents.length === 0 ? (
          <div className="py-10 text-center rounded-lg bg-[#090c11] border border-white/[0.04] px-4">
            <p className="text-xs font-medium text-slate-300">
              No MSP tenant incidents triggered yet
            </p>
            <p className="text-[11px] text-slate-500 mt-1 max-w-lg mx-auto">
              Click <span className="text-slate-200 font-mono">Simulate Traffic Surge (`finbank-prod`)</span>{" "}
              above to watch the Predictive Forecaster detect an upcoming quota crunch and execute a
              zero-touch remediation runbook before any user sees an error.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-2.5">
            {incidents.map((inc) => {
              const pillStyle =
                inc.trigger_type === "RATE_LIMIT_429_BURST"
                  ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
                  : inc.trigger_type === "CAPACITY_CRUNCH_WARNING"
                  ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
                  : "bg-sky-500/15 text-sky-300 border-sky-500/30";

              return (
                <button
                  key={inc.incident_id}
                  id={`incident-card-${inc.incident_id}`}
                  type="button"
                  onClick={() => setSelectedIncident(inc)}
                  className="w-full text-left rounded-lg bg-[#090c12] hover:bg-[#101621] border border-white/[0.07] hover:border-white/[0.18] p-3.5 transition-all flex flex-col sm:flex-row sm:items-center justify-between gap-3 group"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
                      <span className={`px-2 py-0.5 rounded border font-semibold ${pillStyle}`}>
                        {inc.trigger_type}
                      </span>
                      <span className="text-slate-200 font-semibold">{inc.tenant_id}</span>
                      <span className="text-slate-500">• {inc.incident_id}</span>
                      <span className="text-slate-500 flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {new Date(inc.timestamp * 1000).toLocaleTimeString()}
                      </span>
                    </div>
                    <p className="text-xs text-slate-200 line-clamp-1">
                      {inc.remediation_executed}
                    </p>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-xs font-mono px-2.5 py-1 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 tabular-metric">
                      +{inc.estimated_sla_downtime_prevented_minutes.toFixed(1)}m SLA saved
                    </span>
                    <span className="text-xs font-mono text-slate-400 group-hover:text-slate-100 flex items-center gap-0.5">
                      Post-Mortem
                      <ChevronRight className="h-4 w-4" />
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* Slide-Over Incident Post-Mortem Drawer */}
      <IncidentPostMortemDrawer
        incident={selectedIncident}
        onClose={() => setSelectedIncident(null)}
      />
    </div>
  );
}
