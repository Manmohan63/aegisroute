"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  Building2,
  CheckCircle2,
  FileCheck2,
  LayoutDashboard,
  RotateCcw,
  Shield,
  ShieldAlert,
  WifiOff,
} from "lucide-react";
import {
  fetchAgentLogs,
  fetchAuditChainStatus,
  fetchGatewayMetrics,
  fetchGuardrailPolicies,
  fetchMspIncidents,
  fetchMspTenants,
  GATEWAY_TARGET_URL,
  replayRecordedTrace,
  resetDemoState,
} from "@/lib/api";
import {
  AgentLogsResponse,
  AuditChainStatusResponse,
  GuardrailPoliciesResponse,
  MetricsResponse,
  MspIncidentsResponse,
  MspTenantsResponse,
  ReplayTraceResponse,
} from "@/types/aegis";
import { KpiStrip } from "@/components/KpiStrip";
import { DemoPlayground } from "@/components/DemoPlayground";
import { LatencyCostChart } from "@/components/LatencyCostChart";
import { ActivityAndInspector } from "@/components/ActivityAndInspector";
import { MspOperationsView } from "@/components/MspOperationsView";
import { RedTeamGuardrailsView } from "@/components/RedTeamGuardrailsView";
import { AuditProofDrawer } from "@/components/AuditProofDrawer";

type ActiveTab = "gateway" | "msp" | "redteam";

export default function AegisRouteDashboardPage() {
  const [activeTab, setActiveTab] = useState<ActiveTab>("gateway");
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [agentLogs, setAgentLogs] = useState<AgentLogsResponse | null>(null);
  const [mspTenants, setMspTenants] = useState<MspTenantsResponse | null>(null);
  const [mspIncidents, setMspIncidents] = useState<MspIncidentsResponse | null>(null);
  const [guardrailPolicies, setGuardrailPolicies] =
    useState<GuardrailPoliciesResponse | null>(null);
  const [auditStatus, setAuditStatus] = useState<AuditChainStatusResponse | null>(null);
  const [auditDrawerOpen, setAuditDrawerOpen] = useState<boolean>(false);
  const [replayResult, setReplayResult] = useState<ReplayTraceResponse | null>(null);
  const [replayingTraceId, setReplayingTraceId] = useState<string | null>(null);
  const [connected, setConnected] = useState<boolean>(true);
  const [resetting, setResetting] = useState<boolean>(false);

  const syncTelemetry = useCallback(async () => {
    try {
      const [
        metricsData,
        agentData,
        tenantsData,
        incidentsData,
        guardrailsData,
        auditData,
      ] = await Promise.all([
        fetchGatewayMetrics(),
        fetchAgentLogs(),
        fetchMspTenants(),
        fetchMspIncidents(),
        fetchGuardrailPolicies(),
        fetchAuditChainStatus(),
      ]);
      setMetrics(metricsData);
      setAgentLogs(agentData);
      setMspTenants(tenantsData);
      setMspIncidents(incidentsData);
      setGuardrailPolicies(guardrailsData);
      setAuditStatus(auditData);
      setConnected(true);
    } catch {
      setConnected(false);
    }
  }, []);

  // Poll live telemetry every 2,000ms across Gateway, MSP, Guardrails & Audit Chain
  useEffect(() => {
    syncTelemetry();
    const timer = setInterval(syncTelemetry, 2000);
    return () => clearInterval(timer);
  }, [syncTelemetry]);

  const handleResetDemo = async () => {
    setResetting(true);
    try {
      await resetDemoState(true);
      await syncTelemetry();
    } finally {
      setResetting(false);
    }
  };

  const handleReplayTrace = async (traceId: string) => {
    setReplayingTraceId(traceId);
    setAuditDrawerOpen(true);
    try {
      const res = await replayRecordedTrace(traceId);
      setReplayResult(res);
      await syncTelemetry();
    } finally {
      setReplayingTraceId(null);
    }
  };

  const policies = agentLogs?.active_policies ?? metrics?.active_agent_policies;
  const groqChaosActive = Boolean(metrics?.chaos_state?.groq?.enabled);
  const mspIncidentCount = mspIncidents?.total_incidents ?? 0;
  const disabledGuardrailCount =
    guardrailPolicies?.rules.filter((r) => !r.enabled).length ?? 0;
  const chainVerified = auditStatus?.chain_verified ?? true;

  return (
    <div className="min-h-screen flex flex-col bg-[#080a0d] text-slate-100">
      {/* Compact Command-Center Top Bar with View Switcher */}
      <header className="border-b border-white/[0.07] bg-[#0b0e14]/90 backdrop-blur sticky top-0 z-30">
        <div className="max-w-[1600px] mx-auto px-4 sm:px-6 min-h-14 py-2 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-4 min-w-0 flex-wrap">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="h-8 w-8 rounded-lg bg-emerald-500/15 border border-emerald-500/25 flex items-center justify-center text-emerald-400 shrink-0">
                <Shield className="h-4 w-4" />
              </div>
              <h1 className="text-sm sm:text-base font-semibold tracking-tight text-slate-50 truncate">
                AegisRoute
              </h1>
            </div>

            {/* Segmented Tab Switcher */}
            <nav
              aria-label="Primary Control Plane Views"
              className="flex items-center p-1 rounded-lg bg-[#07090d] border border-white/[0.07] overflow-x-auto"
            >
              <button
                id="tab-gateway-command"
                type="button"
                onClick={() => setActiveTab("gateway")}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap transition-colors ${
                  activeTab === "gateway"
                    ? "bg-slate-100 text-slate-950 font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <LayoutDashboard className="h-3.5 w-3.5" />
                <span>Gateway Command Center</span>
              </button>

              <button
                id="tab-msp-operations"
                type="button"
                onClick={() => setActiveTab("msp")}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap transition-colors ${
                  activeTab === "msp"
                    ? "bg-slate-100 text-slate-950 font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <Building2 className="h-3.5 w-3.5" />
                <span>MSP Operations</span>
                {mspIncidentCount > 0 && (
                  <span
                    className={`text-[10px] font-mono px-1.5 py-0.2 rounded-full tabular-metric ${
                      activeTab === "msp"
                        ? "bg-amber-500 text-slate-950 font-bold"
                        : "bg-amber-500/20 text-amber-300"
                    }`}
                  >
                    {mspIncidentCount}
                  </span>
                )}
              </button>

              <button
                id="tab-redteam-guardrails"
                type="button"
                onClick={() => setActiveTab("redteam")}
                className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium whitespace-nowrap transition-colors ${
                  activeTab === "redteam"
                    ? "bg-slate-100 text-slate-950 font-semibold"
                    : "text-slate-400 hover:text-slate-200"
                }`}
              >
                <ShieldAlert className="h-3.5 w-3.5" />
                <span>Red-Team &amp; Agent Guardrails</span>
                {disabledGuardrailCount > 0 && (
                  <span
                    className={`text-[10px] font-mono px-1.5 py-0.2 rounded-full tabular-metric ${
                      activeTab === "redteam"
                        ? "bg-rose-500 text-white font-bold"
                        : "bg-rose-500/20 text-rose-300"
                    }`}
                  >
                    {disabledGuardrailCount} OFF
                  </span>
                )}
              </button>
            </nav>
          </div>

          {/* Right Status, Audit Proof Badge & Demo Reset Controls */}
          <div className="flex items-center gap-2 shrink-0">
            {policies?.high_alert_mode && (
              <span className="hidden 2xl:inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-rose-500/15 text-rose-300 border border-rose-500/30">
                HIGH ALERT (0.55)
              </span>
            )}
            {policies?.aggressive_caching_mode && (
              <span className="hidden 2xl:inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">
                AGGRESSIVE CACHE (0.89)
              </span>
            )}

            {/* Compact Audit Proof & Replay Badge */}
            <button
              id="btn-audit-proof-drawer"
              type="button"
              onClick={() => setAuditDrawerOpen(true)}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors ${
                chainVerified
                  ? "bg-emerald-500/10 hover:bg-emerald-500/20 border-emerald-500/30 text-emerald-300"
                  : "bg-rose-500/15 hover:bg-rose-500/25 border-rose-500/40 text-rose-300"
              }`}
              title="Inspect SHA-256 hash-chained audit trail and replay any trace offline"
            >
              <FileCheck2 className="h-3.5 w-3.5 shrink-0" />
              <span>{chainVerified ? "Chain Verified ✓" : "Chain Tampered !"}</span>
              {auditStatus && (
                <span className="hidden sm:inline text-[10px] text-slate-400 tabular-metric">
                  #{auditStatus.total_events}
                </span>
              )}
            </button>

            <div
              id="gateway-connection-status"
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#111620] border border-white/[0.07] text-[11px] font-mono"
            >
              {connected ? (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="text-slate-300 hidden xl:inline">{GATEWAY_TARGET_URL}</span>
                  <span className="text-emerald-400">• 2s LIVE</span>
                </>
              ) : (
                <>
                  <WifiOff className="h-3.5 w-3.5 text-rose-400" />
                  <span className="text-rose-400">Backend Offline</span>
                </>
              )}
            </div>

            <button
              id="btn-reset-demo-state"
              type="button"
              disabled={resetting}
              onClick={handleResetDemo}
              className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-[#121822] hover:bg-[#19212f] border border-white/[0.09] text-xs font-medium text-slate-200 transition-colors disabled:opacity-50"
              title="Reset autonomous SRE triggers, MSP tenant ledgers, guardrail rules, circuit breakers, and metrics before a demo"
            >
              <RotateCcw className={`h-3.5 w-3.5 ${resetting ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Reset Demo</span>
            </button>
          </div>
        </div>
      </header>

      {/* Active View Content */}
      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-6 py-4 flex flex-col gap-3.5">
        {activeTab === "gateway" ? (
          <>
            <KpiStrip metrics={metrics} agentLogs={agentLogs} />
            <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5 flex-1">
              <div className="xl:col-span-4 flex flex-col">
                <DemoPlayground
                  groqChaosActive={groqChaosActive}
                  onActionComplete={syncTelemetry}
                />
              </div>
              <div className="xl:col-span-8 flex flex-col gap-3.5">
                <LatencyCostChart timeSeries={metrics?.time_series ?? []} />
                <ActivityAndInspector
                  agentLogs={agentLogs}
                  gatewayActions={metrics?.autonomous_agent_actions ?? []}
                  timeSeries={metrics?.time_series ?? []}
                  replayingTraceId={replayingTraceId}
                  onReplayTrace={handleReplayTrace}
                />
              </div>
            </div>
          </>
        ) : activeTab === "msp" ? (
          <MspOperationsView
            tenantsData={mspTenants}
            incidentsData={mspIncidents}
            onRefresh={syncTelemetry}
          />
        ) : (
          <RedTeamGuardrailsView
            guardrailPolicies={guardrailPolicies}
            onRefresh={syncTelemetry}
          />
        )}
      </main>

      <AuditProofDrawer
        open={auditDrawerOpen}
        auditStatus={auditStatus}
        replayResult={replayResult}
        replayingTraceId={replayingTraceId}
        onReplayTrace={handleReplayTrace}
        onClose={() => setAuditDrawerOpen(false)}
      />
    </div>
  );
}
