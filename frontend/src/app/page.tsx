"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  RotateCcw,
  Shield,
  WifiOff,
} from "lucide-react";
import {
  fetchAgentLogs,
  fetchGatewayMetrics,
  GATEWAY_TARGET_URL,
  resetDemoState,
} from "@/lib/api";
import { AgentLogsResponse, MetricsResponse } from "@/types/aegis";
import { KpiStrip } from "@/components/KpiStrip";
import { DemoPlayground } from "@/components/DemoPlayground";
import { LatencyCostChart } from "@/components/LatencyCostChart";
import { ActivityAndInspector } from "@/components/ActivityAndInspector";

export default function AegisRouteDashboardPage() {
  const [metrics, setMetrics] = useState<MetricsResponse | null>(null);
  const [agentLogs, setAgentLogs] = useState<AgentLogsResponse | null>(null);
  const [connected, setConnected] = useState<boolean>(true);
  const [resetting, setResetting] = useState<boolean>(false);

  const syncTelemetry = useCallback(async () => {
    try {
      const [metricsData, agentData] = await Promise.all([
        fetchGatewayMetrics(),
        fetchAgentLogs(),
      ]);
      setMetrics(metricsData);
      setAgentLogs(agentData);
      setConnected(true);
    } catch {
      setConnected(false);
    }
  }, []);

  // Poll live telemetry every 2,000ms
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

  const policies = agentLogs?.active_policies ?? metrics?.active_agent_policies;
  const groqChaosActive = Boolean(metrics?.chaos_state?.groq?.enabled);

  return (
    <div className="min-h-screen flex flex-col bg-[#080a0d] text-slate-100">
      {/* Compact Command-Center Top Bar */}
      <header className="border-b border-white/[0.07] bg-[#0b0e14]/90 backdrop-blur sticky top-0 z-30">
        <div className="max-w-[1600px] mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="h-8 w-8 rounded-lg bg-emerald-500/15 border border-emerald-500/25 flex items-center justify-center text-emerald-400 shrink-0">
              <Shield className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-2.5">
                <h1 className="text-sm sm:text-base font-semibold tracking-tight text-slate-50 truncate">
                  AegisRoute
                </h1>
                <span className="hidden md:inline-block text-[11px] font-mono text-slate-400 border-l border-white/[0.1] pl-2.5">
                  AI Gateway & Autonomous Security Firewall
                </span>
              </div>
            </div>
          </div>

          {/* Right Status & Demo Reset Controls */}
          <div className="flex items-center gap-2.5 shrink-0">
            {policies?.high_alert_mode && (
              <span className="hidden sm:inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-rose-500/15 text-rose-300 border border-rose-500/30">
                HIGH ALERT (0.55)
              </span>
            )}
            {policies?.aggressive_caching_mode && (
              <span className="hidden sm:inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">
                AGGRESSIVE CACHE (0.89)
              </span>
            )}

            <div
              id="gateway-connection-status"
              className="flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#111620] border border-white/[0.07] text-[11px] font-mono"
            >
              {connected ? (
                <>
                  <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                  <span className="text-slate-300 hidden sm:inline">{GATEWAY_TARGET_URL}</span>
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
              title="Reset autonomous SRE triggers, circuit breakers, cache, and metrics before a demo"
            >
              <RotateCcw className={`h-3.5 w-3.5 ${resetting ? "animate-spin" : ""}`} />
              <span className="hidden sm:inline">Reset Demo</span>
            </button>
          </div>
        </div>
      </header>

      {/* Single-Screen Command Center Body */}
      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-6 py-4 flex flex-col gap-3.5">
        {/* Section 1: Top KPI Strip (4 Live Cards) */}
        <KpiStrip metrics={metrics} agentLogs={agentLogs} />

        {/* Sections 2, 3, 4: Interactive Playground + Chart + Autonomous Feed & Request Inspector */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-3.5 flex-1">
          {/* Left Panel (4 cols): Live Stage Demo Playground */}
          <div className="xl:col-span-4 flex flex-col">
            <DemoPlayground
              groqChaosActive={groqChaosActive}
              onActionComplete={syncTelemetry}
            />
          </div>

          {/* Center/Right Panels (8 cols): Latency/Cost Chart + Agent Feed & Request Inspector */}
          <div className="xl:col-span-8 flex flex-col gap-3.5">
            <LatencyCostChart timeSeries={metrics?.time_series ?? []} />
            <ActivityAndInspector
              agentLogs={agentLogs}
              gatewayActions={metrics?.autonomous_agent_actions ?? []}
              timeSeries={metrics?.time_series ?? []}
            />
          </div>
        </div>
      </main>
    </div>
  );
}
