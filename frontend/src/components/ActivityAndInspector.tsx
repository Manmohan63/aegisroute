"use client";

import React, { useMemo, useState } from "react";
import {
  Bot,
  FileSearch,
  Filter,
  Loader2,
  Play,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import {
  AgentLogsResponse,
  AutonomousAgentAction,
  RequestBadgeType,
  RequestLogEntry,
} from "@/types/aegis";

interface ActivityAndInspectorProps {
  agentLogs: AgentLogsResponse | null;
  gatewayActions: AutonomousAgentAction[];
  timeSeries: RequestLogEntry[];
  replayingTraceId?: string | null;
  onReplayTrace?: (traceId: string) => void;
}

function classifyRequestBadge(entry: RequestLogEntry): RequestBadgeType {
  if (entry.cache_status === "BLOCKED" || entry.status_code === 403) {
    return "BLOCKED";
  }
  if (entry.cache_status === "HIT") {
    return "CACHE HIT";
  }
  if (entry.failover) {
    return "FAILOVER";
  }
  return "ROUTED";
}

function badgeStyles(badge: RequestBadgeType): string {
  switch (badge) {
    case "CACHE HIT":
      return "bg-emerald-500/15 text-emerald-400 border-emerald-500/25";
    case "FAILOVER":
      return "bg-amber-500/15 text-amber-300 border-amber-500/25";
    case "BLOCKED":
      return "bg-rose-500/15 text-rose-400 border-rose-500/30";
    case "ROUTED":
    default:
      return "bg-sky-500/15 text-sky-400 border-sky-500/25";
  }
}

const FILTER_OPTIONS: Array<"ALL" | RequestBadgeType> = [
  "ALL",
  "CACHE HIT",
  "ROUTED",
  "FAILOVER",
  "BLOCKED",
];

export function ActivityAndInspector({
  agentLogs,
  gatewayActions,
  timeSeries,
  replayingTraceId,
  onReplayTrace,
}: ActivityAndInspectorProps) {
  const [selectedBadge, setSelectedBadge] = useState<"ALL" | RequestBadgeType>("ALL");
  const [searchTerm, setSearchTerm] = useState<string>("");

  const filteredRequests = useMemo(() => {
    const reversed = [...timeSeries].reverse();
    return reversed.filter((entry) => {
      const badge = classifyRequestBadge(entry);
      if (selectedBadge !== "ALL" && badge !== selectedBadge) {
        return false;
      }
      if (
        searchTerm.trim() &&
        !entry.prompt_preview.toLowerCase().includes(searchTerm.toLowerCase()) &&
        !entry.model.toLowerCase().includes(searchTerm.toLowerCase())
      ) {
        return false;
      }
      return true;
    });
  }, [timeSeries, selectedBadge, searchTerm]);

  const incidentCards = agentLogs?.incident_cards ?? [];
  const sreDecisionLogs = agentLogs?.logs ?? [];

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-3.5 flex-1">
      {/* Autonomous Agent Activity Feed (5 cols on lg) */}
      <section
        id="agent-activity-feed"
        aria-label="Autonomous Agent Activity Feed"
        className="aegis-panel p-4 lg:col-span-5 flex flex-col gap-3 min-h-[390px] max-h-[440px]"
      >
        <div className="flex items-center justify-between border-b border-white/[0.06] pb-2.5">
          <div className="flex items-center gap-2">
            <Bot className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-slate-100 tracking-tight">
              Autonomous SRE & Security Feed
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400 tabular-metric">
            {agentLogs?.agent_running ? "LIVE" : "IDLE"} • Cycle #{agentLogs?.inspection_cycles ?? 0}
          </span>
        </div>

        <div className="flex-1 overflow-y-auto space-y-2 pr-1">
          {/* Render Incident Root-Cause Cards (Trigger A) first when present */}
          {incidentCards.map((card) => (
            <div
              key={card.incident_id}
              className="rounded-lg bg-rose-500/[0.07] border border-rose-500/25 p-2.5 space-y-1"
            >
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-rose-300 font-semibold flex items-center gap-1">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  ROOT-CAUSE CARD ({card.degraded_provider.toUpperCase()})
                </span>
                <span className="text-slate-400">
                  err {card.observed_error_rate_pct}% • p95 {card.observed_p95_latency_ms}ms
                </span>
              </div>
              <p className="text-xs text-slate-200 leading-snug">{card.anomaly_summary}</p>
              <p className="text-[11px] text-emerald-300 font-mono">{card.action_taken}</p>
            </div>
          ))}

          {/* Render SRE Trigger B / C Decision Logs */}
          {sreDecisionLogs
            .filter((d) => d.trigger !== "TRIGGER_A_UPSTREAM_DEGRADATION")
            .map((decision) => (
              <div
                key={decision.id}
                className="rounded-lg bg-amber-500/[0.07] border border-amber-500/25 p-2.5 space-y-1"
              >
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-amber-300 font-semibold flex items-center gap-1">
                    <Wrench className="h-3 w-3" />
                    {decision.trigger.replace("TRIGGER_", "TRIG ")}
                  </span>
                  <span className="text-slate-500">
                    {new Date(decision.timestamp * 1000).toLocaleTimeString()}
                  </span>
                </div>
                <p className="text-xs font-medium text-slate-100">{decision.title}</p>
                <p className="text-[11px] text-slate-300 leading-snug">{decision.action_taken}</p>
              </div>
            ))}

          {/* Render Real-Time Gateway Actions */}
          {gatewayActions.length === 0 && incidentCards.length === 0 ? (
            <div className="h-44 flex flex-col items-center justify-center text-center px-3 text-slate-500">
              <p className="text-xs text-slate-300 font-medium">
                Autonomous Watchdog Monitoring Active
              </p>
              <p className="text-[11px] text-slate-500 mt-1">
                Inspecting last 50 events every 5s for &gt;30% error spikes, &ge;3/min jailbreak
                waves, and 3x prompt token jumps.
              </p>
            </div>
          ) : (
            gatewayActions.slice(0, 20).map((act) => {
              const sevColor =
                act.severity === "critical"
                  ? "text-rose-400 bg-rose-500/10"
                  : act.severity === "warning"
                  ? "text-amber-400 bg-amber-500/10"
                  : "text-emerald-400 bg-emerald-500/10";

              return (
                <div
                  key={act.id}
                  className="rounded-md bg-[#090c11] border border-white/[0.05] p-2.5 space-y-1"
                >
                  <div className="flex items-center justify-between text-[10px] font-mono">
                    <span className={`px-1.5 py-0.5 rounded font-semibold ${sevColor}`}>
                      {act.agent}
                    </span>
                    <span className="text-slate-500">
                      {new Date(act.timestamp * 1000).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{act.description}</p>
                </div>
              );
            })
          )}
        </div>
      </section>

      {/* Filterable Request Inspector Table (7 cols on lg) */}
      <section
        id="request-inspector"
        aria-label="Filterable Request Inspector"
        className="aegis-panel p-4 lg:col-span-7 flex flex-col gap-3 min-h-[390px] max-h-[440px]"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.06] pb-2.5">
          <div className="flex items-center gap-2">
            <FileSearch className="h-4 w-4 text-sky-400" />
            <h2 className="text-sm font-semibold text-slate-100 tracking-tight">
              Live Request Inspector
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {FILTER_OPTIONS.map((opt) => {
              const active = selectedBadge === opt;
              return (
                <button
                  key={opt}
                  id={`filter-tab-${opt.toLowerCase().replace(/\s+/g, "-")}`}
                  type="button"
                  onClick={() => setSelectedBadge(opt)}
                  className={`text-[10px] font-mono px-2 py-1 rounded transition-colors ${
                    active
                      ? "bg-slate-100 text-slate-950 font-semibold"
                      : "bg-[#090c11] text-slate-400 hover:text-slate-200 border border-white/[0.06]"
                  }`}
                >
                  {opt}
                </button>
              );
            })}
          </div>
        </div>

        {/* Search input */}
        <div className="relative">
          <Filter className="h-3.5 w-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            id="inspector-search-input"
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Filter sanitized prompt preview or target model..."
            className="w-full rounded-md bg-[#080b10] border border-white/[0.07] focus:border-slate-500 focus:outline-none pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder:text-slate-600"
          />
        </div>

        {/* Requests Table */}
        <div className="flex-1 overflow-y-auto overflow-x-auto rounded-md border border-white/[0.05] bg-[#080b10]">
          <table className="w-full table-fixed text-left border-collapse">
            <thead className="sticky top-0 bg-[#0d121a] border-b border-white/[0.06] text-[10px] font-mono uppercase text-slate-400">
              <tr>
                <th className="py-2 px-2 w-[80px]">Status</th>
                <th className="py-2 px-2">Sanitized Prompt</th>
                <th className="py-2 px-2 w-[104px]">Model</th>
                <th className="py-2 px-2 w-[62px] text-right">Latency</th>
                <th className="py-2 px-2 w-[72px] text-right">Saved</th>
                <th className="py-2 px-2 w-[108px] text-right">Audit Replay</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.04] text-xs">
              {filteredRequests.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-12 text-center text-xs text-slate-500">
                    No matching gateway requests in current filter view.
                  </td>
                </tr>
              ) : (
                filteredRequests.map((req) => {
                  const badge = classifyRequestBadge(req);
                  const isReplaying = replayingTraceId === req.id;
                  return (
                    <tr
                      key={req.id}
                      className="hover:bg-white/[0.02] transition-colors font-mono text-[11px]"
                    >
                      <td className="py-2 px-2 whitespace-nowrap">
                        <span
                          className={`inline-block px-1.5 py-0.5 rounded border text-[9.5px] font-semibold ${badgeStyles(
                            badge
                          )}`}
                        >
                          {badge}
                        </span>
                      </td>
                      <td
                        className="py-2 px-2 font-sans text-xs text-slate-200 truncate"
                        title={req.prompt_preview}
                      >
                        {req.prompt_preview}
                      </td>
                      <td
                        className="py-2 px-2 text-slate-400 truncate"
                        title={req.model}
                      >
                        {req.model
                          .replace("groq/", "")
                          .replace("gemini/", "")
                          .replace("security-firewall/", "")
                          .replace("tool-firewall/", "")}
                      </td>
                      <td className="py-2 px-2 text-right text-slate-200 whitespace-nowrap tabular-metric">
                        {req.latency_ms.toFixed(1)}ms
                      </td>
                      <td className="py-2 px-2 text-right text-emerald-400 whitespace-nowrap tabular-metric">
                        ${req.cost_saved_usd.toFixed(4)}
                      </td>
                      <td className="py-2 px-2 text-right whitespace-nowrap">
                        <button
                          id={`btn-replay-${req.id}`}
                          type="button"
                          disabled={isReplaying || !onReplayTrace}
                          onClick={() => onReplayTrace && onReplayTrace(req.id)}
                          className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#131924] hover:bg-[#1b2434] border border-white/[0.09] text-[10px] font-mono text-slate-200 transition-colors disabled:opacity-50"
                          title={
                            req.audit_hash
                              ? `SHA-256: ${req.audit_hash}`
                              : `Deterministically replay ${req.id} offline`
                          }
                        >
                          {isReplaying ? (
                            <Loader2 className="h-2.5 w-2.5 animate-spin" />
                          ) : (
                            <Play className="h-2.5 w-2.5 text-emerald-400 fill-current" />
                          )}
                          <span>Replay Offline</span>
                        </button>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
