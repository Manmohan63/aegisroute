"use client";

import React, { useEffect, useState } from "react";
import {
  Check,
  Clock,
  Copy,
  FileText,
  GitCommit,
  ShieldCheck,
  Wrench,
  X,
} from "lucide-react";
import { MspIncidentReport } from "@/types/aegis";

interface IncidentPostMortemDrawerProps {
  incident: MspIncidentReport | null;
  onClose: () => void;
}

export function IncidentPostMortemDrawer({
  incident,
  onClose,
}: IncidentPostMortemDrawerProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    if (incident) {
      window.addEventListener("keydown", onKeyDown);
    }
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [incident, onClose]);

  if (!incident) return null;

  const copyMarkdown = async () => {
    await navigator.clipboard.writeText(incident.markdown_report);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const triggerBadge =
    incident.trigger_type === "RATE_LIMIT_429_BURST"
      ? "bg-rose-500/15 text-rose-300 border-rose-500/30"
      : incident.trigger_type === "CAPACITY_CRUNCH_WARNING"
      ? "bg-amber-500/15 text-amber-300 border-amber-500/30"
      : "bg-sky-500/15 text-sky-300 border-sky-500/30";

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-xs"
      onClick={onClose}
    >
      <aside
        id="incident-postmortem-drawer"
        role="dialog"
        aria-modal="true"
        aria-label={`Incident Post-Mortem ${incident.incident_id}`}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-2xl bg-[#0b0f16] border-l border-white/[0.1] h-full flex flex-col shadow-2xl overflow-hidden"
      >
        {/* Drawer Header */}
        <div className="px-6 py-4 border-b border-white/[0.08] bg-[#0e131d] flex items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-xs font-mono font-semibold text-slate-300">
                {incident.incident_id}
              </span>
              <span
                className={`text-[10px] font-mono font-semibold px-2 py-0.5 rounded border ${triggerBadge}`}
              >
                {incident.trigger_type}
              </span>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-white/[0.06] text-slate-200">
                Tenant: {incident.tenant_id}
              </span>
            </div>
            <h2 className="text-base font-semibold text-slate-50 tracking-tight">
              Autonomous Incident Post-Mortem & Remediation Timeline
            </h2>
            <p className="text-[11px] font-mono text-slate-400">
              Executed at {new Date(incident.timestamp * 1000).toLocaleString()} UTC-local
            </p>
          </div>

          <button
            id="btn-close-postmortem"
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg bg-white/[0.05] hover:bg-white/[0.1] text-slate-300 transition-colors"
            aria-label="Close Incident Post-Mortem Drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5">
          {/* SLA Downtime Prevented Highlight Card */}
          <div className="rounded-xl bg-emerald-500/[0.08] border border-emerald-500/25 p-4 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="h-9 w-9 rounded-lg bg-emerald-500/15 flex items-center justify-center text-emerald-400 shrink-0">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div>
                <p className="text-xs font-medium uppercase tracking-wider text-emerald-300">
                  Estimated SLA Downtime Prevented
                </p>
                <p className="text-xs text-slate-300 mt-0.5">
                  Zero-touch runbook mitigated impact prior to customer SLA violation.
                </p>
              </div>
            </div>
            <span className="text-2xl font-mono font-bold text-emerald-400 tabular-metric shrink-0">
              {incident.estimated_sla_downtime_prevented_minutes.toFixed(1)} min
            </span>
          </div>

          {/* Root Cause Correlation */}
          <div className="aegis-subpanel p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                1. Root Cause Correlation
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                Source: <span className="text-sky-400">{incident.upstream_provider}</span>
              </span>
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              {incident.root_cause_correlation}
            </p>
            <div className="pt-1 flex flex-wrap items-center gap-2 text-[11px] font-mono">
              <span className="px-2 py-0.5 rounded bg-white/[0.05] text-slate-300">
                Prompt Cluster: &quot;{incident.dominant_prompt_cluster}&quot;
              </span>
              <span className="px-2 py-0.5 rounded bg-white/[0.05] text-slate-300">
                Client: {incident.tenant_id}
              </span>
            </div>
          </div>

          {/* Automated Remediation Timeline */}
          <div className="aegis-subpanel p-4 space-y-3">
            <div className="flex items-center gap-2">
              <Clock className="h-3.5 w-3.5 text-amber-400" />
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400">
                2. Automated Remediation Timeline
              </span>
            </div>

            <ol className="relative border-l border-white/[0.1] ml-2 space-y-3.5 pl-4">
              <li className="relative">
                <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-amber-400" />
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span className="text-amber-300 font-semibold">Signal Detection</span>
                  <span>T+0ms</span>
                </div>
                <p className="text-xs text-slate-300 mt-0.5">
                  Telemetry anomaly (`{incident.trigger_type}`) flagged on tenant `{incident.tenant_id}`.
                </p>
              </li>

              <li className="relative">
                <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-sky-400" />
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span className="text-sky-300 font-semibold">Root-Cause Correlation</span>
                  <span>T+3ms</span>
                </div>
                <p className="text-xs text-slate-300 mt-0.5">
                  Isolated dominant prompt signature `&quot;{incident.dominant_prompt_cluster}&quot;` via{" "}
                  `{incident.upstream_provider}`.
                </p>
              </li>

              <li className="relative">
                <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-emerald-400" />
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span className="text-emerald-300 font-semibold flex items-center gap-1">
                    <Wrench className="h-3 w-3" /> Runbook Mitigation Executed
                  </span>
                  <span>T+8ms</span>
                </div>
                <p className="text-xs text-slate-100 mt-0.5 leading-relaxed">
                  {incident.remediation_executed}
                </p>
              </li>

              <li className="relative">
                <span className="absolute -left-[21px] top-1 h-2.5 w-2.5 rounded-full bg-emerald-400" />
                <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                  <span className="text-emerald-400 font-semibold flex items-center gap-1">
                    <GitCommit className="h-3 w-3" /> SLA Verification
                  </span>
                  <span>T+11ms</span>
                </div>
                <p className="text-xs text-slate-300 mt-0.5">
                  Peer MSP tenants remained 100% isolated; `{incident.estimated_sla_downtime_prevented_minutes.toFixed(1)}` minutes of SLA downtime prevented.
                </p>
              </li>
            </ol>
          </div>

          {/* Raw Structured Markdown Report */}
          <div className="aegis-subpanel p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
                <FileText className="h-3.5 w-3.5 text-slate-400" />
                3. Exportable Markdown Incident Report
              </span>
              <button
                id="btn-copy-incident-markdown"
                type="button"
                onClick={copyMarkdown}
                className="flex items-center gap-1 text-[11px] font-mono px-2 py-1 rounded bg-white/[0.06] hover:bg-white/[0.12] text-slate-200 transition-colors"
              >
                {copied ? (
                  <>
                    <Check className="h-3 w-3 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    Copy Markdown
                  </>
                )}
              </button>
            </div>
            <pre className="rounded-lg bg-[#07090d] border border-white/[0.06] p-3 text-[11px] font-mono text-slate-300 whitespace-pre-wrap leading-relaxed overflow-x-auto">
              {incident.markdown_report}
            </pre>
          </div>
        </div>
      </aside>
    </div>
  );
}
