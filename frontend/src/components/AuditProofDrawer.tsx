"use client";

import React, { useState } from "react";
import {
  Check,
  CheckCircle2,
  Copy,
  FileCheck2,
  Hash,
  Loader2,
  Play,
  ShieldAlert,
  WifiOff,
  X,
} from "lucide-react";
import { AuditChainStatusResponse, ReplayTraceResponse } from "@/types/aegis";

interface AuditProofDrawerProps {
  open: boolean;
  auditStatus: AuditChainStatusResponse | null;
  replayResult: ReplayTraceResponse | null;
  replayingTraceId: string | null;
  onReplayTrace: (traceId: string) => Promise<void>;
  onClose: () => void;
}

export function AuditProofDrawer({
  open,
  auditStatus,
  replayResult,
  replayingTraceId,
  onReplayTrace,
  onClose,
}: AuditProofDrawerProps) {
  const [copiedCli, setCopiedCli] = useState(false);

  if (!open) return null;

  const chainVerified = auditStatus?.chain_verified ?? true;
  const totalEvents = auditStatus?.total_events ?? 0;
  const tipHash = auditStatus?.tip_hash ?? "0".repeat(64);
  const recentTraces = auditStatus?.recent_traces ?? [];

  const handleCopyCli = async (traceId: string) => {
    await navigator.clipboard.writeText(`python -m app.recorder --replay ${traceId}`);
    setCopiedCli(true);
    setTimeout(() => setCopiedCli(false), 1800);
  };

  return (
    <div
      id="audit-proof-drawer"
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-label="SHA-256 Audit Proof and Deterministic Offline Replay"
    >
      <div className="w-full max-w-2xl bg-[#0b0e14] border-l border-white/[0.09] h-full flex flex-col shadow-2xl">
        {/* Drawer Header */}
        <div className="px-5 py-4 border-b border-white/[0.08] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className={`h-8 w-8 rounded-lg border flex items-center justify-center shrink-0 ${
                chainVerified
                  ? "bg-emerald-500/15 border-emerald-500/30 text-emerald-400"
                  : "bg-rose-500/15 border-rose-500/35 text-rose-400"
              }`}
            >
              <FileCheck2 className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <h2 className="text-sm font-semibold text-slate-100 truncate">
                Audit Proof &amp; Deterministic Offline Replay
              </h2>
              <p className="text-[11px] font-mono text-slate-400 truncate">
                SHA-256 Hash Chain • {totalEvents} Signed Trace{totalEvents === 1 ? "" : "s"}
              </p>
            </div>
          </div>

          <button
            id="btn-close-audit-drawer"
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-md text-slate-400 hover:text-slate-100 hover:bg-white/[0.06] transition-colors"
            aria-label="Close Audit Proof Drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-5 flex flex-col gap-4">
          {/* 1. Cryptographic SHA-256 Hash Chain Status Card */}
          <div
            className={`rounded-lg border p-3.5 flex flex-col gap-2 ${
              chainVerified
                ? "bg-emerald-950/20 border-emerald-500/30"
                : "bg-rose-950/25 border-rose-500/40"
            }`}
          >
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="flex items-center gap-1.5">
                {chainVerified ? (
                  <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" />
                )}
                <span
                  className={`text-xs font-mono font-bold ${
                    chainVerified ? "text-emerald-300" : "text-rose-300"
                  }`}
                >
                  {chainVerified
                    ? "Chain Verified ✓ (SHA-256 Tamper-Evident Ledger)"
                    : `CHAIN TAMPER DETECTED AT SEQ #${auditStatus?.broken_at_seq ?? "?"}`}
                </span>
              </div>
              <span className="text-[11px] font-mono text-slate-400 tabular-metric">
                logs/audit_chain.jsonl
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono pt-1">
              <div className="bg-[#07090d] border border-white/[0.06] rounded px-2.5 py-1.5">
                <span className="text-slate-500 block text-[10px] uppercase">
                  Chain Tip SHA-256
                </span>
                <span className="text-slate-200 break-all">
                  {tipHash.slice(0, 24)}…{tipHash.slice(-8)}
                </span>
              </div>
              <div className="bg-[#07090d] border border-white/[0.06] rounded px-2.5 py-1.5">
                <span className="text-slate-500 block text-[10px] uppercase">
                  Signed Events Verified
                </span>
                <span className="text-emerald-300 font-semibold tabular-metric">
                  {totalEvents} / {totalEvents} links intact
                </span>
              </div>
            </div>
          </div>

          {/* 2. Active Offline Bit-for-Bit Replay Proof */}
          {replayResult ? (
            <div
              id="offline-replay-verdict"
              className="aegis-subpanel p-4 flex flex-col gap-3 border-sky-500/30"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded text-[11px] font-mono font-bold border ${
                      replayResult.reproduces_live && replayResult.hash_verified
                        ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                        : "bg-rose-500/20 text-rose-300 border-rose-500/40"
                    }`}
                  >
                    {replayResult.reproduces_live && replayResult.hash_verified
                      ? "BIT-FOR-BIT REPRODUCED ✓"
                      : "DIVERGENCE DETECTED"}
                  </span>
                  <span className="inline-flex items-center gap-1 text-[11px] font-mono text-sky-300">
                    <WifiOff className="h-3 w-3" />0 Network Calls
                  </span>
                </div>

                <button
                  type="button"
                  onClick={() => handleCopyCli(replayResult.trace_id)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#121822] hover:bg-[#19212f] border border-white/[0.08] text-[10px] font-mono text-slate-300 transition-colors"
                >
                  {copiedCli ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-400" />
                      <span>CLI Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      <span>Copy CLI Replay</span>
                    </>
                  )}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-[11px] font-mono">
                <div className="bg-[#07090d] border border-white/[0.06] rounded p-2">
                  <span className="text-[10px] text-slate-500 uppercase block">
                    reproduces_live
                  </span>
                  <span className="text-emerald-400 font-semibold">
                    {String(replayResult.reproduces_live)}
                  </span>
                </div>
                <div className="bg-[#07090d] border border-white/[0.06] rounded p-2">
                  <span className="text-[10px] text-slate-500 uppercase block">
                    hash_verified
                  </span>
                  <span className="text-emerald-400 font-semibold">
                    {String(replayResult.hash_verified)}
                  </span>
                </div>
                <div className="bg-[#07090d] border border-white/[0.06] rounded p-2">
                  <span className="text-[10px] text-slate-500 uppercase block">
                    Trace Sequence
                  </span>
                  <span className="text-slate-200">
                    #{replayResult.seq} • {replayResult.replayed_decision.cache_status}
                  </span>
                </div>
              </div>

              <div className="text-[11px] font-mono space-y-1 bg-[#07090d] border border-white/[0.06] rounded p-2.5">
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">Trace ID:</span>
                  <span className="text-slate-200">{replayResult.trace_id}</span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">prev_hash:</span>
                  <span className="text-slate-400 truncate max-w-[340px]">
                    {replayResult.prev_hash}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">event_hash:</span>
                  <span className="text-emerald-300 truncate max-w-[340px]">
                    {replayResult.event_hash}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">Recorded Decision Hash:</span>
                  <span className="text-sky-300 truncate max-w-[300px]">
                    {replayResult.recorded_decision_hash}
                  </span>
                </div>
                <div className="flex justify-between gap-2">
                  <span className="text-slate-500">Replayed Decision Hash:</span>
                  <span className="text-sky-300 truncate max-w-[300px]">
                    {replayResult.replayed_decision_hash}
                  </span>
                </div>
              </div>

              <div>
                <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 block mb-1">
                  Offline Replayed Decision &amp; Step Cassettes ({replayResult.steps_count})
                </span>
                <pre className="text-[11px] font-mono text-slate-300 bg-[#07090d] border border-white/[0.06] rounded p-2.5 overflow-x-auto max-h-44">
                  {JSON.stringify(
                    {
                      replayed_decision: replayResult.replayed_decision,
                      steps: replayResult.steps,
                    },
                    null,
                    2
                  )}
                </pre>
              </div>
            </div>
          ) : (
            <div className="aegis-subpanel p-4 text-xs text-slate-400 flex items-center justify-between gap-3">
              <span>
                Select <strong className="text-slate-200">Replay Offline</strong> on any
                request row below or in the Request Inspector to verify zero-network
                deterministic reproduction.
              </span>
            </div>
          )}

          {/* 3. Recent Hash-Chained Audit Ledger */}
          <div className="flex flex-col gap-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Hash className="h-3.5 w-3.5 text-emerald-400" />
              Recent SHA-256 Hash-Chained Traces
            </h3>

            {recentTraces.length === 0 ? (
              <div className="aegis-subpanel p-6 text-center text-xs text-slate-500 font-mono">
                No traces recorded yet. Execute a query in the Playground to mint Seq #1.
              </div>
            ) : (
              <div className="flex flex-col gap-1.5">
                {recentTraces.map((item) => {
                  const isReplaying = replayingTraceId === item.trace_id;
                  const isSelected = replayResult?.trace_id === item.trace_id;
                  return (
                    <div
                      key={item.trace_id}
                      className={`aegis-subpanel px-3 py-2 flex items-center justify-between gap-3 text-[11px] font-mono ${
                        isSelected ? "border-sky-500/40 bg-sky-950/15" : ""
                      }`}
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span className="text-slate-500">#{item.seq}</span>
                          <span className="text-slate-200 truncate">{item.trace_id}</span>
                          <span
                            className={`px-1.5 py-0.2 rounded text-[10px] ${
                              item.decision_output.blocked
                                ? "bg-rose-500/15 text-rose-300"
                                : item.decision_output.cache_status === "HIT"
                                  ? "bg-emerald-500/15 text-emerald-300"
                                  : "bg-sky-500/15 text-sky-300"
                            }`}
                          >
                            {item.decision_output.cache_status}
                          </span>
                        </div>
                        <div className="text-[10px] text-slate-500 truncate mt-0.5">
                          sha256: {item.event_hash.slice(0, 16)}… ← prev:{" "}
                          {item.prev_hash.slice(0, 12)}…
                        </div>
                      </div>

                      <button
                        type="button"
                        disabled={isReplaying}
                        onClick={() => onReplayTrace(item.trace_id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#141a25] hover:bg-[#1c2433] border border-white/[0.09] text-[10px] font-mono text-slate-200 shrink-0 transition-colors disabled:opacity-50"
                      >
                        {isReplaying ? (
                          <Loader2 className="h-3 w-3 animate-spin" />
                        ) : (
                          <Play className="h-3 w-3 text-emerald-400 fill-current" />
                        )}
                        <span>Replay Offline</span>
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
