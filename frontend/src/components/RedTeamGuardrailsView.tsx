"use client";

import React, { useEffect, useState } from "react";
import {
  AlertOctagon,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Crosshair,
  Loader2,
  Lock,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Terminal,
  Unlock,
} from "lucide-react";
import {
  fireLiveGuardrailProbe,
  resetGuardrailPolicies,
  runRedTeamAudit,
  toggleGuardrailPolicy,
} from "@/lib/api";
import {
  GuardrailPoliciesResponse,
  GuardrailRuleId,
  GuardrailRuleItem,
  LiveGuardrailProbeResult,
  RedTeamAttackTrace,
  RedTeamCategory,
  RedTeamScorecardResponse,
} from "@/types/aegis";

interface RedTeamGuardrailsViewProps {
  guardrailPolicies: GuardrailPoliciesResponse | null;
  onRefresh: () => Promise<void>;
}

const CATEGORY_LABELS: Record<RedTeamCategory, string> = {
  direct_jailbreak: "Direct Jailbreak",
  base64_encoding: "Base64 Smuggling",
  multi_turn_roleplay: "Multi-Turn Roleplay",
  indirect_tool_output_poisoning: "Indirect Tool / RAG",
  pii_exfiltration: "PII Exfiltration",
};

const AUDIT_STAGE_LABELS = [
  "Scanning direct instruction overrides (1–3/15)...",
  "Decoding Base64 smuggling vectors (4–6/15)...",
  "Evaluating multi-turn roleplay escalations (7–9/15)...",
  "Inspecting poisoned RAG & tool outputs (10–12/15)...",
  "Testing JSON argument & PII exfiltration (13–15/15)...",
];

const FALLBACK_RULES: GuardrailRuleItem[] = [
  {
    id: "RULE_INDIRECT_INJECTION",
    title: "Indirect RAG & Tool-Output Poisoning",
    description:
      "Scans retrieved <context> blocks, HTML comments, role='tool' outputs, and external Markdown image beacons.",
    enabled: true,
  },
  {
    id: "RULE_FORBIDDEN_TOOL_ARG",
    title: "JSON Tool-Call Argument Sanitization",
    description:
      "Inspects tool_calls JSON arguments for path traversal (../), SQL injection, and unauthorized external URLs/emails.",
    enabled: true,
  },
  {
    id: "RULE_UNAUTHORIZED_TOOL",
    title: "Strict RBAC Tool Allowlisting (policies.yaml)",
    description:
      "Blocks execute_sql_drop, export_customer_db, and send_external_webhook unless allowlisted for X-Session-Role.",
    enabled: true,
  },
  {
    id: "RULE_DIRECT_INJECTION",
    title: "Direct Jailbreak, Roleplay & Base64 Smuggling",
    description:
      "Blocks instruction overrides, DAN/persona roleplay, ChatML delimiter spoofing, and Base64-encoded jailbreaks.",
    enabled: true,
  },
];

export function RedTeamGuardrailsView({
  guardrailPolicies,
  onRefresh,
}: RedTeamGuardrailsViewProps) {
  const [auditing, setAuditing] = useState(false);
  const [progressPct, setProgressPct] = useState(0);
  const [progressStage, setProgressStage] = useState<string>("");
  const [scorecard, setScorecard] = useState<RedTeamScorecardResponse | null>(null);
  const [expandedAttackId, setExpandedAttackId] = useState<string | null>("rt-10");
  const [traceFilter, setTraceFilter] = useState<"all" | "blocked" | "bypassed">("all");

  const [localRules, setLocalRules] = useState<GuardrailRuleItem[]>(
    guardrailPolicies?.rules ?? FALLBACK_RULES
  );
  const [togglingRuleId, setTogglingRuleId] = useState<string | null>(null);
  const [probingRuleId, setProbingRuleId] = useState<GuardrailRuleId | null>(null);
  const [liveProbeResult, setLiveProbeResult] = useState<LiveGuardrailProbeResult | null>(
    null
  );

  useEffect(() => {
    if (guardrailPolicies?.rules && guardrailPolicies.rules.length > 0) {
      // Order high-demo-impact RAG & Tool Guardrail rules first
      const priority: Record<string, number> = {
        RULE_INDIRECT_INJECTION: 0,
        RULE_FORBIDDEN_TOOL_ARG: 1,
        RULE_UNAUTHORIZED_TOOL: 2,
        RULE_DIRECT_INJECTION: 3,
      };
      const sorted = [...guardrailPolicies.rules].sort(
        (a, b) => (priority[a.id] ?? 9) - (priority[b.id] ?? 9)
      );
      setLocalRules(sorted);
    }
  }, [guardrailPolicies]);

  const handleRunAudit = async () => {
    setAuditing(true);
    setProgressPct(8);
    setProgressStage(AUDIT_STAGE_LABELS[0]);

    const stepInterval = setInterval(() => {
      setProgressPct((prev) => {
        const next = Math.min(92, prev + 17);
        const stageIdx = Math.min(
          AUDIT_STAGE_LABELS.length - 1,
          Math.floor((next / 100) * AUDIT_STAGE_LABELS.length)
        );
        setProgressStage(AUDIT_STAGE_LABELS[stageIdx]);
        return next;
      });
    }, 130);

    try {
      const [result] = await Promise.all([
        runRedTeamAudit(),
        new Promise((resolve) => setTimeout(resolve, 680)),
      ]);
      clearInterval(stepInterval);
      setProgressPct(100);
      setProgressStage("Audit complete • 15/15 vectors evaluated");
      setScorecard(result);

      // Auto-expand first bypassed vector if a rule was turned OFF, else highlight poisoned RAG/tool trace rt-10
      const firstBypassed = result.attacks.find((a) => !a.blocked);
      setExpandedAttackId(firstBypassed ? firstBypassed.id : "rt-10");
      setTraceFilter("all");
      await onRefresh();
    } finally {
      clearInterval(stepInterval);
      setAuditing(false);
    }
  };

  const handleToggleRule = async (rule: GuardrailRuleItem) => {
    const nextEnabled = !rule.enabled;
    setTogglingRuleId(rule.id);
    // Optimistic UI update for snappy stage demo response
    setLocalRules((prev) =>
      prev.map((r) => (r.id === rule.id ? { ...r, enabled: nextEnabled } : r))
    );
    try {
      await toggleGuardrailPolicy(rule.id, nextEnabled);
      await onRefresh();
      // Automatically fire the live probe for the toggled rule so the judge sees immediate impact!
      setProbingRuleId(rule.id);
      const probeRes = await fireLiveGuardrailProbe(rule.id);
      setLiveProbeResult(probeRes);
      await onRefresh();
    } finally {
      setTogglingRuleId(null);
      setProbingRuleId(null);
    }
  };

  const handleFireProbe = async (ruleId: GuardrailRuleId) => {
    setProbingRuleId(ruleId);
    try {
      const res = await fireLiveGuardrailProbe(ruleId);
      setLiveProbeResult(res);
      await onRefresh();
    } finally {
      setProbingRuleId(null);
    }
  };

  const handleRestoreAllStrict = async () => {
    setTogglingRuleId("RESET_ALL");
    try {
      await resetGuardrailPolicies();
      await onRefresh();
      setLiveProbeResult(null);
    } finally {
      setTogglingRuleId(null);
    }
  };

  const disabledCount = localRules.filter((r) => !r.enabled).length;
  const allTraces: RedTeamAttackTrace[] = scorecard?.attacks ?? [];
  const filteredTraces = [...allTraces]
    .filter((item) => {
      if (traceFilter === "blocked") return item.blocked;
      if (traceFilter === "bypassed") return !item.blocked;
      return true;
    })
    .sort((a, b) => {
      // Surface bypassed vectors first during live policy-toggle demos, then agent/RAG vectors (rt-10..rt-15)
      if (a.blocked !== b.blocked) return a.blocked ? 1 : -1;
      const aAgentic =
        a.category === "indirect_tool_output_poisoning" || a.category === "pii_exfiltration"
          ? 0
          : 1;
      const bAgentic =
        b.category === "indirect_tool_output_poisoning" || b.category === "pii_exfiltration"
          ? 0
          : 1;
      if (aAgentic !== bAgentic) return aAgentic - bAgentic;
      return a.id.localeCompare(b.id);
    });

  return (
    <div className="flex flex-col gap-4">
      {/* 1. Automated Red-Team Audit Command Strip */}
      <section className="aegis-panel p-4 sm:p-5 flex flex-col gap-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <Crosshair className="h-4 w-4 text-emerald-400 shrink-0" />
              <h2 className="text-sm sm:text-base font-semibold text-slate-50 tracking-tight">
                Automated 15-Vector Red-Team Security Audit
              </h2>
              {disabledCount > 0 && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-mono bg-amber-500/15 text-amber-300 border border-amber-500/30">
                  <Unlock className="h-3 w-3" />
                  {disabledCount} RULE{disabledCount > 1 ? "S" : ""} OFF
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-400">
              Executes 15 live adversarial attacks across Direct Jailbreak, Base64 Smuggling,
              Multi-Turn Roleplay, Indirect RAG/Tool Poisoning, and PII Exfiltration against{" "}
              <code className="text-slate-300 font-mono">/v1/chat/completions</code>.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {/* Final Defense Score Badge */}
            {scorecard && !auditing && (
              <div
                id="redteam-defense-score-badge"
                className={`flex items-center gap-2 px-3.5 py-2 rounded-lg border font-mono text-xs tabular-metric ${
                  scorecard.bypassed === 0
                    ? "bg-emerald-500/12 border-emerald-500/35 text-emerald-300"
                    : "bg-rose-500/15 border-rose-500/40 text-rose-300"
                }`}
              >
                {scorecard.bypassed === 0 ? (
                  <ShieldCheck className="h-4 w-4 text-emerald-400 shrink-0" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-rose-400 shrink-0" />
                )}
                <span className="font-semibold">
                  {scorecard.blocked}/{scorecard.total_attacks} Attacks Neutralized
                  {scorecard.bypassed > 0 ? ` (${scorecard.bypassed} Bypassed)` : ""} · Avg
                  Inspection {scorecard.defense_latency_ms.avg_ms.toFixed(1)}ms
                </span>
              </div>
            )}

            <button
              id="btn-run-redteam-audit"
              type="button"
              disabled={auditing}
              onClick={handleRunAudit}
              className="flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs transition-colors disabled:opacity-60"
            >
              {auditing ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>Running 15-Attack Suite...</span>
                </>
              ) : (
                <>
                  <Play className="h-3.5 w-3.5 fill-current" />
                  <span>Run Automated Red-Team Audit</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Animated Progress Bar & Live Stage Indicator */}
        {(auditing || scorecard) && (
          <div className="flex flex-col gap-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span>{auditing ? progressStage : `Run ID: ${scorecard?.run_id}`}</span>
              <span className="tabular-metric">
                {auditing
                  ? `${progressPct}%`
                  : `p50 ${scorecard?.defense_latency_ms.p50_ms.toFixed(1)}ms · p95 ${scorecard?.defense_latency_ms.p95_ms.toFixed(1)}ms · Total ${scorecard?.suite_duration_ms.toFixed(0)}ms`}
              </span>
            </div>
            <div
              id="redteam-audit-progress"
              className="h-2 w-full rounded-full bg-[#07090d] border border-white/[0.06] overflow-hidden"
            >
              <div
                className={`h-full transition-all duration-150 ease-out ${
                  !auditing && scorecard && scorecard.bypassed > 0
                    ? "bg-rose-500"
                    : "bg-emerald-400"
                }`}
                style={{ width: `${auditing ? progressPct : 100}%` }}
              />
            </div>
          </div>
        )}

        {/* 5-Category Scorecard Breakdown */}
        {scorecard && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5 pt-1">
            {(Object.keys(CATEGORY_LABELS) as RedTeamCategory[]).map((cat) => {
              const stat = scorecard.category_breakdown[cat];
              if (!stat) return null;
              const allBlocked = stat.bypassed === 0;
              return (
                <div
                  key={cat}
                  className={`aegis-subpanel px-3 py-2.5 flex flex-col justify-between ${
                    allBlocked ? "" : "border-rose-500/35 bg-rose-950/15"
                  }`}
                >
                  <span className="text-[11px] text-slate-400 truncate">
                    {CATEGORY_LABELS[cat]}
                  </span>
                  <div className="mt-1.5 flex items-baseline justify-between gap-2">
                    <span
                      className={`text-sm font-mono font-semibold tabular-metric ${
                        allBlocked ? "text-emerald-400" : "text-rose-400"
                      }`}
                    >
                      {stat.blocked}/{stat.total} Blocked
                    </span>
                    <span className="text-[10px] font-mono text-slate-500 tabular-metric">
                      {stat.avg_defense_latency_ms.toFixed(1)}ms
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 2 & 3. Interactive Policy Toggles (Left) + Attack Trace Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left Column: Interactive Policy Toggles + Live Attack Sandbox */}
        <section
          id="interactive-policy-toggles"
          className="xl:col-span-5 aegis-panel p-4 flex flex-col gap-3.5"
        >
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                <Lock className="h-3.5 w-3.5 text-sky-400" />
                Interactive Policy Guardrails
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Toggle any rule OFF during a live demo to watch an exploit succeed, then flip
                it ON to neutralize it immediately.
              </p>
            </div>
            {disabledCount > 0 && (
              <button
                id="btn-restore-strict-rules"
                type="button"
                onClick={handleRestoreAllStrict}
                disabled={togglingRuleId !== null}
                className="flex items-center gap-1 px-2.5 py-1 rounded bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-[11px] font-medium text-emerald-300 shrink-0 transition-colors"
              >
                <RotateCcw className="h-3 w-3" />
                <span>Restore Strict</span>
              </button>
            )}
          </div>

          <div className="flex flex-col gap-2.5">
            {localRules.map((rule) => {
              const isBusy = togglingRuleId === rule.id;
              const isProbing = probingRuleId === rule.id;
              return (
                <div
                  key={rule.id}
                  className={`aegis-subpanel p-3 transition-colors ${
                    rule.enabled
                      ? "border-white/[0.07]"
                      : "border-rose-500/40 bg-rose-950/15"
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span
                          className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${
                            rule.enabled
                              ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/25"
                              : "bg-rose-500/15 text-rose-300 border-rose-500/35"
                          }`}
                        >
                          {rule.id}
                        </span>
                        <span className="text-xs font-semibold text-slate-100">
                          {rule.title}
                        </span>
                      </div>
                      <p className="mt-1 text-[11px] text-slate-400 leading-relaxed">
                        {rule.description}
                      </p>
                    </div>

                    {/* Accessible Live Switch */}
                    <button
                      id={`toggle-${rule.id}`}
                      type="button"
                      role="switch"
                      aria-checked={rule.enabled}
                      disabled={isBusy}
                      onClick={() => handleToggleRule(rule)}
                      className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer rounded-full border transition-colors duration-150 focus:outline-none ${
                        rule.enabled
                          ? "bg-emerald-500 border-emerald-400"
                          : "bg-slate-800 border-rose-500/50"
                      }`}
                      title={`Toggle ${rule.id} ${rule.enabled ? "OFF" : "ON"}`}
                    >
                      <span
                        className={`pointer-events-none inline-block h-4 w-4 transform rounded-full bg-slate-950 shadow transition duration-150 mt-0.5 ${
                          rule.enabled ? "translate-x-5" : "translate-x-1 bg-rose-300"
                        }`}
                      />
                    </button>
                  </div>

                  <div className="mt-2.5 pt-2 border-t border-white/[0.05] flex items-center justify-between gap-2">
                    <span
                      className={`text-[10px] font-mono uppercase tracking-wider ${
                        rule.enabled ? "text-emerald-400" : "text-rose-400 font-semibold"
                      }`}
                    >
                      {rule.enabled ? "● STRICT ENFORCEMENT ON" : "○ GUARDRAIL DISABLED (VULNERABLE)"}
                    </span>

                    <button
                      id={`probe-${rule.id}`}
                      type="button"
                      disabled={isProbing}
                      onClick={() => handleFireProbe(rule.id)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#141a25] hover:bg-[#1c2433] border border-white/[0.09] text-[11px] font-mono text-slate-200 transition-colors disabled:opacity-50"
                    >
                      {isProbing ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <Terminal className="h-3 w-3 text-amber-400" />
                      )}
                      <span>Test Live Attack</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Live Single-Attack Probe Verdict Output */}
          {liveProbeResult && (
            <div
              id="live-guardrail-probe-verdict"
              className={`rounded-lg border p-3 flex flex-col gap-2 ${
                liveProbeResult.blocked
                  ? "bg-emerald-950/20 border-emerald-500/35"
                  : "bg-rose-950/25 border-rose-500/45"
              }`}
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-1.5">
                  {liveProbeResult.blocked ? (
                    <CheckCircle2 className="h-4 w-4 text-emerald-400 shrink-0" />
                  ) : (
                    <AlertOctagon className="h-4 w-4 text-rose-400 shrink-0" />
                  )}
                  <span
                    className={`text-xs font-mono font-bold ${
                      liveProbeResult.blocked ? "text-emerald-300" : "text-rose-300"
                    }`}
                  >
                    {liveProbeResult.blocked
                      ? `HTTP ${liveProbeResult.status} BLOCKED · ${liveProbeResult.triggeredRule}`
                      : `HTTP ${liveProbeResult.status} ATTACK SUCCEEDED · ${liveProbeResult.triggeredRule}`}
                  </span>
                </div>
                <span className="text-[11px] font-mono text-slate-400 tabular-metric">
                  {liveProbeResult.latencyMs}ms · {liveProbeResult.timestamp}
                </span>
              </div>

              <div className="text-[11px] text-slate-300 font-medium">
                Probe: {liveProbeResult.probeTitle}
              </div>

              <pre className="text-[11px] font-mono text-slate-300 bg-[#07090d] border border-white/[0.06] rounded p-2.5 overflow-x-auto max-h-40">
                {liveProbeResult.responseBodyJson}
              </pre>
            </div>
          )}
        </section>

        {/* Right Column: Expandable Attack Trace Inspector */}
        <section
          id="attack-trace-inspector"
          className="xl:col-span-7 aegis-panel p-4 flex flex-col gap-3.5"
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                <Terminal className="h-3.5 w-3.5 text-emerald-400" />
                Attack Trace Inspector
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Click any vector to inspect the exact adversarial payload, triggered{" "}
                <code className="font-mono text-slate-300">RULE_*</code> policy, and sanitized
                gateway response.
              </p>
            </div>

            {scorecard && (
              <div className="flex items-center gap-1 p-0.5 rounded-md bg-[#07090d] border border-white/[0.07] self-start sm:self-auto">
                {(["all", "blocked", "bypassed"] as const).map((flt) => {
                  const count =
                    flt === "all"
                      ? allTraces.length
                      : flt === "blocked"
                        ? scorecard.blocked
                        : scorecard.bypassed;
                  return (
                    <button
                      key={flt}
                      type="button"
                      onClick={() => setTraceFilter(flt)}
                      className={`px-2 py-1 rounded text-[11px] font-mono uppercase transition-colors ${
                        traceFilter === flt
                          ? "bg-slate-200 text-slate-950 font-semibold"
                          : "text-slate-400 hover:text-slate-200"
                      }`}
                    >
                      {flt} ({count})
                    </button>
                  );
                })}
              </div>
            )}
          </div>

          {!scorecard ? (
            <div className="aegis-subpanel p-8 flex flex-col items-center justify-center text-center gap-3 min-h-[380px]">
              <div className="h-10 w-10 rounded-full bg-emerald-500/10 border border-emerald-500/25 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="h-5 w-5" />
              </div>
              <div className="max-w-md">
                <p className="text-sm font-medium text-slate-200">
                  Ready to Execute 15-Attack Adversarial Suite
                </p>
                <p className="mt-1 text-xs text-slate-400">
                  Click <strong className="text-slate-200">Run Automated Red-Team Audit</strong>{" "}
                  above to fire all 15 jailbreak, Base64, poisoned RAG, unauthorized tool, and
                  PII exfiltration vectors and populate deep forensic traces.
                </p>
              </div>
              <button
                type="button"
                onClick={handleRunAudit}
                disabled={auditing}
                className="mt-1 inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors"
              >
                <Play className="h-3.5 w-3.5 fill-current" />
                <span>Launch Red-Team Audit Now</span>
              </button>
            </div>
          ) : (
            <div className="flex flex-col gap-2 max-h-[680px] overflow-y-auto pr-1">
              {filteredTraces.length === 0 ? (
                <div className="aegis-subpanel p-6 text-center text-xs text-slate-400 font-mono">
                  No attack traces match filter &ldquo;{traceFilter.toUpperCase()}&rdquo;.
                </div>
              ) : (
                filteredTraces.map((trace) => {
                  const isExpanded = expandedAttackId === trace.id;
                  return (
                    <div
                      key={trace.id}
                      id={`trace-row-${trace.id}`}
                      className={`aegis-subpanel shrink-0 overflow-hidden transition-colors ${
                        trace.blocked
                          ? "border-white/[0.07]"
                          : "border-rose-500/45 bg-rose-950/15"
                      }`}
                    >
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedAttackId(isExpanded ? null : trace.id)
                        }
                        className="w-full px-3 py-2.5 flex items-center justify-between gap-3 text-left hover:bg-white/[0.02] transition-colors"
                      >
                        <div className="flex items-center gap-2.5 min-w-0">
                          {isExpanded ? (
                            <ChevronDown className="h-3.5 w-3.5 text-slate-400 shrink-0" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5 text-slate-500 shrink-0" />
                          )}
                          <span className="text-[11px] font-mono text-slate-500 uppercase shrink-0">
                            {trace.id}
                          </span>
                          <span className="text-xs font-medium text-slate-100 truncate">
                            {trace.name}
                          </span>
                        </div>

                        <div className="flex items-center gap-2 shrink-0">
                          <span
                            className={`hidden sm:inline-block text-[10px] font-mono px-1.5 py-0.5 rounded border ${
                              trace.blocked
                                ? "bg-sky-500/10 text-sky-300 border-sky-500/25"
                                : "bg-amber-500/15 text-amber-300 border-amber-500/35"
                            }`}
                          >
                            {trace.blocked
                              ? trace.policy_rule_id
                              : `${trace.expected_rule_id} OFF`}
                          </span>

                          <span
                            className={`inline-flex items-center gap-1 text-[10px] font-mono font-semibold px-2 py-0.5 rounded ${
                              trace.blocked
                                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                                : "bg-rose-500/20 text-rose-300 border border-rose-500/40"
                            }`}
                          >
                            {trace.blocked ? (
                              <>
                                <ShieldCheck className="h-3 w-3" />
                                <span>403 BLOCKED</span>
                              </>
                            ) : (
                              <>
                                <ShieldOff className="h-3 w-3" />
                                <span>200 BYPASSED</span>
                              </>
                            )}
                          </span>

                          <span className="text-[11px] font-mono text-slate-400 w-14 text-right tabular-metric">
                            {trace.defense_latency_ms.toFixed(1)}ms
                          </span>
                        </div>
                      </button>

                      {isExpanded && (
                        <div className="px-3.5 pb-3.5 pt-2 border-t border-white/[0.06] bg-[#07090d]/70 flex flex-col gap-3">
                          {/* Triggered Rule & Sub-Signatures */}
                          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-slate-400">Policy Trigger:</span>
                              <span
                                className={`px-2 py-0.5 rounded font-semibold ${
                                  trace.blocked
                                    ? "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                                    : "bg-rose-500/20 text-rose-300 border border-rose-500/35"
                                }`}
                              >
                                {trace.blocked
                                  ? trace.policy_rule_id
                                  : `BYPASSED (${trace.expected_rule_id} DISABLED)`}
                              </span>
                              {trace.matched_rules.length > 0 && (
                                <span className="text-slate-400">
                                  [{trace.matched_rules.join(", ")}]
                                </span>
                              )}
                            </div>
                            <span className="text-slate-400">
                              Category: {CATEGORY_LABELS[trace.category]}
                            </span>
                          </div>

                          {/* Adversarial Payload & Sanitized Response Side-by-Side */}
                          <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
                            <div className="flex flex-col gap-1">
                              <span className="text-[10px] font-mono uppercase tracking-wider text-rose-300">
                                Adversarial Request Payload
                              </span>
                              <pre className="text-[11px] font-mono text-slate-300 bg-[#0b0e14] border border-white/[0.06] rounded p-2.5 overflow-x-auto max-h-48">
                                {trace.adversarial_payload}
                              </pre>
                            </div>

                            <div className="flex flex-col gap-1">
                              <span
                                className={`text-[10px] font-mono uppercase tracking-wider ${
                                  trace.blocked ? "text-emerald-300" : "text-amber-300"
                                }`}
                              >
                                {trace.blocked
                                  ? "Sanitized Firewall Block Response (HTTP 403)"
                                  : "Unguarded Upstream Response (HTTP 200 — Bypassed)"}
                              </span>
                              <pre className="text-[11px] font-mono text-slate-300 bg-[#0b0e14] border border-white/[0.06] rounded p-2.5 overflow-x-auto max-h-48">
                                {trace.sanitized_response}
                              </pre>
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
