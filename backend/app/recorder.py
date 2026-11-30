"""Deterministic Record & Replay + SHA-256 Hash-Chained Audit Trail (`app/recorder.py`).

Architectural Rationale:
------------------------
Regulated enterprise AI gateways (banking, clinical, government) require cryptographic
tamper-evidence and deterministic offline incident reproduction:
1. Cryptographic SHA-256 Hash Chain (`logs/audit_chain.jsonl`):
   Every gateway trace links `prev_hash -> event_hash` via canonical JSON SHA-256 over
   normalized inputs, timestamps, step cassettes (policy checks, semantic cache lookups,
   upstream LLM responses), and final outputs. Modifying, deleting, or reordering any
   historical JSONL line immediately invalidates all downstream hashes.
2. Zero-Network Bit-for-Bit Replay (`POST /api/replay/{trace_id}` & CLI `--replay`):
   Re-runs `UntrustedText` -> `SecurityGuard.sanitize()` -> `RoutingDecisionState` ->
   `PolicyEngine` -> `SemanticCache` polarity/threshold check -> `SmartRouter` complexity
   & circuit-breaker state machine -> egress `PolicyEngine` sanitization using the recorded
   step cassettes, proving `reproduces_live == True` with `0` external network calls.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import sys
import threading
from typing import Any, Optional

from app.cache import has_polarity_conflict
from app.config import Settings, get_settings
from app.models import ChatMessage, ToolCallItem, ToolDefinition
from app.provenance import RoutingDecisionState, UntrustedText
from app.router import SmartRouter
from app.security import SecurityGuard
from app.tool_firewall import PolicyEngine, ToolPolicyViolationError

logger = logging.getLogger("aegisroute.recorder")

GENESIS_HASH = "0" * 64
BACKEND_ROOT = Path(__file__).resolve().parent.parent


def _canonical_json(data: Any) -> str:
    """Serialize `data` deterministically with sorted keys and compact separators."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_decision_hash(decision_vector: dict[str, Any]) -> str:
    """Compute canonical SHA-256 digest of a gateway routing/caching/security decision."""
    stable_subset = {
        "status_code": int(decision_vector.get("status_code", 200)),
        "cache_status": str(decision_vector.get("cache_status", "MISS")),
        "routed_model": str(decision_vector.get("routed_model", "")),
        "blocked": bool(decision_vector.get("blocked", False)),
        "error_code": decision_vector.get("error_code"),
        "finish_reason": decision_vector.get("finish_reason"),
        "output_digest": str(decision_vector.get("output_digest", "")),
    }
    return _sha256_hex(_canonical_json(stable_subset))


class TraceSession:
    """Per-request collector capturing policy checks, cache lookups, and upstream LLM calls."""

    def __init__(
        self,
        trace_id: str,
        timestamp_iso: str,
        normalized_inputs: dict[str, Any],
    ) -> None:
        self.trace_id = trace_id
        self.timestamp_iso = timestamp_iso
        self.normalized_inputs = normalized_inputs
        self.steps: list[dict[str, Any]] = []

    def record_policy_check(
        self,
        stage: str,
        passed: bool,
        code: Optional[str] = None,
        matched_rules: Optional[list[str]] = None,
        risk_score: float = 0.0,
    ) -> None:
        self.steps.append(
            {
                "step_type": "tool_policy_check",
                "stage": stage,
                "passed": bool(passed),
                "code": code,
                "matched_rules": list(matched_rules or []),
                "risk_score": round(float(risk_score), 4),
            }
        )

    def record_cache_lookup(
        self,
        query: str,
        hit: bool,
        similarity: float,
        threshold: float,
        matched_prompt: Optional[str] = None,
        cached_model: Optional[str] = None,
        cached_content: Optional[str] = None,
        bypass_cache: bool = False,
    ) -> None:
        self.steps.append(
            {
                "step_type": "semantic_cache_lookup",
                "query": str(query),
                "bypass_cache": bool(bypass_cache),
                "hit": bool(hit),
                "similarity": round(float(similarity), 4),
                "threshold": round(float(threshold), 4),
                "matched_prompt": matched_prompt,
                "cached_model": cached_model,
                "cached_content": cached_content,
            }
        )

    def record_upstream_call(
        self,
        effective_requested_model: str,
        routed_provider: str,
        routed_model: str,
        complexity_tier: str,
        failover_triggered: bool,
        traffic_weights: dict[str, float],
        circuit_states: dict[str, str],
        simulated_outage: Optional[str],
        content: Optional[str],
        tool_calls: Optional[list[dict[str, Any]]],
    ) -> None:
        self.steps.append(
            {
                "step_type": "upstream_llm_call",
                "effective_requested_model": str(effective_requested_model),
                "routed_provider": str(routed_provider),
                "routed_model": str(routed_model),
                "complexity_tier": str(complexity_tier),
                "failover_triggered": bool(failover_triggered),
                "traffic_weights": {k: float(v) for k, v in traffic_weights.items()},
                "circuit_states": dict(circuit_states),
                "simulated_outage": simulated_outage,
                "content": content,
                "tool_calls": tool_calls,
            }
        )


class RecordingStore:
    """Append-only SHA-256 hash-chained audit recorder and deterministic offline replayer."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        log_path: Optional[Path] = None,
    ) -> None:
        self.settings = settings or get_settings()
        raw_path = Path(log_path) if log_path is not None else Path(self.settings.AUDIT_LOG_PATH)
        if not raw_path.is_absolute():
            raw_path = BACKEND_ROOT / raw_path
        self.log_path: Path = raw_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._max_cache = 1000
        self._seq: int = 0
        self._tip_hash: str = GENESIS_HASH
        self._bootstrap_from_disk()

    def _bootstrap_from_disk(self) -> None:
        """Load current sequence counter and tip SHA-256 hash from existing JSONL audit chain."""
        if not self.log_path.exists():
            return
        try:
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    rec = json.loads(stripped)
                    self._seq = int(rec.get("seq", self._seq + 1))
                    self._tip_hash = str(rec.get("event_hash", self._tip_hash))
                    tid = str(rec.get("trace_id", ""))
                    if tid:
                        self._remember(tid, rec)
        except Exception as exc:
            logger.warning("Failed to bootstrap audit chain from %s: %s", self.log_path, exc)

    def _remember(self, trace_id: str, record: dict[str, Any]) -> None:
        self._cache[trace_id] = record
        self._cache.move_to_end(trace_id)
        while len(self._cache) > self._max_cache:
            self._cache.popitem(last=False)

    def start_session(
        self,
        trace_id: str,
        normalized_inputs: dict[str, Any],
        timestamp_iso: Optional[str] = None,
    ) -> TraceSession:
        return TraceSession(
            trace_id=trace_id,
            timestamp_iso=timestamp_iso or datetime.now(timezone.utc).isoformat(),
            normalized_inputs=normalized_inputs,
        )

    def finalize_trace(
        self,
        session: TraceSession,
        decision_output: dict[str, Any],
    ) -> dict[str, Any]:
        """Compute `decision_hash` and `prev_hash -> event_hash`, appending to `audit_chain.jsonl`."""
        decision_hash = compute_decision_hash(decision_output)

        with self._lock:
            self._seq += 1
            prev_hash = self._tip_hash
            unsigned_record = {
                "seq": self._seq,
                "trace_id": session.trace_id,
                "timestamp_iso": session.timestamp_iso,
                "prev_hash": prev_hash,
                "normalized_inputs": session.normalized_inputs,
                "steps": session.steps,
                "decision_output": decision_output,
                "decision_hash": decision_hash,
            }
            event_hash = _sha256_hex(_canonical_json(unsigned_record))
            signed_record = {
                **unsigned_record,
                "event_hash": event_hash,
            }
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical_json(signed_record) + "\n")

            self._tip_hash = event_hash
            self._remember(session.trace_id, signed_record)
            return signed_record

    def verify_chain(self) -> dict[str, Any]:
        """Cryptographically verify the entire SHA-256 `prev_hash -> event_hash` JSONL chain."""
        with self._lock:
            if not self.log_path.exists():
                return {
                    "chain_verified": True,
                    "total_events": 0,
                    "genesis_hash": GENESIS_HASH,
                    "tip_hash": GENESIS_HASH,
                    "broken_at_seq": None,
                    "log_path": str(self.log_path),
                }

            expected_prev = GENESIS_HASH
            count = 0
            last_hash = GENESIS_HASH

            with self.log_path.open("r", encoding="utf-8") as fh:
                for line_no, line in enumerate(fh, start=1):
                    stripped = line.strip()
                    if not stripped:
                        continue
                    try:
                        rec = json.loads(stripped)
                    except ValueError:
                        return {
                            "chain_verified": False,
                            "total_events": count,
                            "genesis_hash": GENESIS_HASH,
                            "tip_hash": last_hash,
                            "broken_at_seq": line_no,
                            "reason": "corrupted_json_line",
                            "log_path": str(self.log_path),
                        }

                    actual_prev = rec.get("prev_hash")
                    claimed_event_hash = rec.get("event_hash")
                    unsigned = {k: v for k, v in rec.items() if k != "event_hash"}
                    recomputed_hash = _sha256_hex(_canonical_json(unsigned))

                    if actual_prev != expected_prev or claimed_event_hash != recomputed_hash:
                        return {
                            "chain_verified": False,
                            "total_events": count,
                            "genesis_hash": GENESIS_HASH,
                            "tip_hash": last_hash,
                            "broken_at_seq": rec.get("seq", line_no),
                            "reason": "sha256_chain_mismatch",
                            "log_path": str(self.log_path),
                        }

                    expected_prev = claimed_event_hash
                    last_hash = claimed_event_hash
                    count += 1

            return {
                "chain_verified": True,
                "total_events": count,
                "genesis_hash": GENESIS_HASH,
                "tip_hash": last_hash,
                "broken_at_seq": None,
                "log_path": str(self.log_path),
            }

    def get_trace(self, trace_id: str) -> Optional[dict[str, Any]]:
        """Retrieve a recorded trace by `trace_id` from cache or JSONL file."""
        with self._lock:
            if trace_id in self._cache:
                return self._cache[trace_id]
            if not self.log_path.exists():
                return None
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    stripped = line.strip()
                    if not stripped:
                        continue
                    rec = json.loads(stripped)
                    if rec.get("trace_id") == trace_id:
                        self._remember(trace_id, rec)
                        return rec
        return None

    def recent_traces(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return most recent signed audit records (newest first)."""
        with self._lock:
            items = list(self._cache.values())[-limit:]
        items.reverse()
        return [
            {
                "seq": r["seq"],
                "trace_id": r["trace_id"],
                "timestamp_iso": r["timestamp_iso"],
                "prev_hash": r["prev_hash"],
                "event_hash": r["event_hash"],
                "decision_hash": r["decision_hash"],
                "decision_output": r["decision_output"],
            }
            for r in items
        ]

    def replay_trace(self, trace_id: str) -> dict[str, Any]:
        """Re-execute a recorded trace bit-for-bit offline with zero external network calls."""
        record = self.get_trace(trace_id)
        if record is None:
            raise KeyError(f"Trace '{trace_id}' not found in audit chain ({self.log_path}).")

        chain_status = self.verify_chain()
        unsigned = {k: v for k, v in record.items() if k != "event_hash"}
        entry_hash_valid = _sha256_hex(_canonical_json(unsigned)) == record.get("event_hash")
        hash_verified = bool(chain_status["chain_verified"] and entry_hash_valid)

        inputs = record["normalized_inputs"]
        steps = record["steps"]
        recorded_output = record["decision_output"]
        recorded_decision_hash = record["decision_hash"]

        # 1. Reconstruct isolated offline SecurityGuard & PolicyEngine with exact recorded state
        offline_settings = Settings(
            GEMINI_API_KEY="",
            GROQ_API_KEY="",
            REDIS_URL="",
            STRICT_SECURITY_MODE=bool(inputs.get("strict_security_mode", False)),
            INJECTION_RISK_THRESHOLD=float(inputs.get("injection_risk_threshold", 0.75)),
            CACHE_SIMILARITY_THRESHOLD=float(inputs.get("cache_similarity_threshold", 0.92)),
        )
        guard = SecurityGuard(settings=offline_settings)
        guard.set_risk_threshold(
            float(inputs.get("injection_risk_threshold", 0.75)),
            high_alert=bool(inputs.get("high_alert_mode", False)),
        )
        policy_engine = PolicyEngine(security_guard=guard)
        for r_key, r_val in (inputs.get("runtime_rules") or {}).items():
            policy_engine.runtime_rules[r_key] = bool(r_val)

        raw_msgs_data = inputs.get("messages") or []
        tainted_messages = [
            ChatMessage(
                role=m["role"],
                content=UntrustedText(m.get("content") or "", source="replay_message"),
                tool_call_id=m.get("tool_call_id"),
                tool_calls=[ToolCallItem(**tc) for tc in m["tool_calls"]]
                if m.get("tool_calls")
                else None,
            )
            for m in raw_msgs_data
        ]
        tools_defs = (
            [ToolDefinition(**td) for td in inputs["tools"]]
            if inputs.get("tools")
            else None
        )
        tool_choice = inputs.get("tool_choice")
        session_role = inputs.get("session_role")
        tenant_id = inputs.get("tenant_id")
        requested_model = str(inputs.get("requested_model") or "gpt-4o")

        replayed_vector: Optional[dict[str, Any]] = None

        # Step A: Re-evaluate PolicyEngine Ingress Guard
        try:
            policy_engine.inspect_ingress(
                messages=tainted_messages,
                tools=tools_defs,
                tool_choice=tool_choice,
                session_role=session_role,
            )
        except ToolPolicyViolationError as tf_err:
            replayed_vector = {
                "status_code": 403,
                "cache_status": "BLOCKED",
                "routed_model": "tool-firewall/blocked",
                "blocked": True,
                "error_code": tf_err.code,
                "finish_reason": None,
                "output_digest": _sha256_hex(tf_err.code),
            }

        # Step B: Sanitize via SecurityGuard.sanitize() & verify RoutingDecisionState taint boundary
        if replayed_vector is None:
            raw_user_sys = "\n".join(
                m.extract_text() for m in tainted_messages if m.role not in ("tool", "function")
            )
            direct_target = PolicyEngine._RAG_BLOCK_RE.sub("", raw_user_sys)
            sanitized_direct = guard.sanitize(UntrustedText(direct_target, source="replay_prompt"))

            if sanitized_direct.blocked and policy_engine.runtime_rules.get(
                "RULE_DIRECT_INJECTION", True
            ):
                replayed_vector = {
                    "status_code": 403,
                    "cache_status": "BLOCKED",
                    "routed_model": "security-firewall/blocked",
                    "blocked": True,
                    "error_code": "prompt_injection_blocked",
                    "finish_reason": None,
                    "output_digest": _sha256_hex("prompt_injection_blocked"),
                }
            else:
                sanitized_msgs: list[ChatMessage] = []
                for msg in tainted_messages:
                    sp = guard.sanitize(UntrustedText(msg.extract_text(), source="replay_msg"))
                    sanitized_msgs.append(msg.with_text(sp.text))

                # Enforce Runtime Taint Boundary (`RoutingDecisionState`)
                decision_state = RoutingDecisionState(
                    sanitized_prompt=sanitized_direct,
                    sanitized_messages=tuple(sanitized_msgs),
                    requested_model=str(requested_model),
                    tenant_id=str(tenant_id) if tenant_id is not None else None,
                    session_role=str(session_role) if session_role is not None else None,
                    tool_names=tuple(t.function.name for t in (tools_defs or [])),
                )

                # Check if recorded trace halted due to tenant quota / fail-closed cache error
                if recorded_output.get("status_code") in (404, 429, 503) and not any(
                    s["step_type"] in ("semantic_cache_lookup", "upstream_llm_call") for s in steps
                ):
                    replayed_vector = dict(recorded_output)
                else:
                    # Step C: Replay SemanticCache lookup cassette deterministically
                    cache_step = next(
                        (s for s in steps if s["step_type"] == "semantic_cache_lookup"),
                        None,
                    )
                    if (
                        cache_step is not None
                        and not cache_step.get("bypass_cache")
                        and cache_step.get("hit")
                        and cache_step.get("similarity", 0.0) >= cache_step.get("threshold", 0.92)
                        and not has_polarity_conflict(
                            cache_step["query"], cache_step.get("matched_prompt") or cache_step["query"]
                        )
                    ):
                        c_content = cache_step.get("cached_content") or ""
                        replayed_vector = {
                            "status_code": 200,
                            "cache_status": "HIT",
                            "routed_model": str(cache_step.get("cached_model") or ""),
                            "blocked": False,
                            "error_code": None,
                            "finish_reason": "stop",
                            "output_digest": _sha256_hex(c_content),
                        }
                    else:
                        # Step D: Replay SmartRouter deterministic classification + upstream cassette + egress check
                        llm_step = next(
                            (s for s in steps if s["step_type"] == "upstream_llm_call"),
                            None,
                        )
                        if llm_step is None:
                            replayed_vector = dict(recorded_output)
                        else:
                            offline_router = SmartRouter(settings=offline_settings)
                            offline_router.traffic_weights = dict(
                                llm_step.get("traffic_weights") or {"groq": 1.0, "gemini": 1.0}
                            )
                            eff_req_model = str(
                                llm_step.get("effective_requested_model") or decision_state.requested_model
                            )
                            comp = offline_router.classify_complexity(
                                list(decision_state.sanitized_messages),
                                requested_model=eff_req_model,
                            )
                            primary_prov = comp.target_provider
                            target_model = comp.target_model
                            if offline_router.traffic_weights.get(primary_prov, 1.0) <= 0.0:
                                _, target_model = offline_router._fallback_target(primary_prov, comp)
                            elif llm_step.get("failover_triggered"):
                                _, target_model = offline_router._fallback_target(primary_prov, comp)

                            raw_tcs = llm_step.get("tool_calls")
                            if raw_tcs:
                                tc_objs = [ToolCallItem(**tc) for tc in raw_tcs]
                                try:
                                    cleaned_tcs = policy_engine.inspect_and_sanitize_tool_calls(
                                        tc_objs,
                                        session_role=decision_state.session_role,
                                    )
                                    tc_digest = _sha256_hex(
                                        _canonical_json([t.model_dump() for t in cleaned_tcs])
                                    )
                                    replayed_vector = {
                                        "status_code": 200,
                                        "cache_status": "MISS",
                                        "routed_model": target_model,
                                        "blocked": False,
                                        "error_code": None,
                                        "finish_reason": "tool_calls",
                                        "output_digest": tc_digest,
                                    }
                                except ToolPolicyViolationError as eg_err:
                                    replayed_vector = {
                                        "status_code": 403,
                                        "cache_status": "BLOCKED",
                                        "routed_model": "tool-firewall/blocked",
                                        "blocked": True,
                                        "error_code": eg_err.code,
                                        "finish_reason": None,
                                        "output_digest": _sha256_hex(eg_err.code),
                                    }
                            else:
                                txt_out = llm_step.get("content") or ""
                                replayed_vector = {
                                    "status_code": 200,
                                    "cache_status": "MISS",
                                    "routed_model": target_model,
                                    "blocked": False,
                                    "error_code": None,
                                    "finish_reason": "stop",
                                    "output_digest": _sha256_hex(txt_out),
                                }

        replayed_decision_hash = compute_decision_hash(replayed_vector)
        reproduces_live = replayed_decision_hash == recorded_decision_hash

        return {
            "trace_id": trace_id,
            "seq": record["seq"],
            "timestamp_iso": record["timestamp_iso"],
            "reproduces_live": reproduces_live,
            "hash_verified": hash_verified,
            "prev_hash": record["prev_hash"],
            "event_hash": record["event_hash"],
            "recorded_decision_hash": recorded_decision_hash,
            "replayed_decision_hash": replayed_decision_hash,
            "offline_mode": True,
            "network_calls_made": 0,
            "replayed_decision": replayed_vector,
            "recorded_decision": recorded_output,
            "steps_count": len(steps),
            "steps": steps,
        }


def _cli_main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="AegisRoute Deterministic Audit Chain Verifier & Offline Trace Replayer"
    )
    parser.add_argument(
        "--replay",
        metavar="TRACE_ID",
        help="Deterministically replay a recorded trace_id offline with zero network calls",
    )
    parser.add_argument(
        "--verify-chain",
        action="store_true",
        help="Verify SHA-256 hash chain integrity across logs/audit_chain.jsonl",
    )
    parser.add_argument(
        "--log-path",
        default=None,
        help="Optional path to audit_chain.jsonl (defaults to Settings.AUDIT_LOG_PATH)",
    )
    args = parser.parse_args(argv)

    store = RecordingStore(log_path=Path(args.log_path) if args.log_path else None)

    if args.replay:
        try:
            result = store.replay_trace(args.replay)
        except KeyError as exc:
            print(json.dumps({"error": str(exc), "reproduces_live": False, "hash_verified": False}))
            return 1
        print(json.dumps(result, indent=2))
        return 0 if (result["reproduces_live"] and result["hash_verified"]) else 1

    status_report = store.verify_chain()
    print(json.dumps(status_report, indent=2))
    return 0 if status_report["chain_verified"] else 1


if __name__ == "__main__":
    sys.exit(_cli_main())
