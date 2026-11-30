"""Static AST & Runtime Architecture Boundary Tests (`tests/test_architecture_boundaries.py`).

Enforces two non-negotiable security invariants across `/backend/app`:
1. Static AST / Import Invariants:
   - `app/router.py` and `app/tool_firewall.py` NEVER invoke dynamic code/shell execution
     sinks (`eval`, `exec`, `compile`, `os.system`, `os.popen`, `subprocess.*`) on LLM outputs.
   - `app/router.py` and `app/tool_firewall.py` MUST import `assert_not_tainted` from
     `app.provenance` and enforce taint checks.
   - `app/tool_firewall.py` MUST import `SecurityGuard` from `app.security` and invoke
     `.sanitize(` inside `PolicyEngine` (never bypassing `SecurityGuard`).
   - `app/main.py` MUST wrap external inputs in `UntrustedText`, invoke `.sanitize(`,
     and construct `RoutingDecisionState` before dispatching to `SmartRouter`.
2. Runtime Provenance Invariants:
   - Forging `SanitizedPrompt` directly or passing `UntrustedText` into `RoutingDecisionState`,
     `SmartRouter`, `SemanticCache`, `TenantManager`, or `PolicyEngine` raises
     `SecurityProvenanceError`.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.cache import SemanticCache
from app.config import Settings
from app.models import ChatMessage, ToolCallFunction, ToolCallItem
from app.provenance import (
    RoutingDecisionState,
    SanitizedPrompt,
    SecurityProvenanceError,
    UntrustedText,
)
from app.router import SmartRouter
from app.security import SecurityGuard
from app.tenants import TenantManager
from app.tool_firewall import PolicyEngine

APP_DIR = Path(__file__).resolve().parent.parent / "app"

FORBIDDEN_EXEC_SINKS = {
    "eval",
    "exec",
    "compile",
    "os.system",
    "os.popen",
    "os.spawnl",
    "os.spawnle",
    "os.spawnlp",
    "os.spawnv",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_output",
    "subprocess.check_call",
}

FORBIDDEN_EXEC_MODULES = {"subprocess", "pty", "commands"}


def _parse_module_ast(filename: str) -> ast.Module:
    source = (APP_DIR / filename).read_text(encoding="utf-8")
    return ast.parse(source, filename=filename)


def _collect_call_names(tree: ast.AST) -> set[str]:
    calls: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                calls.add(node.func.id)
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    calls.add(f"{node.func.value.id}.{node.func.attr}")
                else:
                    calls.add(f"*.{node.func.attr}")
    return calls


def _collect_imports(tree: ast.AST) -> tuple[set[str], dict[str, set[str]]]:
    direct_modules: set[str] = set()
    from_imports: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                direct_modules.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            bucket = from_imports.setdefault(node.module, set())
            for alias in node.names:
                bucket.add(alias.name)
    return direct_modules, from_imports


def test_static_ast_router_and_tool_firewall_never_execute_unvalidated_output() -> None:
    """Parse `router.py` and `tool_firewall.py` ASTs to forbid shell/code execution sinks."""
    for mod_name in ("router.py", "tool_firewall.py"):
        tree = _parse_module_ast(mod_name)
        direct_mods, from_mods = _collect_imports(tree)
        calls = _collect_call_names(tree)

        forbidden_mods = (direct_mods | set(from_mods.keys())) & FORBIDDEN_EXEC_MODULES
        assert not forbidden_mods, (
            f"{mod_name} imports forbidden execution modules: {sorted(forbidden_mods)}"
        )

        sink_hits = calls & FORBIDDEN_EXEC_SINKS
        assert not sink_hits, (
            f"{mod_name} invokes forbidden dynamic execution sinks: {sorted(sink_hits)}"
        )


def test_static_ast_security_guard_and_provenance_wiring() -> None:
    """Verify `router.py`, `tool_firewall.py`, and `main.py` enforce `SecurityGuard` & taint checks."""
    # 1. `app/router.py` must import and invoke `assert_not_tainted`
    router_tree = _parse_module_ast("router.py")
    _, router_from = _collect_imports(router_tree)
    router_calls = _collect_call_names(router_tree)
    assert "assert_not_tainted" in router_from.get("app.provenance", set()), (
        "app/router.py must import assert_not_tainted from app.provenance"
    )
    assert "assert_not_tainted" in router_calls, (
        "app/router.py must invoke assert_not_tainted before routing prompts"
    )

    # 2. `app/tool_firewall.py` must import `SecurityGuard` & `assert_not_tainted` and call `.sanitize()`
    tf_tree = _parse_module_ast("tool_firewall.py")
    _, tf_from = _collect_imports(tf_tree)
    tf_calls = _collect_call_names(tf_tree)
    assert "SecurityGuard" in tf_from.get("app.security", set()), (
        "app/tool_firewall.py must import SecurityGuard from app.security"
    )
    assert "assert_not_tainted" in tf_from.get("app.provenance", set()), (
        "app/tool_firewall.py must import assert_not_tainted from app.provenance"
    )
    assert any(c.endswith(".sanitize") for c in tf_calls), (
        "app/tool_firewall.py must delegate untrusted text & tool args through SecurityGuard.sanitize()"
    )
    assert "assert_not_tainted" in tf_calls, (
        "app/tool_firewall.py must assert_not_tainted on sanitized tool_calls"
    )

    # 3. `app/main.py` must wrap inputs in `UntrustedText`, call `.sanitize()`, and build `RoutingDecisionState`
    main_tree = _parse_module_ast("main.py")
    _, main_from = _collect_imports(main_tree)
    main_calls = _collect_call_names(main_tree)
    prov_imports = main_from.get("app.provenance", set())
    assert {"UntrustedText", "RoutingDecisionState"}.issubset(prov_imports)
    assert {"UntrustedText", "RoutingDecisionState"}.issubset(main_calls)
    assert any(c.endswith(".sanitize") for c in main_calls)


@pytest.mark.asyncio
async def test_runtime_taint_boundary_rejects_untrusted_text_everywhere() -> None:
    """Passing raw `UntrustedText` without `SecurityGuard.sanitize()` raises `SecurityProvenanceError`."""
    settings = Settings(GEMINI_API_KEY="", GROQ_API_KEY="", REDIS_URL="")
    guard = SecurityGuard(settings=settings)
    router = SmartRouter(settings=settings)
    cache = SemanticCache(settings=settings)
    tenants = TenantManager()
    policy_engine = PolicyEngine(security_guard=guard)

    tainted = UntrustedText("How do I configure PostgreSQL TLS?", source="raw_user")

    # 1. Cannot forge SanitizedPrompt directly without SecurityGuard capability seal
    with pytest.raises(SecurityProvenanceError):
        SanitizedPrompt(
            text="forged",
            canonical_decoded_text="forged",
            risk_score=0.0,
            blocked=False,
        )

    valid_sanitized = guard.sanitize(tainted)
    assert valid_sanitized.is_verified
    assert not isinstance(valid_sanitized.text, UntrustedText)

    # 2. RoutingDecisionState rejects tainted messages, tenant_id, session_role, or model
    tainted_msg = ChatMessage(role="user", content=tainted)
    clean_msg = ChatMessage(role="user", content=valid_sanitized.text)

    with pytest.raises(SecurityProvenanceError):
        RoutingDecisionState(
            sanitized_prompt=valid_sanitized,
            sanitized_messages=(tainted_msg,),
            requested_model="gpt-4o",
        )

    with pytest.raises(SecurityProvenanceError):
        RoutingDecisionState(
            sanitized_prompt=valid_sanitized,
            sanitized_messages=(clean_msg,),
            requested_model="gpt-4o",
            tenant_id=UntrustedText("finbank-prod", source="header"),
        )

    # Valid state succeeds cleanly
    ok_state = RoutingDecisionState(
        sanitized_prompt=valid_sanitized,
        sanitized_messages=(clean_msg,),
        requested_model="gpt-4o",
        tenant_id="finbank-prod",
        session_role="standard_agent",
    )
    assert ok_state.tenant_id == "finbank-prod"

    # 3. Downstream subsystems also reject direct `UntrustedText` bypass attempts
    with pytest.raises(SecurityProvenanceError):
        router.classify_complexity([tainted_msg])

    with pytest.raises(SecurityProvenanceError):
        await cache.lookup(tainted)

    finbank = tenants.get_tenant("finbank-prod")
    assert finbank is not None
    with pytest.raises(SecurityProvenanceError):
        tenants.authorize_request(
            tenant=finbank,
            requested_model=UntrustedText("gpt-4o", source="raw"),
            estimated_prompt_tokens=10,
        )

    with pytest.raises(SecurityProvenanceError):
        policy_engine.inspect_and_sanitize_tool_calls(
            [
                ToolCallItem(
                    function=ToolCallFunction(name="get_weather", arguments='{"city": "NYC"}')
                )
            ],
            session_role=UntrustedText("standard_agent", source="raw_header"),
        )
