"""Type-Level Taint Tracking & Runtime Security Provenance Boundary (`app/provenance.py`).

Architectural Rationale:
------------------------
Prompt-injection and tool-hijacking vulnerabilities frequently stem from "confused deputy"
bugs where a new endpoint, helper, or RAG path accidentally forwards raw user text, HTTP
headers, or untrusted `role="tool"` outputs directly into routing, quota, or LLM execution
layers without running canonical de-obfuscation and sanitization.

`app/provenance.py` enforces taint tracking at both the type level and runtime boundary:
1. `UntrustedText(str)`: Marks all raw user prompts, headers, and tool outputs entering
   `/v1/chat/completions` as tainted.
2. `SanitizedPrompt`: Immutable capability-sealed value object minted exclusively by
   `SecurityGuard.sanitize()` after stripping invisible Unicode tags, normalizing NFKC
   homoglyphs, decoding leetspeak/ROT13/Base64 smuggling, scoring injection risk, and
   redacting PII.
3. `RoutingDecisionState`: Enforces in `__post_init__` that zero `UntrustedText` instances
   survive into quota accounting, semantic cache lookup, policy evaluation, or LLM routing,
   raising `SecurityProvenanceError` immediately if violated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

# Module-private capability token used by `SecurityGuard.sanitize()` to seal `SanitizedPrompt`
_GUARD_CAPABILITY_SEAL = object()


class SecurityProvenanceError(RuntimeError):
    """Raised when unvalidated `UntrustedText` reaches routing, quota, or policy decision logic."""


class UntrustedText(str):
    """Tainted string subclass representing unvalidated external user, header, or tool input."""

    __slots__ = ("source",)

    def __new__(cls, value: Any = "", *, source: str = "external") -> "UntrustedText":
        instance = super().__new__(cls, "" if value is None else str(value))
        instance.source = source
        return instance


def mark_untrusted(value: Optional[str], *, source: str = "external") -> Optional[UntrustedText]:
    """Wrap an optional string in `UntrustedText` while preserving `None`."""
    if value is None:
        return None
    if isinstance(value, UntrustedText):
        return value
    return UntrustedText(value, source=source)


def contains_untrusted_text(obj: Any) -> Optional[str]:
    """Recursively inspect `obj` and return a path description if any `UntrustedText` is found."""
    if isinstance(obj, UntrustedText):
        return f"UntrustedText(source={getattr(obj, 'source', 'external')!r})"
    if isinstance(obj, dict):
        for k, v in obj.items():
            found_k = contains_untrusted_text(k)
            if found_k:
                return f"dict_key[{k!r}]:{found_k}"
            found_v = contains_untrusted_text(v)
            if found_v:
                return f"dict[{k!r}]:{found_v}"
        return None
    if isinstance(obj, (list, tuple, set, frozenset)):
        for idx, item in enumerate(obj):
            found = contains_untrusted_text(item)
            if found:
                return f"[{idx}]:{found}"
        return None
    # Check Pydantic / message objects carrying `.content` or `.arguments`
    if hasattr(obj, "content"):
        found_c = contains_untrusted_text(getattr(obj, "content"))
        if found_c:
            return f"{type(obj).__name__}.content:{found_c}"
    if hasattr(obj, "function") and hasattr(obj.function, "arguments"):
        found_a = contains_untrusted_text(obj.function.arguments)
        if found_a:
            return f"{type(obj).__name__}.function.arguments:{found_a}"
    return None


def assert_not_tainted(obj: Any, *, context: str = "decision_core") -> None:
    """Raise `SecurityProvenanceError` if `obj` contains any raw `UntrustedText`."""
    violation = contains_untrusted_text(obj)
    if violation is not None:
        raise SecurityProvenanceError(
            f"Taint boundary violation in {context}: unvalidated {violation} bypassed "
            f"SecurityGuard.sanitize()."
        )


@dataclass(frozen=True)
class SanitizedPrompt:
    """Validated, de-obfuscated, PII-redacted prompt produced exclusively by `SecurityGuard.sanitize()`."""

    text: str
    canonical_decoded_text: str
    risk_score: float
    blocked: bool
    matched_rules: tuple[str, ...] = field(default_factory=tuple)
    redacted_entities: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    obfuscations_normalized: tuple[str, ...] = field(default_factory=tuple)
    _seal: object = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _GUARD_CAPABILITY_SEAL:
            raise SecurityProvenanceError(
                "SanitizedPrompt cannot be instantiated directly; call SecurityGuard.sanitize()."
            )
        if isinstance(self.text, UntrustedText) or isinstance(
            self.canonical_decoded_text, UntrustedText
        ):
            raise SecurityProvenanceError(
                "SanitizedPrompt cannot wrap a tainted UntrustedText instance."
            )

    @property
    def is_verified(self) -> bool:
        return self._seal is _GUARD_CAPABILITY_SEAL


@dataclass(frozen=True)
class RoutingDecisionState:
    """Immutable boundary state required before entering quota, cache, policy, or routing cores."""

    sanitized_prompt: SanitizedPrompt
    sanitized_messages: tuple[Any, ...]
    requested_model: str
    tenant_id: Optional[str] = None
    session_role: Optional[str] = None
    tool_names: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not isinstance(self.sanitized_prompt, SanitizedPrompt) or not self.sanitized_prompt.is_verified:
            raise SecurityProvenanceError(
                "RoutingDecisionState requires a verified SanitizedPrompt from SecurityGuard.sanitize()."
            )
        assert_not_tainted(self.sanitized_prompt.text, context="RoutingDecisionState.sanitized_prompt")
        assert_not_tainted(self.sanitized_messages, context="RoutingDecisionState.sanitized_messages")
        assert_not_tainted(self.requested_model, context="RoutingDecisionState.requested_model")
        assert_not_tainted(self.tenant_id, context="RoutingDecisionState.tenant_id")
        assert_not_tainted(self.session_role, context="RoutingDecisionState.session_role")
        assert_not_tainted(self.tool_names, context="RoutingDecisionState.tool_names")
