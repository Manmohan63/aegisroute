"""SemanticCache: High-Precision Vector Cache with Negation Guard & Dual Store Support.

Architectural Rationale:
------------------------
1. Non-Blocking Multi-Tier Embedding Pipeline:
   Importing heavy PyTorch/HuggingFace weights at startup can stall container boot
   probes for 15–45 seconds. SemanticCache avoids startup hangs via a tiered strategy:
   - Tier 1 (Cloud Neural): When `GEMINI_API_KEY` is present (`EMBEDDING_PROVIDER="auto"`
     or `"gemini"`), queries Google's `text-embedding-004` endpoint asynchronously with a
     strict 1.5s timeout budget.
   - Tier 2 (Optional Local Neural): Supports lazy-loaded `sentence-transformers`
     (`all-MiniLM-L6-v2`) only when explicitly requested via `EMBEDDING_PROVIDER="sentence-transformers"`.
   - Tier 3 (Zero-Latency Local TF-IDF + Subword Cosine Fallback): Sub-millisecond
     2048-dimensional L2-normalized feature-hashed vector space combining IDF-prior
     weighted stems, exact tokens, content bigrams, and character 4-grams. Guarantees
     deterministic, instant startup (<1ms) and offline resilience.

2. Cosine Similarity >= 0.92 + Polarity/Negation Guard:
   Pure vector similarity suffers from the classic "antonym proximity trap": sentences
   like "How do I enable 2FA in production?" and "How do I disable 2FA in production?"
   share >85% lexical and contextual structure, regularly scoring 0.93–0.97 cosine
   similarity in dense embedding spaces. SemanticCache pairs the strict 0.92 cosine floor
   with a deterministic Polarity & Antonym Guard (`has_polarity_conflict`) that blocks
   false cache hits whenever negation parity ("not", "never", "without") or operational
   antonyms ("enable"/"disable", "allow"/"block", "encrypt"/"decrypt", `un-`/`non-`
   prefixes) diverge between candidate queries.

3. Dual Storage Backend (Upstash Redis + Automatic In-Memory Vector Fallback):
   Supports distributed caching across stateless replicas via Upstash Redis (`rediss://`
   TLS TCP or `https://` REST) while automatically falling back to an async-safe bounded
   in-memory vector store when `REDIS_URL` is unset or transiently unreachable.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx
import numpy as np

from app.config import Settings, get_settings
from app.provenance import assert_not_tainted

logger = logging.getLogger("aegisroute.cache")


class CacheBackendError(RuntimeError):
    """Raised in STRICT_SECURITY_MODE when Redis/cache backend crashes (fail-closed)."""


# Contraction normalization table applied prior to tokenization & polarity analysis
_CONTRACTIONS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bcan't\b", re.IGNORECASE), "cannot"),
    (re.compile(r"\bwon't\b", re.IGNORECASE), "will not"),
    (re.compile(r"\bdon't\b", re.IGNORECASE), "do not"),
    (re.compile(r"\bdoesn't\b", re.IGNORECASE), "does not"),
    (re.compile(r"\bdidn't\b", re.IGNORECASE), "did not"),
    (re.compile(r"\bisn't\b", re.IGNORECASE), "is not"),
    (re.compile(r"\baren't\b", re.IGNORECASE), "are not"),
    (re.compile(r"\bwasn't\b", re.IGNORECASE), "was not"),
    (re.compile(r"\bweren't\b", re.IGNORECASE), "were not"),
    (re.compile(r"\bshouldn't\b", re.IGNORECASE), "should not"),
    (re.compile(r"\bwouldn't\b", re.IGNORECASE), "would not"),
    (re.compile(r"\bcouldn't\b", re.IGNORECASE), "could not"),
    (re.compile(r"\bwhat's\b", re.IGNORECASE), "what is"),
    (re.compile(r"\bhow's\b", re.IGNORECASE), "how is"),
    (re.compile(r"\bit's\b", re.IGNORECASE), "it is"),
    (re.compile(r"\bi'm\b", re.IGNORECASE), "i am"),
    (re.compile(r"\blet's\b", re.IGNORECASE), "let us"),
]

_NEGATION_TOKENS: frozenset[str] = frozenset(
    {
        "not",
        "no",
        "never",
        "neither",
        "nor",
        "without",
        "none",
        "cannot",
        "nobody",
        "nothing",
        "nowhere",
    }
)

# Operational & directional antonym pairs critical for technical/API queries
_ANTONYM_PAIRS: tuple[tuple[str, str], ...] = (
    ("enable", "disable"),
    ("enabled", "disabled"),
    ("enabling", "disabling"),
    ("activate", "deactivate"),
    ("active", "inactive"),
    ("allow", "block"),
    ("allow", "deny"),
    ("allow", "forbid"),
    ("permit", "forbid"),
    ("whitelist", "blacklist"),
    ("allowlist", "blocklist"),
    ("start", "stop"),
    ("create", "delete"),
    ("create", "destroy"),
    ("add", "remove"),
    ("install", "uninstall"),
    ("mount", "unmount"),
    ("encrypt", "decrypt"),
    ("encrypted", "decrypted"),
    ("encode", "decode"),
    ("lock", "unlock"),
    ("open", "close"),
    ("show", "hide"),
    ("connect", "disconnect"),
    ("increase", "decrease"),
    ("increment", "decrement"),
    ("upgrade", "downgrade"),
    ("import", "export"),
    ("push", "pull"),
    ("public", "private"),
    ("sync", "async"),
    ("synchronous", "asynchronous"),
    ("mutable", "immutable"),
    ("valid", "invalid"),
    ("safe", "unsafe"),
    ("true", "false"),
    ("include", "exclude"),
    ("on", "off"),
    ("up", "down"),
    ("frontend", "backend"),
    ("read", "write"),
    ("client", "server"),
)

_CONVERSATIONAL_FILLER: frozenset[str] = frozenset(
    {
        "please",
        "kindly",
        "can",
        "could",
        "would",
        "you",
        "me",
        "tell",
        "explain",
        "describe",
        "give",
        "help",
        "hi",
        "hello",
        "hey",
        "thanks",
        "thank",
        "briefly",
        "quickly",
    }
)

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "a",
        "an",
        "is",
        "are",
        "was",
        "were",
        "be",
        "been",
        "being",
        "to",
        "of",
        "in",
        "on",
        "at",
        "by",
        "for",
        "with",
        "about",
        "into",
        "from",
        "as",
        "do",
        "does",
        "did",
        "how",
        "what",
        "why",
        "when",
        "where",
        "which",
        "who",
        "i",
        "my",
        "we",
        "our",
        "your",
        "it",
        "this",
        "that",
        "these",
        "those",
    }
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")


def normalize_text(text: str) -> str:
    """Expand contractions, lowercase, and canonicalize whitespace."""
    out = text.strip()
    for pattern, repl in _CONTRACTIONS:
        out = pattern.sub(repl, out)
    return out.lower()


def tokenize(text: str) -> list[str]:
    """Extract normalized alphanumeric tokens."""
    return _TOKEN_RE.findall(normalize_text(text))


def _light_stem(token: str) -> str:
    """Deterministic lightweight suffix stripper for English technical terms."""
    if len(token) <= 4 or token.isdigit():
        return token
    if token.endswith("ies") and len(token) > 5:
        return token[:-3] + "y"
    if token.endswith("ing") and len(token) > 6:
        base = token[:-3]
        if len(base) >= 4 and base[-1] == base[-2]:
            base = base[:-1]
        return base
    if token.endswith("ed") and len(token) > 5:
        return token[:-2]
    if token.endswith("es") and len(token) > 5 and not token.endswith(("ses", "xes", "zes")):
        return token[:-1]
    if token.endswith("s") and not token.endswith("ss") and len(token) > 4:
        return token[:-1]
    return token


def has_polarity_conflict(query_a: str, query_b: str) -> bool:
    """Detect negation parity mismatches or operational antonyms ('enable' vs 'disable').

    Prevents catastrophic semantic cache false-hits when two prompts share identical
    topic entities and grammar while requesting opposite actions.
    """
    tokens_a = set(tokenize(query_a))
    tokens_b = set(tokenize(query_b))

    # 1. Explicit negation parity check (e.g., "should I use X" vs "should I not use X")
    neg_count_a = len(tokens_a & _NEGATION_TOKENS)
    neg_count_b = len(tokens_b & _NEGATION_TOKENS)
    if (neg_count_a % 2) != (neg_count_b % 2):
        return True

    # 2. Curated operational antonym check (e.g., "enable" vs "disable")
    for pos_word, neg_word in _ANTONYM_PAIRS:
        a_has_pos = pos_word in tokens_a and neg_word not in tokens_a
        a_has_neg = neg_word in tokens_a and pos_word not in tokens_a
        b_has_pos = pos_word in tokens_b and neg_word not in tokens_b
        b_has_neg = neg_word in tokens_b and pos_word not in tokens_b
        if (a_has_pos and b_has_neg) or (a_has_neg and b_has_pos):
            return True

    # 3. Morphological negation prefix check (un-, dis-, non-, in-, im-)
    prefixes = ("un", "dis", "non", "in", "im")
    for tok_a in tokens_a:
        for prefix in prefixes:
            if tok_a.startswith(prefix) and len(tok_a) - len(prefix) >= 4:
                root = tok_a[len(prefix) :]
                if root in tokens_b and tok_a not in tokens_b:
                    return True
    for tok_b in tokens_b:
        for prefix in prefixes:
            if tok_b.startswith(prefix) and len(tok_b) - len(prefix) >= 4:
                root = tok_b[len(prefix) :]
                if root in tokens_a and tok_b not in tokens_a:
                    return True

    return False


class LocalTfidfCosineEmbedder:
    """Zero-startup-latency deterministic IDF-weighted token & char-ngram embedder."""

    DIM: int = 2048

    @staticmethod
    def _signed_hash(feature: str) -> tuple[int, float]:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        idx = val % LocalTfidfCosineEmbedder.DIM
        sign = 1.0 if ((val >> 32) & 1) == 0 else -1.0
        return idx, sign

    def embed(self, text: str) -> np.ndarray:
        """Compute L2-normalized 2048-dim TF-IDF + character subword feature vector."""
        vec = np.zeros(self.DIM, dtype=np.float32)
        tokens = tokenize(text)
        if not tokens:
            return vec

        tf_counts: dict[str, int] = {}
        for tok in tokens:
            tf_counts[tok] = tf_counts.get(tok, 0) + 1

        content_stems: list[str] = []

        for tok, count in tf_counts.items():
            # Sublinear TF scaling: 1 + log(tf)
            tf_weight = 1.0 + math.log(count)
            if tok in _CONVERSATIONAL_FILLER:
                idf_prior = 0.08
            elif tok in _STOPWORDS:
                idf_prior = 0.18
            else:
                idf_prior = 1.60

            stem = _light_stem(tok)
            idx_stem, sign_stem = self._signed_hash(f"stem:{stem}")
            vec[idx_stem] += sign_stem * tf_weight * idf_prior

            idx_word, sign_word = self._signed_hash(f"tok:{tok}")
            vec[idx_word] += sign_word * tf_weight * (idf_prior * 0.35)

            if idf_prior > 1.0:
                content_stems.append(stem)
                # Character 4-grams capture morphological & typo similarity on content terms
                padded = f"<{tok}>"
                if len(padded) >= 4:
                    ngrams = [padded[i : i + 4] for i in range(len(padded) - 3)]
                    ngram_scale = (0.30 * tf_weight) / math.sqrt(len(ngrams))
                    for ng in ngrams:
                        idx_ng, sign_ng = self._signed_hash(f"ng:{ng}")
                        vec[idx_ng] += sign_ng * ngram_scale

        # Content-stem bigrams preserve multi-word technical concepts ("rate limit", "system prompt")
        ordered_content = [
            _light_stem(t)
            for t in tokens
            if t not in _CONVERSATIONAL_FILLER and t not in _STOPWORDS
        ]
        for i in range(len(ordered_content) - 1):
            bg = f"bg:{ordered_content[i]}_{ordered_content[i + 1]}"
            idx_bg, sign_bg = self._signed_hash(bg)
            vec[idx_bg] += sign_bg * 0.35

        norm = float(np.linalg.norm(vec))
        if norm > 1e-12:
            vec /= norm
        return vec


@dataclass
class CacheEntry:
    """Stored prompt-completion record with embedding vector and TTL metadata."""

    key: str
    prompt: str
    embedding: list[float]
    embedding_backend: str
    response_payload: dict[str, Any]
    model: str
    created_at: float
    expires_at: float
    hit_count: int = 0
    tenant_id: str = "public"


@dataclass
class CacheLookupResult:
    """Outcome of a semantic cache query."""

    hit: bool
    similarity: float = 0.0
    entry: Optional[CacheEntry] = None
    matched_prompt: Optional[str] = None
    backend: str = "in-memory"
    metadata: dict[str, Any] = field(default_factory=dict)


class SemanticCache:
    """Semantic vector cache supporting Upstash Redis + In-Memory fallback."""

    REDIS_INDEX_KEY = "aegisroute:semantic_cache:keys"
    REDIS_ENTRY_PREFIX = "aegisroute:semantic_cache:entry:"

    def __init__(self, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self.active_similarity_threshold: float = self.settings.CACHE_SIMILARITY_THRESHOLD
        self.aggressive_caching_mode: bool = False
        self._local_embedder = LocalTfidfCosineEmbedder()
        self._st_model: Any = None
        self._memory_store: dict[str, CacheEntry] = {}
        self._lock = asyncio.Lock()
        self._redis_client: Any = None
        self._redis_mode: str = "in-memory"
        self._init_storage_backend()

        # Telemetry counters
        self.hits: int = 0
        self.misses: int = 0
        self.polarity_rejections: int = 0

    def set_similarity_threshold(self, threshold: float, aggressive: bool = True) -> None:
        """Dynamically adjust cosine similarity threshold (e.g., 0.92 -> 0.89 on Cost Anomaly)."""
        self.active_similarity_threshold = round(max(0.0, min(1.0, threshold)), 4)
        self.aggressive_caching_mode = aggressive

    def reset_policy(self) -> None:
        """Restore baseline semantic cache similarity threshold (0.92)."""
        self.active_similarity_threshold = self.settings.CACHE_SIMILARITY_THRESHOLD
        self.aggressive_caching_mode = False

    def _init_storage_backend(self) -> None:
        """Configure Upstash Redis (TCP/TLS or REST) if REDIS_URL is provided; else in-memory."""
        redis_url = (self.settings.REDIS_URL or "").strip()
        if not redis_url:
            self._redis_mode = "in-memory"
            return

        if redis_url.startswith(("redis://", "rediss://")):
            try:
                import redis.asyncio as aioredis

                self._redis_client = aioredis.from_url(
                    redis_url,
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
                self._redis_mode = "redis-tcp"
                logger.info("SemanticCache configured with Redis/Upstash TCP store.")
            except Exception as exc:
                logger.warning(
                    "Failed to initialize Redis client (%s); using in-memory vector store.",
                    exc,
                )
                self._redis_mode = "in-memory"
        elif redis_url.startswith("https://"):
            self._redis_mode = "upstash-rest"
            logger.info("SemanticCache configured with Upstash Redis REST store.")
        else:
            logger.warning("Unrecognized REDIS_URL scheme; defaulting to in-memory vector store.")
            self._redis_mode = "in-memory"

    async def embed_text(self, text: str) -> tuple[np.ndarray, str]:
        """Generate an L2-normalized embedding vector without ever hanging startup."""
        provider = self.settings.EMBEDDING_PROVIDER.lower().strip()

        # Optional lazy sentence-transformers path
        if provider == "sentence-transformers":
            try:
                if self._st_model is None:
                    from sentence_transformers import SentenceTransformer  # type: ignore

                    self._st_model = await asyncio.to_thread(
                        SentenceTransformer, "all-MiniLM-L6-v2"
                    )
                raw_vec = await asyncio.to_thread(
                    self._st_model.encode, text, normalize_embeddings=True
                )
                arr = np.asarray(raw_vec, dtype=np.float32)
                return arr, "sentence-transformers/all-MiniLM-L6-v2"
            except Exception as exc:
                logger.warning(
                    "sentence-transformers unavailable (%s); falling back to local TF-IDF cosine.",
                    exc,
                )

        # Cloud Gemini text-embedding-004 path (only when GEMINI_API_KEY is configured)
        gemini_key = (self.settings.GEMINI_API_KEY or "").strip()
        if provider in ("auto", "gemini") and gemini_key:
            timeout_s = max(0.2, self.settings.EMBEDDING_TIMEOUT_MS / 1000.0)
            url = (
                "https://generativelanguage.googleapis.com/v1beta/"
                "models/text-embedding-004:embedContent"
            )
            payload = {
                "model": "models/text-embedding-004",
                "content": {"parts": [{"text": text[:4000]}]},
            }
            try:
                async with httpx.AsyncClient(timeout=timeout_s) as client:
                    resp = await client.post(
                        url,
                        params={"key": gemini_key},
                        json=payload,
                    )
                    if resp.status_code == 200:
                        values = resp.json().get("embedding", {}).get("values", [])
                        if values:
                            arr = np.asarray(values, dtype=np.float32)
                            norm = float(np.linalg.norm(arr))
                            if norm > 1e-12:
                                arr /= norm
                            return arr, "gemini/text-embedding-004"
            except Exception as exc:
                logger.debug(
                    "Gemini text-embedding-004 fallback to local TF-IDF embedder: %s",
                    exc,
                )

        # Fast deterministic local TF-IDF + char n-gram fallback (<1ms)
        return self._local_embedder.embed(text), "local/tfidf-subword-2048"

    async def _load_entries(self) -> tuple[list[CacheEntry], str]:
        """Fetch active cache entries from Redis/Upstash or fallback in-memory store."""
        now = time.time()

        if getattr(self, "simulate_backend_crash", False):
            err_msg = "Simulated Redis/Cache dependency crash during lookup."
            if self.settings.STRICT_SECURITY_MODE:
                raise CacheBackendError(
                    f"FAILED_DEPENDENCY: {err_msg} Failing closed under STRICT_SECURITY_MODE=true."
                )
            logger.warning("%s; falling back to in-memory cache.", err_msg)

        elif self._redis_mode == "redis-tcp" and self._redis_client is not None:
            try:
                keys = await self._redis_client.smembers(self.REDIS_INDEX_KEY)
                if not keys:
                    return [], "redis-tcp"
                redis_keys = [f"{self.REDIS_ENTRY_PREFIX}{k}" for k in keys]
                raw_items = await self._redis_client.mget(redis_keys)
                entries: list[CacheEntry] = []
                expired_ids: list[str] = []
                for k, raw in zip(keys, raw_items):
                    if not raw:
                        expired_ids.append(k)
                        continue
                    data = json.loads(raw)
                    entry = CacheEntry(**data)
                    if entry.expires_at <= now:
                        expired_ids.append(k)
                    else:
                        entries.append(entry)
                if expired_ids:
                    await self._redis_client.srem(self.REDIS_INDEX_KEY, *expired_ids)
                return entries, "redis-tcp"
            except Exception as exc:
                if self.settings.STRICT_SECURITY_MODE:
                    raise CacheBackendError(
                        f"FAILED_DEPENDENCY: Redis read failure ({exc}) under STRICT_SECURITY_MODE=true."
                    ) from exc
                logger.warning("Redis read error (%s); falling back to in-memory cache.", exc)

        elif self._redis_mode == "upstash-rest" and self.settings.REDIS_URL:
            try:
                headers = {}
                if self.settings.UPSTASH_REDIS_REST_TOKEN:
                    headers["Authorization"] = f"Bearer {self.settings.UPSTASH_REDIS_REST_TOKEN}"
                base = self.settings.REDIS_URL.rstrip("/")
                async with httpx.AsyncClient(timeout=1.5, headers=headers) as client:
                    s_resp = await client.post(base, json=["SMEMBERS", self.REDIS_INDEX_KEY])
                    keys = s_resp.json().get("result") or []
                    if not keys:
                        return [], "upstash-rest"
                    mget_cmd = ["MGET", *[f"{self.REDIS_ENTRY_PREFIX}{k}" for k in keys]]
                    m_resp = await client.post(base, json=mget_cmd)
                    raw_items = m_resp.json().get("result") or []
                    entries = []
                    for raw in raw_items:
                        if not raw:
                            continue
                        entry = CacheEntry(**json.loads(raw))
                        if entry.expires_at > now:
                            entries.append(entry)
                    return entries, "upstash-rest"
            except Exception as exc:
                if self.settings.STRICT_SECURITY_MODE:
                    raise CacheBackendError(
                        f"FAILED_DEPENDENCY: Upstash REST read failure ({exc}) under STRICT_SECURITY_MODE=true."
                    ) from exc
                logger.warning("Upstash REST read error (%s); falling back to in-memory cache.", exc)

        async with self._lock:
            expired = [k for k, v in self._memory_store.items() if v.expires_at <= now]
            for k in expired:
                del self._memory_store[k]
            return list(self._memory_store.values()), "in-memory"

    async def _persist_entry(self, entry: CacheEntry) -> str:
        """Persist a CacheEntry to Redis/Upstash (if active) and mirror to local memory."""
        if getattr(self, "simulate_backend_crash", False) and self.settings.STRICT_SECURITY_MODE:
            raise CacheBackendError(
                "FAILED_DEPENDENCY: Simulated Redis/Cache write failure under STRICT_SECURITY_MODE=true."
            )

        ttl = max(1, int(entry.expires_at - time.time()))
        serialized = json.dumps(
            {
                "key": entry.key,
                "prompt": entry.prompt,
                "embedding": entry.embedding,
                "embedding_backend": entry.embedding_backend,
                "response_payload": entry.response_payload,
                "model": entry.model,
                "created_at": entry.created_at,
                "expires_at": entry.expires_at,
                "hit_count": entry.hit_count,
                "tenant_id": entry.tenant_id,
            }
        )

        # Always keep bounded in-memory mirror for resilience
        async with self._lock:
            if (
                len(self._memory_store) >= self.settings.CACHE_MAX_ENTRIES
                and entry.key not in self._memory_store
            ):
                oldest_key = min(
                    self._memory_store, key=lambda k: self._memory_store[k].created_at
                )
                del self._memory_store[oldest_key]
            self._memory_store[entry.key] = entry

        if self._redis_mode == "redis-tcp" and self._redis_client is not None:
            try:
                pipe = self._redis_client.pipeline()
                pipe.setex(f"{self.REDIS_ENTRY_PREFIX}{entry.key}", ttl, serialized)
                pipe.sadd(self.REDIS_INDEX_KEY, entry.key)
                await pipe.execute()
                return "redis-tcp"
            except Exception as exc:
                if self.settings.STRICT_SECURITY_MODE:
                    raise CacheBackendError(
                        f"FAILED_DEPENDENCY: Redis write failure ({exc}) under STRICT_SECURITY_MODE=true."
                    ) from exc
                logger.warning("Redis write error (%s); stored in-memory.", exc)

        elif self._redis_mode == "upstash-rest" and self.settings.REDIS_URL:
            try:
                headers = {}
                if self.settings.UPSTASH_REDIS_REST_TOKEN:
                    headers["Authorization"] = f"Bearer {self.settings.UPSTASH_REDIS_REST_TOKEN}"
                base = self.settings.REDIS_URL.rstrip("/")
                async with httpx.AsyncClient(timeout=1.5, headers=headers) as client:
                    await client.post(
                        base,
                        json=["SETEX", f"{self.REDIS_ENTRY_PREFIX}{entry.key}", ttl, serialized],
                    )
                    await client.post(base, json=["SADD", self.REDIS_INDEX_KEY, entry.key])
                return "upstash-rest"
            except Exception as exc:
                if self.settings.STRICT_SECURITY_MODE:
                    raise CacheBackendError(
                        f"FAILED_DEPENDENCY: Upstash write failure ({exc}) under STRICT_SECURITY_MODE=true."
                    ) from exc
                logger.warning("Upstash REST write error (%s); stored in-memory.", exc)

        return "in-memory"

    async def lookup(
        self,
        prompt: str,
        tenant_id: Optional[str] = None,
        similarity_override: Optional[float] = None,
    ) -> CacheLookupResult:
        """Search vector store for a semantically equivalent prompt scoped by `tenant_id`."""
        assert_not_tainted((prompt, tenant_id), context="SemanticCache.lookup")
        if not prompt or not prompt.strip():
            self.misses += 1
            return CacheLookupResult(hit=False)

        entries, store_backend = await self._load_entries()
        if not entries:
            self.misses += 1
            return CacheLookupResult(hit=False, backend=store_backend)

        query_vec, emb_backend = await self.embed_text(prompt)
        query_norm = float(np.linalg.norm(query_vec))
        if query_norm <= 1e-12:
            self.misses += 1
            return CacheLookupResult(hit=False, backend=store_backend)

        effective_tenant = (tenant_id or "public").strip().lower()
        threshold = (
            similarity_override
            if similarity_override is not None
            else self.active_similarity_threshold
        )

        best_score = -1.0
        best_entry: Optional[CacheEntry] = None
        polarity_blocked = False

        for candidate in entries:
            if candidate.tenant_id != effective_tenant:
                continue
            if candidate.embedding_backend != emb_backend:
                continue
            cand_vec = np.asarray(candidate.embedding, dtype=np.float32)
            if cand_vec.shape != query_vec.shape:
                continue

            # Vectors are L2-normalized at creation, so dot product equals cosine similarity
            sim = float(np.dot(query_vec, cand_vec))
            if sim >= threshold:
                if has_polarity_conflict(prompt, candidate.prompt):
                    polarity_blocked = True
                    self.polarity_rejections += 1
                    logger.info(
                        "SemanticCache rejected antonym/negation false-hit (sim=%.4f): %r vs %r",
                        sim,
                        prompt[:80],
                        candidate.prompt[:80],
                    )
                    continue
                if sim > best_score:
                    best_score = sim
                    best_entry = candidate

        if best_entry is not None and best_score >= threshold:
            best_entry.hit_count += 1
            self.hits += 1
            return CacheLookupResult(
                hit=True,
                similarity=round(min(1.0, best_score), 4),
                entry=best_entry,
                matched_prompt=best_entry.prompt,
                backend=store_backend,
                metadata={"embedding_backend": emb_backend, "tenant_id": effective_tenant},
            )

        self.misses += 1
        return CacheLookupResult(
            hit=False,
            similarity=round(max(0.0, best_score), 4),
            backend=store_backend,
            metadata={
                "embedding_backend": emb_backend,
                "polarity_rejected": polarity_blocked,
                "tenant_id": effective_tenant,
            },
        )

    async def store(
        self,
        prompt: str,
        response_payload: dict[str, Any],
        model: str,
        tenant_id: Optional[str] = None,
        ttl_seconds_override: Optional[int] = None,
    ) -> CacheEntry:
        """Embed and persist a sanitized prompt + LLM completion into the tenant-isolated cache."""
        vec, emb_backend = await self.embed_text(prompt)
        now = time.time()
        effective_tenant = (tenant_id or "public").strip().lower()
        ttl = (
            ttl_seconds_override
            if ttl_seconds_override is not None
            else self.settings.CACHE_TTL_SECONDS
        )
        key = hashlib.sha256(
            f"{effective_tenant}:{emb_backend}:{normalize_text(prompt)}".encode("utf-8")
        ).hexdigest()[:24]
        entry = CacheEntry(
            key=key,
            prompt=prompt,
            embedding=vec.tolist(),
            embedding_backend=emb_backend,
            response_payload=response_payload,
            model=model,
            created_at=now,
            expires_at=now + ttl,
            hit_count=0,
            tenant_id=effective_tenant,
        )
        await self._persist_entry(entry)
        return entry

    async def clear(self) -> None:
        """Clear all entries (useful for deterministic test isolation)."""
        async with self._lock:
            self._memory_store.clear()
        if self._redis_mode == "redis-tcp" and self._redis_client is not None:
            try:
                keys = await self._redis_client.smembers(self.REDIS_INDEX_KEY)
                if keys:
                    await self._redis_client.delete(
                        self.REDIS_INDEX_KEY,
                        *[f"{self.REDIS_ENTRY_PREFIX}{k}" for k in keys],
                    )
            except Exception:
                pass
        self.hits = 0
        self.misses = 0
        self.polarity_rejections = 0

    @property
    def hit_rate_pct(self) -> float:
        """Compute cache hit percentage across all cache lookups."""
        total = self.hits + self.misses
        if total == 0:
            return 0.0
        return round((self.hits / total) * 100.0, 2)
