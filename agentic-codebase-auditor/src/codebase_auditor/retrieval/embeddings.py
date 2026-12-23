"""Deterministic L2-normalized code embedding Strategy for sub-millisecond vector indexing."""

from __future__ import annotations

import hashlib
import math
from abc import ABC, abstractmethod

from codebase_auditor.retrieval.bm25 import tokenize_code_identifiers

# Domain concept expansion bridges natural-language security queries with AST code patterns
SECURITY_CONCEPT_EXPANSIONS: dict[str, list[str]] = {
    "sql": ["execute", "select", "where", "interpolated_sql_query", "sql_execution", "cursor"],
    "sqli": ["execute", "interpolated_sql_query", "sql_execution", "select"],
    "injection": ["execute", "popen", "system", "eval", "interpolated_sql_query", "command_execution"],
    "idor": ["user_id", "person_id", "owner_id", "header", "auth", "token", "account"],
    "auth": ["jwt", "token", "login", "header", "role", "admin", "verify", "decode"],
    "authentication": ["jwt", "token", "header", "verify", "decode", "secret"],
    "traversal": ["path", "open", "file", "filename", "send_file", "filesystem_access", "resolve"],
    "path": ["file", "filename", "open", "filesystem_access", "directory"],
    "secret": ["hardcoded_secret", "api_key", "jwt_secret", "password", "signing_key"],
}


class EmbeddingProvider(ABC):
    """Strategy interface for dense code embeddings."""

    @property
    @abstractmethod
    def dimension(self) -> int:
        raise NotImplementedError

    @abstractmethod
    def embed(self, text: str) -> list[float]:
        raise NotImplementedError


class FeatureHashCodeEmbedder(EmbeddingProvider):
    """Signed feature-hashing embedder (Weinberger et al.) over code tokens & AST n-grams.

    Produces unit-norm vectors (||v||_2 = 1.0) in <0.2ms with zero external network calls,
    making exact/HNSW cosine similarity fast, deterministic, and offline-verifiable.
    """

    def __init__(self, dimension: int = 256) -> None:
        if dimension < 32:
            raise ValueError("Embedding dimension must be >= 32")
        self._dim = dimension

    @property
    def dimension(self) -> int:
        return self._dim

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self._dim
        tokens = tokenize_code_identifiers(text)
        if not tokens:
            vec[0] = 1.0
            return vec

        # 1. Weighted identifier unigrams + security domain expansions
        for tok in tokens:
            self._accumulate(vec, f"tok:{tok}", weight=1.8)
            for expanded in SECURITY_CONCEPT_EXPANSIONS.get(tok, ()):
                self._accumulate(vec, f"sem:{expanded}", weight=1.1)

        # 2. Adjacent identifier bigrams capture call & dataflow phrases
        for idx in range(len(tokens) - 1):
            self._accumulate(vec, f"bi:{tokens[idx]}_{tokens[idx + 1]}", weight=1.4)

        # 3. Character 4-grams handle partial symbol & CWE/API substring similarity
        compact = "".join(tokens)[:512]
        for idx in range(max(0, len(compact) - 3)):
            self._accumulate(vec, f"ng:{compact[idx : idx + 4]}", weight=0.45)

        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0.0:
            vec[0] = 1.0
            return vec
        return [v / norm for v in vec]

    def _accumulate(self, vec: list[float], feature: str, weight: float) -> None:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "little")
        bucket = val % self._dim
        sign = 1.0 if ((val >> 32) & 1) == 0 else -1.0
        vec[bucket] += sign * weight
