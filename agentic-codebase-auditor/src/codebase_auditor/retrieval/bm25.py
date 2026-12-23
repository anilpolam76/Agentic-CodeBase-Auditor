"""Identifier-aware Okapi BM25 lexical index tailored for source code symbols."""

from __future__ import annotations

import math
import re
from collections import Counter

from codebase_auditor.domain.models import CodeChunk

IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|\d+")
CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")

STOP_TOKENS = {
    "the",
    "and",
    "for",
    "with",
    "from",
    "that",
    "this",
    "def",
    "return",
    "self",
    "none",
    "true",
    "false",
}


def tokenize_code_identifiers(text: str) -> list[str]:
    """Splits camelCase, PascalCase, and snake_case while preserving full symbol tokens."""
    tokens: list[str] = []
    for raw in IDENTIFIER_RE.findall(text):
        lowered_full = raw.lower()
        if len(lowered_full) > 1 and lowered_full not in STOP_TOKENS:
            tokens.append(lowered_full)
        for snake_part in raw.split("_"):
            if not snake_part:
                continue
            for sub in CAMEL_SPLIT_RE.split(snake_part):
                clean = sub.lower()
                if len(clean) > 1 and clean not in STOP_TOKENS and clean != lowered_full:
                    tokens.append(clean)
    return tokens


class CodeAwareBM25Index:
    """Okapi BM25 lexical scorer over AST-chunked source code."""

    def __init__(self, k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self._chunks: dict[str, CodeChunk] = {}
        self._doc_freqs: Counter[str] = Counter()
        self._term_freqs: dict[str, Counter[str]] = {}
        self._doc_lens: dict[str, int] = {}
        self._avg_dl: float = 1.0

    def index(self, chunks: list[CodeChunk]) -> None:
        self._chunks.clear()
        self._doc_freqs.clear()
        self._term_freqs.clear()
        self._doc_lens.clear()

        for chunk in chunks:
            sinks_str = " ".join(chunk.ast_metadata.get("security_sinks", []))
            calls_str = " ".join(chunk.ast_metadata.get("calls", []))
            composite = f"{chunk.symbol_name} {chunk.symbol_name} {sinks_str} {calls_str} {chunk.content}"
            tokens = tokenize_code_identifiers(composite)
            tf = Counter(tokens)

            self._chunks[chunk.chunk_id] = chunk
            self._term_freqs[chunk.chunk_id] = tf
            self._doc_lens[chunk.chunk_id] = max(1, len(tokens))
            for term in tf:
                self._doc_freqs[term] += 1

        total_docs = len(self._chunks)
        self._avg_dl = (
            sum(self._doc_lens.values()) / total_docs if total_docs > 0 else 1.0
        )

    def search(self, query: str, top_k: int = 20) -> list[tuple[CodeChunk, float]]:
        if not self._chunks:
            return []

        query_terms = tokenize_code_identifiers(query)
        if not query_terms:
            return []

        total_docs = len(self._chunks)
        scored: list[tuple[CodeChunk, float]] = []

        for chunk_id, chunk in self._chunks.items():
            tf_map = self._term_freqs[chunk_id]
            dl = self._doc_lens[chunk_id]
            score = 0.0

            for term in query_terms:
                freq = tf_map.get(term, 0)
                if freq == 0:
                    continue
                df = self._doc_freqs.get(term, 0)
                idf = math.log(1.0 + (total_docs - df + 0.5) / (df + 0.5))
                denom = freq + self.k1 * (1.0 - self.b + self.b * (dl / self._avg_dl))
                score += idf * ((freq * (self.k1 + 1.0)) / denom)

            if score > 0.0:
                scored.append((chunk, score))

        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]
