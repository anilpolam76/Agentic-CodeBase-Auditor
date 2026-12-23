"""Two-stage Hybrid Retrieval: Dense ANN + Code BM25 -> RRF -> Cross-Feature Re-Ranker."""

from __future__ import annotations

import time
from dataclasses import dataclass

from codebase_auditor.domain.models import CodeChunk, RetrievalHit
from codebase_auditor.retrieval.bm25 import CodeAwareBM25Index, tokenize_code_identifiers
from codebase_auditor.retrieval.embeddings import EmbeddingProvider
from codebase_auditor.retrieval.vector_store import VectorStoreRepository

SECURITY_QUERY_TERMS = {
    "sql",
    "sqli",
    "injection",
    "idor",
    "auth",
    "authentication",
    "authorization",
    "rbac",
    "jwt",
    "token",
    "secret",
    "password",
    "traversal",
    "path",
    "vulnerability",
    "cve",
    "deserialization",
    "command",
}


@dataclass(frozen=True)
class RetrievalTelemetry:
    hits: list[RetrievalHit]
    elapsed_ms: float
    dense_candidates: int
    lexical_candidates: int


class HybridPgVectorReRanker:
    """Combines vector similarity and identifier-aware BM25 via RRF and structural re-ranking."""

    def __init__(
        self,
        vector_store: VectorStoreRepository,
        embedder: EmbeddingProvider,
        repo_namespace: str = "default",
        rrf_k: int = 60,
    ) -> None:
        self.vector_store = vector_store
        self.embedder = embedder
        self.repo_namespace = repo_namespace
        self.rrf_k = rrf_k
        self.bm25 = CodeAwareBM25Index()
        self._chunk_lookup: dict[str, CodeChunk] = {}

    def index_chunks(self, chunks: list[CodeChunk]) -> int:
        payload: list[tuple[CodeChunk, list[float]]] = []
        for chunk in chunks:
            sinks = " ".join(chunk.ast_metadata.get("security_sinks", []))
            enriched = f"{chunk.symbol_name}\n{sinks}\n{chunk.content}"
            payload.append((chunk, self.embedder.embed(enriched)))
            self._chunk_lookup[chunk.chunk_id] = chunk

        written = self.vector_store.upsert_chunks(payload)
        all_repo_chunks = self.vector_store.get_all_chunks(self.repo_namespace)
        for ch in all_repo_chunks:
            self._chunk_lookup[ch.chunk_id] = ch
        self.bm25.index(all_repo_chunks)
        return written

    def get_chunk(self, chunk_id: str) -> CodeChunk | None:
        return self._chunk_lookup.get(chunk_id)

    def all_indexed_chunks(self) -> list[CodeChunk]:
        return list(self._chunk_lookup.values())

    def retrieve(
        self,
        query: str,
        dense_top_k: int = 20,
        lexical_top_k: int = 20,
        final_top_k: int = 6,
    ) -> RetrievalTelemetry:
        t0 = time.perf_counter()

        q_vec = self.embedder.embed(query)
        dense_results = self.vector_store.search_dense(self.repo_namespace, q_vec, top_k=dense_top_k)
        lexical_results = self.bm25.search(query, top_k=lexical_top_k)

        dense_ranks = {ch.chunk_id: (rank, score) for rank, (ch, score) in enumerate(dense_results, 1)}
        bm25_ranks = {ch.chunk_id: (rank, score) for rank, (ch, score) in enumerate(lexical_results, 1)}

        candidate_ids = set(dense_ranks.keys()) | set(bm25_ranks.keys())
        candidate_chunks: dict[str, CodeChunk] = {}
        for ch, _ in dense_results:
            candidate_chunks[ch.chunk_id] = ch
        for ch, _ in lexical_results:
            candidate_chunks[ch.chunk_id] = ch

        query_tokens = set(tokenize_code_identifiers(query))
        is_security_intent = bool(query_tokens & SECURITY_QUERY_TERMS)

        # Stage 1: Reciprocal Rank Fusion (RRF)
        max_possible_rrf = 2.0 / (self.rrf_k + 1.0)
        hits: list[RetrievalHit] = []

        for cid in candidate_ids:
            chunk = candidate_chunks[cid]
            d_rank, d_score = dense_ranks.get(cid, (None, 0.0))
            b_rank, b_score = bm25_ranks.get(cid, (None, 0.0))

            rrf_raw = 0.0
            if d_rank is not None:
                rrf_raw += 1.0 / (self.rrf_k + d_rank)
            if b_rank is not None:
                rrf_raw += 1.0 / (self.rrf_k + b_rank)
            rrf_norm = rrf_raw / max_possible_rrf

            # Stage 2: Deterministic Cross-Feature Re-Ranker
            symbol_tokens = set(tokenize_code_identifiers(chunk.symbol_name))
            symbol_overlap = (
                len(query_tokens & symbol_tokens) / max(1, len(symbol_tokens))
                if symbol_tokens
                else 0.0
            )

            call_tokens = set(
                tokenize_code_identifiers(" ".join(chunk.ast_metadata.get("calls", [])))
            )
            sinks = chunk.ast_metadata.get("security_sinks", [])
            sink_bonus = min(1.0, 0.45 * len(sinks)) if (is_security_intent and sinks) else 0.0
            call_overlap = (
                len(query_tokens & call_tokens) / max(1, len(query_tokens))
                if call_tokens
                else 0.0
            )
            ast_alignment = min(1.0, sink_bonus + 0.5 * call_overlap)

            scope_completeness = (
                1.0
                if chunk.symbol_kind in {"function", "async_function", "method", "declaration"}
                else 0.55
            )

            rerank_score = (
                0.45 * rrf_norm
                + 0.20 * d_score
                + 0.15 * symbol_overlap
                + 0.12 * ast_alignment
                + 0.08 * scope_completeness
            )

            hits.append(
                RetrievalHit(
                    chunk=chunk,
                    dense_score=round(d_score, 4),
                    bm25_score=round(b_score, 4),
                    rrf_score=round(rrf_raw, 6),
                    rerank_score=round(rerank_score, 4),
                    rank_signals={
                        "rrf_norm": round(rrf_norm, 4),
                        "symbol_overlap": round(symbol_overlap, 4),
                        "ast_alignment": round(ast_alignment, 4),
                        "scope_completeness": round(scope_completeness, 4),
                    },
                )
            )

        hits.sort(key=lambda h: h.rerank_score, reverse=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return RetrievalTelemetry(
            hits=hits[:final_top_k],
            elapsed_ms=elapsed_ms,
            dense_candidates=len(dense_results),
            lexical_candidates=len(lexical_results),
        )
