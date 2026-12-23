"""Vector store repositories: PostgreSQL + pgvector HNSW backend & in-memory ANN/exact store."""

from __future__ import annotations

import json
from abc import ABC, abstractmethod

from codebase_auditor.domain.models import CodeChunk


class VectorStoreRepository(ABC):
    """Repository abstraction isolating retrieval logic from persistence engine."""

    @abstractmethod
    def upsert_chunks(self, items: list[tuple[CodeChunk, list[float]]]) -> int:
        raise NotImplementedError

    @abstractmethod
    def search_dense(
        self, repo_namespace: str, query_vector: list[float], top_k: int = 20
    ) -> list[tuple[CodeChunk, float]]:
        raise NotImplementedError

    @abstractmethod
    def get_all_chunks(self, repo_namespace: str) -> list[CodeChunk]:
        raise NotImplementedError


class InMemoryVectorStore(VectorStoreRepository):
    """Zero-dependency unit-norm cosine vector store for fast local runs and CI benchmarks."""

    def __init__(self) -> None:
        self._records: dict[str, tuple[CodeChunk, list[float]]] = {}

    def upsert_chunks(self, items: list[tuple[CodeChunk, list[float]]]) -> int:
        written = 0
        for chunk, vector in items:
            existing = self._records.get(chunk.chunk_id)
            if existing is None or existing[0].content_sha256 != chunk.content_sha256:
                self._records[chunk.chunk_id] = (chunk, vector)
                written += 1
        return written

    def search_dense(
        self, repo_namespace: str, query_vector: list[float], top_k: int = 20
    ) -> list[tuple[CodeChunk, float]]:
        scored: list[tuple[CodeChunk, float]] = []
        for chunk, vec in self._records.values():
            if chunk.repo_namespace != repo_namespace:
                continue
            cosine = sum(a * b for a, b in zip(query_vector, vec))
            scored.append((chunk, max(0.0, cosine)))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]

    def get_all_chunks(self, repo_namespace: str) -> list[CodeChunk]:
        return [
            chunk
            for chunk, _ in self._records.values()
            if chunk.repo_namespace == repo_namespace
        ]


class PgVectorStore(VectorStoreRepository):
    """Production PostgreSQL + pgvector repository backed by HNSW cosine distance (`<=>`).

    Uses SHA-256 content-hash conditional upserts so unchanged AST chunks are never re-written.
    """

    UPSERT_SQL = """
        INSERT INTO auditor.code_chunks (
            chunk_id, repo_namespace, file_path, language, symbol_name, symbol_kind,
            start_line, end_line, content, content_sha256, ast_metadata, embedding
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s::vector)
        ON CONFLICT (chunk_id) DO UPDATE SET
            content        = EXCLUDED.content,
            content_sha256 = EXCLUDED.content_sha256,
            ast_metadata   = EXCLUDED.ast_metadata,
            embedding      = EXCLUDED.embedding,
            indexed_at     = CURRENT_TIMESTAMP
        WHERE auditor.code_chunks.content_sha256 <> EXCLUDED.content_sha256;
    """

    SEARCH_HNSW_SQL = """
        SELECT
            chunk_id, repo_namespace, file_path, language, symbol_name, symbol_kind,
            start_line, end_line, content, content_sha256, ast_metadata,
            1.0 - (embedding <=> %s::vector) AS cosine_similarity
        FROM auditor.code_chunks
        WHERE repo_namespace = %s
        ORDER BY embedding <=> %s::vector
        LIMIT %s;
    """

    LOAD_ALL_SQL = """
        SELECT
            chunk_id, repo_namespace, file_path, language, symbol_name, symbol_kind,
            start_line, end_line, content, content_sha256, ast_metadata
        FROM auditor.code_chunks
        WHERE repo_namespace = %s
        ORDER BY file_path, start_line;
    """

    def __init__(self, dsn: str) -> None:
        self._dsn = dsn

    @staticmethod
    def _format_vector_literal(vector: list[float]) -> str:
        return "[" + ",".join(f"{val:.6f}" for val in vector) + "]"

    def _connect(self):
        try:
            import psycopg  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "PgVectorStore requires `psycopg[binary]`. Install via `pip install .[postgres]`."
            ) from exc
        return psycopg.connect(self._dsn)

    def upsert_chunks(self, items: list[tuple[CodeChunk, list[float]]]) -> int:
        if not items:
            return 0
        written = 0
        with self._connect() as conn:
            with conn.cursor() as cur:
                for chunk, vec in items:
                    cur.execute(
                        self.UPSERT_SQL,
                        (
                            chunk.chunk_id,
                            chunk.repo_namespace,
                            chunk.file_path,
                            chunk.language,
                            chunk.symbol_name,
                            chunk.symbol_kind,
                            chunk.start_line,
                            chunk.end_line,
                            chunk.content,
                            chunk.content_sha256,
                            json.dumps(chunk.ast_metadata),
                            self._format_vector_literal(vec),
                        ),
                    )
                    written += cur.rowcount
            conn.commit()
        return written

    def search_dense(
        self, repo_namespace: str, query_vector: list[float], top_k: int = 20
    ) -> list[tuple[CodeChunk, float]]:
        vec_lit = self._format_vector_literal(query_vector)
        results: list[tuple[CodeChunk, float]] = []
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(self.SEARCH_HNSW_SQL, (vec_lit, repo_namespace, vec_lit, top_k))
                for row in cur.fetchall():
                    chunk = CodeChunk(
                        chunk_id=row[0],
                        repo_namespace=row[1],
                        file_path=row[2],
                        language=row[3],
                        symbol_name=row[4],
                        symbol_kind=row[5],
                        start_line=row[6],
                        end_line=row[7],
                        content=row[8],
                        content_sha256=row[9],
                        ast_metadata=row[10] if isinstance(row[10], dict) else json.loads(row[10]),
                    )
                    results.append((chunk, max(0.0, float(row[11]))))
        return results

    def get_all_chunks(self, repo_namespace: str) -> list[CodeChunk]:
        chunks: list[CodeChunk] = []
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(self.LOAD_ALL_SQL, (repo_namespace,))
                for row in cur.fetchall():
                    chunks.append(
                        CodeChunk(
                            chunk_id=row[0],
                            repo_namespace=row[1],
                            file_path=row[2],
                            language=row[3],
                            symbol_name=row[4],
                            symbol_kind=row[5],
                            start_line=row[6],
                            end_line=row[7],
                            content=row[8],
                            content_sha256=row[9],
                            ast_metadata=row[10] if isinstance(row[10], dict) else json.loads(row[10]),
                        )
                    )
        return chunks
