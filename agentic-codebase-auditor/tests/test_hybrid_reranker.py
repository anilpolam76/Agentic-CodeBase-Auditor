"""Unit tests for identifier tokenization, L2 embeddings, idempotent store, and hybrid RRF re-ranking."""

from __future__ import annotations

import math
import pathlib
import unittest

from codebase_auditor.chunking.ast_chunker import ASTCodeChunker
from codebase_auditor.retrieval.bm25 import tokenize_code_identifiers
from codebase_auditor.retrieval.embeddings import FeatureHashCodeEmbedder
from codebase_auditor.retrieval.hybrid_reranker import HybridPgVectorReRanker
from codebase_auditor.retrieval.vector_store import InMemoryVectorStore


class HybridReRankerTests(unittest.TestCase):
    def test_identifier_tokenizer_splits_camel_and_snake_case(self) -> None:
        tokens = tokenize_code_identifiers("exchangeUserTokenForJwt person_id")
        self.assertIn("exchangeusertokenforjwt", tokens)
        self.assertIn("exchange", tokens)
        self.assertIn("jwt", tokens)
        self.assertIn("person", tokens)

    def test_embedder_produces_unit_norm_vectors(self) -> None:
        embedder = FeatureHashCodeEmbedder(dimension=256)
        vec = embedder.embed("cursor.execute(SELECT * FROM orders WHERE tenant_id = ?)")
        norm = math.sqrt(sum(x * x for x in vec))
        self.assertAlmostEqual(norm, 1.0, places=6)

    def test_idempotent_upsert_and_top1_security_precision(self) -> None:
        fixture_dir = (
            pathlib.Path(__file__).resolve().parent.parent / "examples" / "vulnerable_service"
        )
        chunks = ASTCodeChunker("vuln_fixture").chunk_directory(fixture_dir)

        store = InMemoryVectorStore()
        embedder = FeatureHashCodeEmbedder(dimension=256)
        reranker = HybridPgVectorReRanker(store, embedder, repo_namespace="vuln_fixture")

        first_write = reranker.index_chunks(chunks)
        second_write = reranker.index_chunks(chunks)
        self.assertEqual(first_write, len(chunks))
        self.assertEqual(second_write, 0)  # SHA-256 conditional upsert skips unchanged chunks

        sql_telemetry = reranker.retrieve("SQL injection in order lookup execute query", final_top_k=3)
        self.assertLess(sql_telemetry.elapsed_ms, 200.0)
        self.assertEqual(sql_telemetry.hits[0].chunk.file_path, "order_repository.py")
        self.assertIn("find_orders_unsafe", sql_telemetry.hits[0].chunk.symbol_name)

        idor_telemetry = reranker.retrieve("person_id spoofing in session token exchange", final_top_k=3)
        self.assertEqual(idor_telemetry.hits[0].chunk.file_path, "auth_controller.py")
        self.assertIn("exchange_user_session", idor_telemetry.hits[0].chunk.symbol_name)


if __name__ == "__main__":
    unittest.main()
