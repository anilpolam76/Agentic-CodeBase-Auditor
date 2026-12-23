"""JSON-RPC 2.0 protocol and STDIO transport tests for AuditorMCPServer."""

from __future__ import annotations

import io
import json
import pathlib
import unittest

from codebase_auditor.chunking.ast_chunker import ASTCodeChunker
from codebase_auditor.mcp_server.server import AuditorMCPServer
from codebase_auditor.retrieval.embeddings import FeatureHashCodeEmbedder
from codebase_auditor.retrieval.hybrid_reranker import HybridPgVectorReRanker
from codebase_auditor.retrieval.vector_store import InMemoryVectorStore


class MCPServerProtocolTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture_dir = (
            pathlib.Path(__file__).resolve().parent.parent / "examples" / "vulnerable_service"
        )
        chunks = ASTCodeChunker("mcp_test").chunk_directory(self.fixture_dir)
        retriever = HybridPgVectorReRanker(
            InMemoryVectorStore(), FeatureHashCodeEmbedder(), repo_namespace="mcp_test"
        )
        retriever.index_chunks(chunks)
        self.server = AuditorMCPServer(self.fixture_dir, retriever)

    def test_stdio_jsonrpc_handshake_and_tool_execution(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "search_codebase_hybrid",
                    "arguments": {"query": "SQL injection in order lookup", "top_k": 2},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "read_file_slice",
                    "arguments": {"file_path": "../pyproject.toml"},
                },
            },
        ]
        stdin_buf = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout_buf = io.StringIO()

        self.server.serve_stdio(stdin=stdin_buf, stdout=stdout_buf)
        responses = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]

        self.assertEqual(len(responses), 4)  # Notification produces no response per JSON-RPC 2.0
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "agentic-codebase-auditor")
        self.assertEqual(len(responses[1]["result"]["tools"]), 4)
        self.assertFalse(responses[2]["result"]["isError"])
        self.assertTrue(responses[3]["result"]["isError"])  # Traversal blocked by guardrail


if __name__ == "__main__":
    unittest.main()
