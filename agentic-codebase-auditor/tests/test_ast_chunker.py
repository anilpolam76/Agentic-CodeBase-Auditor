"""Unit tests for syntax-preserving AST chunking strategies."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from codebase_auditor.chunking.ast_chunker import (
    ASTCodeChunker,
    BraceScopedPolyglotStrategy,
    PythonASTChunkStrategy,
)


class ASTChunkerTests(unittest.TestCase):
    def test_python_ast_preserves_decorators_class_scope_and_sql_sinks(self) -> None:
        source = '''import sqlite3

@require_role("ADMIN")
def purge_user(conn, user_id: str):
    cur = conn.cursor()
    cur.execute(f"DELETE FROM users WHERE id = '{user_id}'")

class TokenGateway:
    @audit_log
    async def exchange_token(self, header_uid: str) -> str:
        return header_uid.strip()
'''
        strategy = PythonASTChunkStrategy()
        chunks = strategy.chunk_source("repo_a", "app/security.py", source)

        by_symbol = {c.symbol_name: c for c in chunks}
        self.assertIn("purge_user", by_symbol)
        self.assertIn("TokenGateway.exchange_token", by_symbol)

        purge_chunk = by_symbol["purge_user"]
        self.assertEqual(purge_chunk.start_line, 3)  # Includes @require_role decorator
        self.assertIn("interpolated_sql_query", purge_chunk.ast_metadata["security_sinks"])
        self.assertIn("sql_execution", purge_chunk.ast_metadata["security_sinks"])

        method_chunk = by_symbol["TokenGateway.exchange_token"]
        self.assertEqual(method_chunk.symbol_kind, "method")
        self.assertIn("audit_log", method_chunk.ast_metadata["decorators"])

    def test_java_polyglot_strategy_preserves_annotations(self) -> None:
        java_src = '''@RestController
@PreAuthorize("hasRole('ADMIN')")
public class UserController {
    public String findUser(String personId) {
        return jdbcTemplate.query("SELECT * FROM users WHERE id=" + personId);
    }
}
'''
        chunks = BraceScopedPolyglotStrategy("java").chunk_source(
            "repo_java", "src/UserController.java", java_src
        )
        self.assertEqual(len(chunks), 1)
        self.assertEqual(chunks[0].start_line, 1)
        self.assertIn("sql_execution", chunks[0].ast_metadata["security_sinks"])
        self.assertIn("identity_trust_boundary", chunks[0].ast_metadata["security_sinks"])

    def test_directory_chunker_skips_excluded_folders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "service.py").write_text("def health() -> str:\n    return 'ok'\n", encoding="utf-8")
            venv_dir = root / ".venv"
            venv_dir.mkdir()
            (venv_dir / "ignored.py").write_text("def bad(): pass\n", encoding="utf-8")

            chunks = ASTCodeChunker("demo").chunk_directory(root)
            self.assertEqual(len(chunks), 1)
            self.assertEqual(chunks[0].file_path, "service.py")


if __name__ == "__main__":
    unittest.main()
