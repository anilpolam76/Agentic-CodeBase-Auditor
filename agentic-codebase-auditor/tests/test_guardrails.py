"""Adversarial security tests for deterministic pre/post-execution guardrails."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from codebase_auditor.chunking.ast_chunker import ASTCodeChunker
from codebase_auditor.domain.models import AuditFinding, Severity
from codebase_auditor.guardrails.deterministic import (
    GroundedCitationVerifier,
    PreExecutionGuardrailChain,
    SecretRedactionGuardrail,
)


class DeterministicGuardrailTests(unittest.TestCase):
    def test_pre_execution_chain_blocks_disallowed_tools_and_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "safe.py").write_text("x = 1\n", encoding="utf-8")
            (root / ".env").write_text("SECRET=123\n", encoding="utf-8")

            chain = PreExecutionGuardrailChain.default(root)

            # 1. Non-allowlisted destructive tool blocked
            v_shell = chain.check("execute_shell_command", {"cmd": "rm -rf /"})
            self.assertFalse(v_shell.allowed)

            # 2. Relative ../ traversal blocked
            v_trav = chain.check("read_file_slice", {"file_path": "../../etc/passwd"})
            self.assertFalse(v_trav.allowed)

            # 3. Absolute path blocked
            v_abs = chain.check("read_file_slice", {"file_path": "/etc/hosts"})
            self.assertFalse(v_abs.allowed)

            # 4. Secret .env read blocked even inside workspace
            v_env = chain.check("read_file_slice", {"file_path": ".env"})
            self.assertFalse(v_env.allowed)

            # 5. Valid in-workspace source file allowed
            v_ok = chain.check("read_file_slice", {"file_path": "safe.py"})
            self.assertTrue(v_ok.allowed)

    def test_secret_redactor_scrubs_aws_anthropic_and_jwt_tokens(self) -> None:
        redactor = SecretRedactionGuardrail()
        raw = (
            "aws=AKIAIOSFODNN7EXAMPLE "
            "claude=sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456 "
            "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456ghi789"
        )
        scrubbed = redactor.sanitize(raw)
        self.assertIn("<REDACTED_AWS_ACCESS_KEY>", scrubbed)
        self.assertIn("<REDACTED_API_KEY>", scrubbed)
        self.assertIn("<REDACTED_JWT_TOKEN>", scrubbed)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", scrubbed)

    def test_citation_verifier_quarantines_hallucinated_files_and_lines(self) -> None:
        fixture_dir = Path(__file__).resolve().parent.parent / "examples" / "vulnerable_service"
        chunks = ASTCodeChunker("verify_test").chunk_directory(fixture_dir)
        verifier = GroundedCitationVerifier(fixture_dir, chunks)

        fake_file_finding = AuditFinding(
            finding_id="F-1",
            severity=Severity.HIGH,
            category="SQLi",
            cwe_id="CWE-89",
            title="Hallucinated controller",
            file_path="non_existent_controller.py",
            start_line=1,
            end_line=10,
            symbol_name="ghost",
            evidence_sha256="",
            root_cause="Fake",
            remediation="Fake",
        )
        ok_fake, _, _ = verifier.verify(fake_file_finding)
        self.assertFalse(ok_fake)

        oob_line_finding = AuditFinding(
            finding_id="F-2",
            severity=Severity.HIGH,
            category="SQLi",
            cwe_id="CWE-89",
            title="Out of bounds line",
            file_path="order_repository.py",
            start_line=500,
            end_line=520,
            symbol_name="find_orders_unsafe",
            evidence_sha256="",
            root_cause="OOB",
            remediation="Fix",
        )
        ok_oob, _, _ = verifier.verify(oob_line_finding)
        self.assertFalse(ok_oob)


if __name__ == "__main__":
    unittest.main()
