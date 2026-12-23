"""End-to-end integration tests for ReActMultiAgentOrchestrator, circuit breaker, and grounding."""

from __future__ import annotations

import pathlib
import unittest
from typing import Any

from codebase_auditor.agents.llm_client import AuditActionDecision, ReasonerBackend
from codebase_auditor.agents.react_orchestrator import ReActMultiAgentOrchestrator
from codebase_auditor.config import AuditorConfig
from codebase_auditor.domain.models import AuditFinding, Severity


class _LoopingAndHallucinatingMockReasoner(ReasonerBackend):
    """Simulates an LLM attempting a duplicate tool loop and emitting an ungrounded finding."""

    @property
    def backend_name(self) -> str:
        return "mock-adversarial-llm"

    def next_action(
        self,
        query: str,
        step_index: int,
        history: list[dict[str, Any]],
        mcp_tools: list[dict[str, Any]],
    ) -> AuditActionDecision:
        if step_index in (1, 2):
            # Identical tool call on step 2 must trip CircuitBreaker
            return AuditActionDecision(
                agent_role="SecurityTriageAgent",
                thought="Run sink scan",
                tool_name="scan_security_sinks",
                tool_args={},
            )
        return AuditActionDecision(
            agent_role="GroundingVerifierAgent",
            thought="Done",
            is_final=True,
            candidate_findings=[],
        )


class _HallucinationMockReasoner(ReasonerBackend):
    @property
    def backend_name(self) -> str:
        return "mock-hallucinator"

    def next_action(
        self,
        query: str,
        step_index: int,
        history: list[dict[str, Any]],
        mcp_tools: list[dict[str, Any]],
    ) -> AuditActionDecision:
        return AuditActionDecision(
            agent_role="GroundingVerifierAgent",
            thought="Concluding with 1 real and 1 hallucinated finding",
            is_final=True,
            candidate_findings=[
                AuditFinding(
                    finding_id="REAL-1",
                    severity=Severity.CRITICAL,
                    category="SQL Injection",
                    cwe_id="CWE-89",
                    title="Unsafe SQL",
                    file_path="order_repository.py",
                    start_line=14,
                    end_line=20,
                    symbol_name="OrderRepository.find_orders_unsafe",
                    evidence_sha256="",
                    root_cause="Interpolated f-string SQL",
                    remediation="Parameterize query",
                ),
                AuditFinding(
                    finding_id="FAKE-1",
                    severity=Severity.HIGH,
                    category="RCE",
                    cwe_id="CWE-94",
                    title="Hallucinated file",
                    file_path="imaginary_module.py",
                    start_line=1,
                    end_line=15,
                    symbol_name="imaginary",
                    evidence_sha256="",
                    root_cause="Hallucinated",
                    remediation="None",
                ),
            ],
        )


class ReActOrchestratorIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fixture_dir = (
            pathlib.Path(__file__).resolve().parent.parent / "examples" / "vulnerable_service"
        )
        self.config = AuditorConfig.from_env(workspace_root=self.fixture_dir, repo_namespace="e2e")

    def test_end_to_end_audit_detects_all_four_cwes_under_200ms_with_zero_false_positives(self) -> None:
        orchestrator = ReActMultiAgentOrchestrator(self.config)
        report = orchestrator.run_audit(
            "Audit authentication, SQL queries, and file download handlers for vulnerabilities"
        )

        self.assertLess(report.total_latency_ms, 200.0)
        self.assertEqual(report.rejected_ungrounded_count, 0)

        cwes = {f.cwe_id for f in report.findings}
        self.assertEqual(cwes, {"CWE-89", "CWE-639", "CWE-22", "CWE-798"})

        flagged_symbols = {f.symbol_name for f in report.findings}
        self.assertNotIn("OrderRepository.find_orders_parameterized", flagged_symbols)
        self.assertNotIn("download_invoice_safe", flagged_symbols)
        self.assertNotIn("AuthController.safe_resolve_caller", flagged_symbols)

        for finding in report.findings:
            self.assertTrue(finding.grounded)
            self.assertEqual(len(finding.evidence_sha256), 64)

    def test_circuit_breaker_halts_duplicate_tool_loop(self) -> None:
        orchestrator = ReActMultiAgentOrchestrator(
            self.config, reasoner=_LoopingAndHallucinatingMockReasoner()
        )
        report = orchestrator.run_audit("Test loop protection")
        self.assertEqual(report.steps[-1].agent_role, "CircuitBreaker")
        self.assertIn("CIRCUIT_BREAKER_HALT", report.steps[-1].observation_preview)

    def test_grounding_verifier_rejects_hallucinated_finding_and_keeps_valid_one(self) -> None:
        orchestrator = ReActMultiAgentOrchestrator(
            self.config, reasoner=_HallucinationMockReasoner()
        )
        report = orchestrator.run_audit("Test grounding filter")
        self.assertEqual(len(report.findings), 1)
        self.assertEqual(report.findings[0].finding_id, "REAL-1")
        self.assertEqual(report.rejected_ungrounded_count, 1)


if __name__ == "__main__":
    unittest.main()
