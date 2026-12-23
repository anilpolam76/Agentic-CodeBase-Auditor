"""Deterministic tool guardrails (Chain of Responsibility Pattern).

Enforces fail-closed security invariants before MCP tool execution, redacts live secrets
from tool outputs before LLM ingestion, and verifies AST line-span grounding on all findings.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from codebase_auditor.domain.models import AuditFinding, CodeChunk, GuardrailVerdict

ALLOWED_READONLY_TOOLS = frozenset(
    {
        "search_codebase_hybrid",
        "inspect_symbol_ast",
        "scan_security_sinks",
        "read_file_slice",
    }
)

FORBIDDEN_SECRET_FILENAMES = frozenset(
    {
        ".env",
        ".env.local",
        ".env.production",
        "id_rsa",
        "id_ed25519",
    }
)
FORBIDDEN_SECRET_SUFFIXES = (".pem", ".key", ".p12", ".jks", ".pfx")


class ToolCallGuardrail(ABC):
    """Handler node in the pre-execution Chain of Responsibility."""

    @property
    @abstractmethod
    def name(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def evaluate(self, tool_name: str, tool_args: dict[str, Any]) -> GuardrailVerdict:
        raise NotImplementedError


class ToolAllowlistGuardrail(ToolCallGuardrail):
    """Blocks non-allowlisted tools, oversized payloads, and control characters."""

    def __init__(self, allowed_tools: frozenset[str] = ALLOWED_READONLY_TOOLS) -> None:
        self._allowed = allowed_tools

    @property
    def name(self) -> str:
        return "tool_allowlist_guardrail"

    def evaluate(self, tool_name: str, tool_args: dict[str, Any]) -> GuardrailVerdict:
        if tool_name not in self._allowed:
            return GuardrailVerdict(
                allowed=False,
                guardrail_name=self.name,
                reason=f"Tool '{tool_name}' is not in the read-only MCP allowlist.",
            )

        for key, val in tool_args.items():
            if isinstance(val, str):
                if "\x00" in val:
                    return GuardrailVerdict(
                        allowed=False,
                        guardrail_name=self.name,
                        reason=f"Null byte injection detected in argument '{key}'.",
                    )
                if len(val) > 1024:
                    return GuardrailVerdict(
                        allowed=False,
                        guardrail_name=self.name,
                        reason=f"Argument '{key}' exceeds 1024-character safety ceiling.",
                    )

        return GuardrailVerdict(allowed=True, guardrail_name=self.name, reason="ok")


class WorkspacePathJailGuardrail(ToolCallGuardrail):
    """Confines file-reading tools strictly within workspace_root and blocks secret files."""

    def __init__(self, workspace_root: Path) -> None:
        self._root = workspace_root.resolve()

    @property
    def name(self) -> str:
        return "workspace_path_jail_guardrail"

    def evaluate(self, tool_name: str, tool_args: dict[str, Any]) -> GuardrailVerdict:
        raw_path = tool_args.get("file_path")
        if raw_path is None:
            return GuardrailVerdict(allowed=True, guardrail_name=self.name, reason="no_path_arg")

        if not isinstance(raw_path, str) or not raw_path.strip():
            return GuardrailVerdict(
                allowed=False,
                guardrail_name=self.name,
                reason="Argument 'file_path' must be a non-empty relative path string.",
            )

        candidate_input = Path(raw_path)
        if candidate_input.is_absolute() or ".." in candidate_input.parts:
            return GuardrailVerdict(
                allowed=False,
                guardrail_name=self.name,
                reason=f"Path traversal or absolute path blocked: '{raw_path}'.",
            )

        resolved = (self._root / candidate_input).resolve()
        if not resolved.is_relative_to(self._root):
            return GuardrailVerdict(
                allowed=False,
                guardrail_name=self.name,
                reason=f"Symlink or directory escape outside workspace root blocked: '{raw_path}'.",
            )

        lower_name = resolved.name.lower()
        if lower_name in FORBIDDEN_SECRET_FILENAMES or lower_name.endswith(FORBIDDEN_SECRET_SUFFIXES):
            return GuardrailVerdict(
                allowed=False,
                guardrail_name=self.name,
                reason=f"Direct read of credential/key artifact '{resolved.name}' is prohibited.",
            )

        return GuardrailVerdict(allowed=True, guardrail_name=self.name, reason="ok")


class PreExecutionGuardrailChain:
    """Executes ordered deterministic guardrails; fails closed on first rejection."""

    def __init__(self, guardrails: list[ToolCallGuardrail]) -> None:
        self._guardrails = guardrails

    @classmethod
    def default(cls, workspace_root: Path) -> PreExecutionGuardrailChain:
        return cls(
            [
                ToolAllowlistGuardrail(),
                WorkspacePathJailGuardrail(workspace_root),
            ]
        )

    def check(self, tool_name: str, tool_args: dict[str, Any]) -> GuardrailVerdict:
        for guard in self._guardrails:
            verdict = guard.evaluate(tool_name, tool_args)
            if not verdict.allowed:
                return verdict
        return GuardrailVerdict(allowed=True, guardrail_name="chain_passed", reason="ok")


class SecretRedactionGuardrail:
    """Scrubs live credentials from tool observations before sending context to an LLM."""

    PATTERNS: list[tuple[re.Pattern[str], str]] = [
        (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<REDACTED_AWS_ACCESS_KEY>"),
        (re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
        (
            re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC )?PRIVATE KEY-----"),
            "<REDACTED_PRIVATE_KEY>",
        ),
        (
            re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
            "<REDACTED_JWT_TOKEN>",
        ),
    ]

    def __init__(self, max_chars: int = 12_000) -> None:
        self.max_chars = max_chars

    def sanitize(self, text: str) -> str:
        scrubbed = text
        for pattern, replacement in self.PATTERNS:
            scrubbed = pattern.sub(replacement, scrubbed)
        if len(scrubbed) > self.max_chars:
            return scrubbed[: self.max_chars] + "\n... [TRUNCATED BY OUTPUT GUARDRAIL]"
        return scrubbed


class GroundedCitationVerifier:
    """Post-generation hallucination guardrail verifying every finding against AST chunks."""

    def __init__(self, workspace_root: Path, indexed_chunks: list[CodeChunk]) -> None:
        self._root = workspace_root.resolve()
        self._chunks_by_file: dict[str, list[CodeChunk]] = {}
        for chunk in indexed_chunks:
            self._chunks_by_file.setdefault(chunk.file_path, []).append(chunk)

    def verify(self, finding: AuditFinding) -> tuple[bool, AuditFinding | None, str]:
        if finding.start_line < 1 or finding.end_line < finding.start_line:
            return False, None, f"Invalid line span {finding.start_line}-{finding.end_line}."

        file_chunks = self._chunks_by_file.get(finding.file_path)
        if not file_chunks:
            return False, None, f"Unindexed or hallucinated file '{finding.file_path}'."

        target_file = (self._root / finding.file_path).resolve()
        if not target_file.is_relative_to(self._root) or not target_file.is_file():
            return False, None, f"File '{finding.file_path}' missing on disk."

        total_lines = len(target_file.read_text(encoding="utf-8", errors="replace").splitlines())
        if finding.end_line > total_lines:
            return (
                False,
                None,
                f"Cited end_line {finding.end_line} exceeds file length {total_lines}.",
            )

        overlapping = [
            ch
            for ch in file_chunks
            if not (ch.end_line < finding.start_line or ch.start_line > finding.end_line)
        ]
        if not overlapping:
            return False, None, "Citation does not overlap any indexed AST chunk."

        best_chunk = overlapping[0]
        verified = AuditFinding(
            finding_id=finding.finding_id,
            severity=finding.severity,
            category=finding.category,
            cwe_id=finding.cwe_id,
            title=finding.title,
            file_path=finding.file_path,
            start_line=finding.start_line,
            end_line=finding.end_line,
            symbol_name=finding.symbol_name or best_chunk.symbol_name,
            evidence_sha256=best_chunk.content_sha256,
            root_cause=finding.root_cause,
            remediation=finding.remediation,
            grounded=True,
        )
        return True, verified, "verified"
