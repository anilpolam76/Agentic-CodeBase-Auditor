"""Core immutable domain entities for AST indexing, hybrid RAG, guardrails, and ReAct triage."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclass(frozen=True)
class CodeChunk:
    """Syntax-preserving AST code unit with provenance metadata."""

    chunk_id: str
    repo_namespace: str
    file_path: str
    language: str
    symbol_name: str
    symbol_kind: str  # "function" | "async_function" | "method" | "class" | "module_block"
    start_line: int
    end_line: int
    content: str
    content_sha256: str
    ast_metadata: dict[str, Any] = field(default_factory=dict)

    @staticmethod
    def compute_sha256(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    @classmethod
    def build(
        cls,
        repo_namespace: str,
        file_path: str,
        language: str,
        symbol_name: str,
        symbol_kind: str,
        start_line: int,
        end_line: int,
        content: str,
        ast_metadata: dict[str, Any] | None = None,
    ) -> CodeChunk:
        content_hash = cls.compute_sha256(content)
        raw_key = f"{repo_namespace}:{file_path}:{symbol_name}:{start_line}-{end_line}"
        chunk_id = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()[:20]
        return cls(
            chunk_id=chunk_id,
            repo_namespace=repo_namespace,
            file_path=file_path,
            language=language,
            symbol_name=symbol_name,
            symbol_kind=symbol_kind,
            start_line=start_line,
            end_line=end_line,
            content=content,
            content_sha256=content_hash,
            ast_metadata=ast_metadata or {},
        )

    @property
    def citation(self) -> str:
        return f"{self.file_path}:{self.start_line}-{self.end_line}"


@dataclass(frozen=True)
class RetrievalHit:
    """Scored candidate returned by hybrid dense + BM25 + RRF + cross-feature re-ranking."""

    chunk: CodeChunk
    dense_score: float
    bm25_score: float
    rrf_score: float
    rerank_score: float
    rank_signals: dict[str, float] = field(default_factory=dict)


@dataclass(frozen=True)
class GuardrailVerdict:
    """Deterministic pre/post-execution policy evaluation result."""

    allowed: bool
    guardrail_name: str
    reason: str
    sanitized_text: str | None = None


@dataclass(frozen=True)
class AgentStep:
    """Single Thought -> Action -> Observation trace entry in the ReAct loop."""

    step_index: int
    agent_role: str
    thought: str
    tool_name: str
    tool_args: dict[str, Any]
    observation_preview: str
    latency_ms: float


@dataclass(frozen=True)
class AuditFinding:
    """Grounded security vulnerability finding verified against indexed AST spans."""

    finding_id: str
    severity: Severity
    category: str
    cwe_id: str
    title: str
    file_path: str
    start_line: int
    end_line: int
    symbol_name: str
    evidence_sha256: str
    root_cause: str
    remediation: str
    grounded: bool = True

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = self.severity.value
        payload["citation"] = f"{self.file_path}:{self.start_line}-{self.end_line}"
        return payload


@dataclass(frozen=True)
class AuditReport:
    """Structured end-to-end multi-agent audit output."""

    report_id: str
    repo_namespace: str
    query: str
    reasoner_backend: str
    indexed_chunks: int
    steps: list[AgentStep]
    findings: list[AuditFinding]
    rejected_ungrounded_count: int
    retrieval_p95_ms: float
    total_latency_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "report_id": self.report_id,
            "repo_namespace": self.repo_namespace,
            "query": self.query,
            "reasoner_backend": self.reasoner_backend,
            "indexed_chunks": self.indexed_chunks,
            "total_steps": len(self.steps),
            "rejected_ungrounded_count": self.rejected_ungrounded_count,
            "retrieval_p95_ms": round(self.retrieval_p95_ms, 2),
            "total_latency_ms": round(self.total_latency_ms, 2),
            "findings": [f.to_dict() for f in self.findings],
            "trace": [asdict(s) for s in self.steps],
        }
