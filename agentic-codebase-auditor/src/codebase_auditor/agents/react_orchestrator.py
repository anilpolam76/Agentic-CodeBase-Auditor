"""Bounded ReAct Multi-Agent Security Auditor with Loop Circuit Breaker & Citation Grounding."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

from codebase_auditor.agents.llm_client import (
    ClaudeAgentSDKReasoner,
    DeterministicGraphReasoner,
    ReasonerBackend,
)
from codebase_auditor.chunking.ast_chunker import ASTCodeChunker
from codebase_auditor.config import AuditorConfig
from codebase_auditor.domain.models import AgentStep, AuditFinding, AuditReport
from codebase_auditor.guardrails.deterministic import GroundedCitationVerifier
from codebase_auditor.mcp_server.server import AuditorMCPServer
from codebase_auditor.retrieval.embeddings import FeatureHashCodeEmbedder
from codebase_auditor.retrieval.hybrid_reranker import HybridPgVectorReRanker
from codebase_auditor.retrieval.vector_store import (
    InMemoryVectorStore,
    PgVectorStore,
    VectorStoreRepository,
)


class ReActMultiAgentOrchestrator:
    """Coordinates AST indexing, Hybrid RAG, MCP tool execution, and multi-agent ReAct triage."""

    def __init__(
        self,
        config: AuditorConfig,
        reasoner: ReasonerBackend | None = None,
        vector_store: VectorStoreRepository | None = None,
    ) -> None:
        self.config = config
        self.embedder = FeatureHashCodeEmbedder(dimension=config.embedding_dim)
        self.vector_store = vector_store or self._build_vector_store(config)
        self.retriever = HybridPgVectorReRanker(
            vector_store=self.vector_store,
            embedder=self.embedder,
            repo_namespace=config.repo_namespace,
            rrf_k=config.rrf_k,
        )
        self.mcp_server = AuditorMCPServer(
            workspace_root=config.workspace_root,
            retriever=self.retriever,
            max_read_lines=config.max_file_read_lines,
        )
        self.reasoner = reasoner or self._build_reasoner(config)

    @staticmethod
    def _build_vector_store(config: AuditorConfig) -> VectorStoreRepository:
        if config.vector_backend == "postgres":
            return PgVectorStore(config.postgres_dsn)
        return InMemoryVectorStore()

    @staticmethod
    def _build_reasoner(config: AuditorConfig) -> ReasonerBackend:
        if config.reasoner_mode == "claude":
            return ClaudeAgentSDKReasoner(
                api_key=config.anthropic_api_key, model=config.claude_model
            )
        if config.reasoner_mode == "auto" and config.anthropic_api_key:
            try:
                import anthropic  # noqa: F401  # type: ignore[import-not-found]

                return ClaudeAgentSDKReasoner(
                    api_key=config.anthropic_api_key, model=config.claude_model
                )
            except ImportError:
                pass
        return DeterministicGraphReasoner()

    def index_workspace(self) -> int:
        chunker = ASTCodeChunker(repo_namespace=self.config.repo_namespace)
        chunks = chunker.chunk_directory(self.config.workspace_root)
        self.retriever.index_chunks(chunks)
        return len(chunks)

    def run_audit(self, query: str) -> AuditReport:
        t_start = time.perf_counter()

        if not self.retriever.all_indexed_chunks():
            self.index_workspace()

        indexed_chunks = self.retriever.all_indexed_chunks()
        tools = self.mcp_server.tool_registry_schemas()

        history: list[dict[str, Any]] = []
        steps: list[AgentStep] = []
        retrieval_latencies: list[float] = []
        executed_signatures: set[str] = set()
        candidate_findings: list[AuditFinding] = []

        for step_idx in range(1, self.config.max_react_steps + 1):
            step_t0 = time.perf_counter()
            decision = self.reasoner.next_action(
                query=query,
                step_index=step_idx,
                history=history,
                mcp_tools=tools,
            )

            if decision.is_final:
                candidate_findings = decision.candidate_findings
                steps.append(
                    AgentStep(
                        step_index=step_idx,
                        agent_role=decision.agent_role,
                        thought=decision.thought,
                        tool_name="finalize_grounded_report",
                        tool_args={"candidate_count": len(candidate_findings)},
                        observation_preview=f"Submitted {len(candidate_findings)} findings to citation verifier.",
                        latency_ms=round((time.perf_counter() - step_t0) * 1000.0, 3),
                    )
                )
                break

            # Loop-detection circuit breaker prevents redundant identical MCP tool invocations
            call_sig = f"{decision.tool_name}:{json.dumps(decision.tool_args, sort_keys=True)}"
            if call_sig in executed_signatures:
                steps.append(
                    AgentStep(
                        step_index=step_idx,
                        agent_role="CircuitBreaker",
                        thought="Duplicate MCP tool signature detected; halting redundant tool call.",
                        tool_name=decision.tool_name,
                        tool_args=decision.tool_args,
                        observation_preview="CIRCUIT_BREAKER_HALT: duplicate call signature",
                        latency_ms=round((time.perf_counter() - step_t0) * 1000.0, 3),
                    )
                )
                break
            executed_signatures.add(call_sig)

            mcp_response = self.mcp_server.call_tool(decision.tool_name, decision.tool_args)
            step_ms = (time.perf_counter() - step_t0) * 1000.0

            structured = mcp_response.get("structured", {})
            if decision.tool_name == "search_codebase_hybrid" and "latency_ms" in structured:
                retrieval_latencies.append(float(structured["latency_ms"]))

            obs_text = mcp_response["content"][0]["text"]
            preview = obs_text[:240].replace("\n", " ") + ("..." if len(obs_text) > 240 else "")

            steps.append(
                AgentStep(
                    step_index=step_idx,
                    agent_role=decision.agent_role,
                    thought=decision.thought,
                    tool_name=decision.tool_name,
                    tool_args=decision.tool_args,
                    observation_preview=preview,
                    latency_ms=round(step_ms, 3),
                )
            )
            history.append(
                {
                    "step": step_idx,
                    "agent_role": decision.agent_role,
                    "tool_name": decision.tool_name,
                    "tool_args": decision.tool_args,
                    "is_error": mcp_response.get("isError", False),
                    "structured": structured,
                }
            )

        # Post-Generation Deterministic Grounding Verification
        verifier = GroundedCitationVerifier(self.config.workspace_root, indexed_chunks)
        verified_findings: list[AuditFinding] = []
        rejected_count = 0

        for candidate in candidate_findings:
            ok, grounded_finding, _ = verifier.verify(candidate)
            if ok and grounded_finding is not None:
                verified_findings.append(grounded_finding)
            else:
                rejected_count += 1

        p95_ret = (
            sorted(retrieval_latencies)[min(len(retrieval_latencies) - 1, int(0.95 * len(retrieval_latencies)))]
            if retrieval_latencies
            else 0.0
        )
        total_ms = (time.perf_counter() - t_start) * 1000.0

        return AuditReport(
            report_id=str(uuid.uuid4()),
            repo_namespace=self.config.repo_namespace,
            query=query,
            reasoner_backend=self.reasoner.backend_name,
            indexed_chunks=len(indexed_chunks),
            steps=steps,
            findings=verified_findings,
            rejected_ungrounded_count=rejected_count,
            retrieval_p95_ms=p95_ret,
            total_latency_ms=total_ms,
        )
