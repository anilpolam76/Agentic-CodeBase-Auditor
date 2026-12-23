"""Adapter layer bridging Claude Agent SDK / Anthropic Tool-Use API and deterministic reasoning."""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from codebase_auditor.domain.models import AuditFinding, Severity


@dataclass(frozen=True)
class AuditActionDecision:
    """Single ReAct reasoning decision: either invoke an MCP tool or conclude with findings."""

    agent_role: str
    thought: str
    is_final: bool = False
    tool_name: str = ""
    tool_args: dict[str, Any] = field(default_factory=dict)
    candidate_findings: list[AuditFinding] = field(default_factory=list)


class ReasonerBackend(ABC):
    """Strategy/Adapter interface for driving the ReAct multi-agent decision loop."""

    @property
    @abstractmethod
    def backend_name(self) -> str:
        raise NotImplementedError

    @abstractmethod
    def next_action(
        self,
        query: str,
        step_index: int,
        history: list[dict[str, Any]],
        mcp_tools: list[dict[str, Any]],
    ) -> AuditActionDecision:
        raise NotImplementedError


class ClaudeAgentSDKReasoner(ReasonerBackend):
    """Production Anthropic / Claude Agent SDK tool-use adapter.

    Translates MCP JSON Schema tools to Anthropic tool definitions and drives bounded
    ReAct turns until Claude emits grounded structured vulnerability findings.
    """

    SYSTEM_PROMPT = (
        "You are a Principal Application Security Auditor operating in a bounded ReAct loop. "
        "Use only the provided read-only MCP codebase tools to locate and verify vulnerabilities. "
        "Never guess file names or line numbers. Every finding MUST cite exact indexed file_path, "
        "start_line, end_line, symbol_name, CWE ID, root_cause, and concrete remediation. "
        "When ready to conclude, return a JSON object with key 'findings'."
    )

    def __init__(self, api_key: str, model: str = "claude-sonnet-4-5-20250929") -> None:
        if not api_key:
            raise ValueError("ANTHROPIC_API_KEY is required for ClaudeAgentSDKReasoner.")
        self._api_key = api_key
        self._model = model

    @property
    def backend_name(self) -> str:
        return f"claude-agent-sdk ({self._model})"

    @staticmethod
    def build_sdk_mcp_config(workspace_root: str) -> dict[str, Any]:
        """Returns the canonical `claude-agent-sdk` STDIO MCP server descriptor."""
        return {
            "mcpServers": {
                "codebase-auditor": {
                    "command": "python3",
                    "args": ["-m", "codebase_auditor.cli", "mcp-stdio", "--repo", workspace_root],
                }
            }
        }

    def next_action(
        self,
        query: str,
        step_index: int,
        history: list[dict[str, Any]],
        mcp_tools: list[dict[str, Any]],
    ) -> AuditActionDecision:
        try:
            import anthropic  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "ClaudeAgentSDKReasoner requires `anthropic`. Install via `pip install .[claude]`."
            ) from exc

        client = anthropic.Anthropic(api_key=self._api_key)
        anthropic_tools = [
            {
                "name": t["name"],
                "description": t["description"],
                "input_schema": t["inputSchema"],
            }
            for t in mcp_tools
        ]

        transcript = json.dumps(history[-6:], indent=2) if history else "No prior steps."
        user_msg = (
            f"Audit Objective: {query}\n"
            f"Current ReAct Step: {step_index}\n"
            f"Prior Tool Observations:\n{transcript}\n\n"
            "Either call one MCP tool to gather/verify evidence, or output final JSON findings."
        )

        response = client.messages.create(
            model=self._model,
            max_tokens=2048,
            system=self.SYSTEM_PROMPT,
            tools=anthropic_tools,
            messages=[{"role": "user", "content": user_msg}],
        )

        thought_parts: list[str] = []
        for block in response.content:
            if getattr(block, "type", "") == "text":
                thought_parts.append(block.text)
            elif getattr(block, "type", "") == "tool_use":
                return AuditActionDecision(
                    agent_role="SecurityTriageAgent" if step_index > 1 else "ReconPlannerAgent",
                    thought=" ".join(thought_parts).strip() or f"Invoke {block.name} for evidence.",
                    is_final=False,
                    tool_name=block.name,
                    tool_args=dict(block.input or {}),
                )

        raw_text = "\n".join(thought_parts).strip()
        findings = self._parse_findings_json(raw_text)
        return AuditActionDecision(
            agent_role="GroundingVerifierAgent",
            thought="Synthesized grounded vulnerability findings from verified AST & MCP evidence.",
            is_final=True,
            candidate_findings=findings,
        )

    @staticmethod
    def _parse_findings_json(raw_text: str) -> list[AuditFinding]:
        start = raw_text.find("{")
        end = raw_text.rfind("}")
        if start == -1 or end == -1 or end <= start:
            return []
        try:
            data = json.loads(raw_text[start : end + 1])
        except json.JSONDecodeError:
            return []

        parsed: list[AuditFinding] = []
        for idx, item in enumerate(data.get("findings", []), start=1):
            sev_str = str(item.get("severity", "MEDIUM")).upper()
            sev = Severity(sev_str) if sev_str in Severity.__members__ else Severity.MEDIUM
            parsed.append(
                AuditFinding(
                    finding_id=f"AUD-{idx:03d}",
                    severity=sev,
                    category=str(item.get("category", "Security Defect")),
                    cwe_id=str(item.get("cwe_id", "CWE-20")),
                    title=str(item.get("title", item.get("category", "Finding"))),
                    file_path=str(item.get("file_path", "")),
                    start_line=int(item.get("start_line", 1)),
                    end_line=int(item.get("end_line", 1)),
                    symbol_name=str(item.get("symbol_name", "")),
                    evidence_sha256="",
                    root_cause=str(item.get("root_cause", "")),
                    remediation=str(item.get("remediation", "")),
                )
            )
        return parsed


class DeterministicGraphReasoner(ReasonerBackend):
    """Sub-millisecond offline multi-agent ReAct reasoner for zero-key execution & CI verification.

    Executes genuine multi-agent roles (ReconPlannerAgent -> SecurityTriageAgent ->
    ASTInspectorAgent -> GroundingVerifierAgent) over the exact same MCP server tools.
    """

    @property
    def backend_name(self) -> str:
        return "deterministic-react-graph"

    def next_action(
        self,
        query: str,
        step_index: int,
        history: list[dict[str, Any]],
        mcp_tools: list[dict[str, Any]],
    ) -> AuditActionDecision:
        del mcp_tools  # Schema validated by AuditorMCPServer

        # Step 1 — ReconPlannerAgent: Hybrid RAG search to map high-risk code chunks
        if step_index == 1:
            return AuditActionDecision(
                agent_role="ReconPlannerAgent",
                thought=(
                    "Map attack surface relevant to the audit objective using hybrid "
                    "pgvector + BM25 + RRF code retrieval."
                ),
                tool_name="search_codebase_hybrid",
                tool_args={"query": query, "top_k": 6},
            )

        # Step 2 — SecurityTriageAgent: Deterministic AST + CWE sink scan across repository
        if step_index == 2:
            return AuditActionDecision(
                agent_role="SecurityTriageAgent",
                thought=(
                    "Execute deterministic AST & CWE sink analysis across indexed chunks "
                    "to pinpoint SQLi, IDOR, path traversal, command execution, and secret exposure."
                ),
                tool_name="scan_security_sinks",
                tool_args={},
            )

        # Step 3 — ASTInspectorAgent: Inspect AST metadata of top flagged symbol for call-graph context
        if step_index == 3:
            flagged_symbol = self._extract_first_flagged_symbol(history)
            if flagged_symbol:
                return AuditActionDecision(
                    agent_role="ASTInspectorAgent",
                    thought=(
                        f"Inspect AST call graph, decorators, and parameter trust boundaries "
                        f"for high-priority symbol '{flagged_symbol}'."
                    ),
                    tool_name="inspect_symbol_ast",
                    tool_args={"symbol_query": flagged_symbol},
                )

        # Step 4 — Synthesize candidate findings from verified MCP tool observations
        candidates = self._synthesize_findings_from_history(history)
        return AuditActionDecision(
            agent_role="GroundingVerifierAgent",
            thought=(
                f"Correlated hybrid RAG context with AST sink detections to produce "
                f"{len(candidates)} candidate findings ready for citation grounding verification."
            ),
            is_final=True,
            candidate_findings=candidates,
        )

    @staticmethod
    def _extract_first_flagged_symbol(history: list[dict[str, Any]]) -> str:
        for entry in reversed(history):
            if entry.get("tool_name") == "scan_security_sinks":
                detections = entry.get("structured", {}).get("detections", [])
                if detections:
                    sym = str(detections[0].get("symbol_name", ""))
                    return sym.split(".")[-1] if sym else ""
        return ""

    @staticmethod
    def _synthesize_findings_from_history(history: list[dict[str, Any]]) -> list[AuditFinding]:
        seen_keys: set[str] = set()
        findings: list[AuditFinding] = []

        for entry in history:
            if entry.get("tool_name") != "scan_security_sinks":
                continue
            detections = entry.get("structured", {}).get("detections", [])
            for det in detections:
                dedup_key = f"{det['cwe_id']}:{det['file_path']}:{det['line']}"
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                fid_hash = hashlib.sha1(dedup_key.encode("utf-8")).hexdigest()[:6].upper()
                sev = Severity(det["severity"])
                findings.append(
                    AuditFinding(
                        finding_id=f"{det['cwe_id']}-{fid_hash}",
                        severity=sev,
                        category=det["category"],
                        cwe_id=det["cwe_id"],
                        title=f"{det['category']} in `{det['symbol_name']}`",
                        file_path=det["file_path"],
                        start_line=int(det["chunk_start_line"]),
                        end_line=int(det["chunk_end_line"]),
                        symbol_name=det["symbol_name"],
                        evidence_sha256=det["evidence_sha256"],
                        root_cause=f"Line {det['line']}: {det['summary']}",
                        remediation=det["remediation"],
                    )
                )

        severity_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
        }
        findings.sort(key=lambda f: (severity_rank[f.severity], f.file_path, f.start_line))
        return findings
