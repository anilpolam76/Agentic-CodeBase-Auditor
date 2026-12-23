"""JSON-RPC 2.0 Model Context Protocol (MCP) Server for grounded codebase security auditing.

Implements MCP protocol (`initialize`, `tools/list`, `tools/call`, `resources/list`,
`resources/read`) over STDIO and direct in-memory transport, wrapping every call in
deterministic pre-execution and secret-redaction guardrails.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, TextIO

from codebase_auditor.guardrails.deterministic import (
    PreExecutionGuardrailChain,
    SecretRedactionGuardrail,
)
from codebase_auditor.retrieval.hybrid_reranker import HybridPgVectorReRanker

MCP_PROTOCOL_VERSION = "2024-11-05"

DETERMINISTIC_VULN_PATTERNS: list[dict[str, Any]] = [
    {
        "category": "SQL Injection",
        "cwe_id": "CWE-89",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:execute|executemany|createNativeQuery|executeQuery)\s*\(\s*(?:f['\"]|['\"][^'\"]*(?:%s|\+\s*\w+))",
            re.DOTALL,
        ),
        "summary": "Non-parameterized dynamic SQL query construction reaches execution sink.",
        "remediation": "Use bound query parameters (`cursor.execute(sql, (param,))`) instead of string interpolation.",
    },
    {
        "category": "Insecure Direct Object Reference (IDOR) / Identity Spoofing",
        "cwe_id": "CWE-639",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:request_payload|payload|body|params|query_params)\.get\(\s*['\"](?:user_id|person_id|personId|owner_id|role)['\"]"
        ),
        "summary": "Client-supplied identity or role attribute trusted from request payload instead of server-verified auth context.",
        "remediation": "Resolve caller identity strictly from the verified authentication token/header on the server.",
    },
    {
        "category": "Path Traversal",
        "cwe_id": "CWE-22",
        "regex": re.compile(
            r"(?:open|send_file|Path|os\.path\.join)\s*\([^)]*(?:filename|file_path|report_name|user_path)"
        ),
        "severity": "HIGH",
        "summary": "User-controlled path segment reaches filesystem read sink without canonical root containment check.",
        "remediation": "Canonicalize via `Path.resolve()` and enforce `resolved.is_relative_to(BASE_DIR)` before opening.",
    },
    {
        "category": "Hardcoded Cryptographic Secret",
        "cwe_id": "CWE-798",
        "severity": "HIGH",
        "regex": re.compile(
            r"(?i)\b\w*(?:secret|api[_-]?key|signing[_-]?key|private[_-]?key|password)\w*\b\s*=\s*['\"][^'\"]{8,}['\"]"
        ),
        "summary": "Hardcoded cryptographic signing secret or API key embedded directly in source code.",
        "remediation": "Load secrets at runtime from a secret manager or environment variable and rotate compromised keys.",
    },
    {
        "category": "Command Injection",
        "cwe_id": "CWE-78",
        "severity": "CRITICAL",
        "regex": re.compile(
            r"(?:subprocess\.(?:Popen|run|call)\([^)]*shell\s*=\s*True|os\.system\s*\()",
            re.DOTALL,
        ),
        "summary": "Shell command execution invoked with `shell=True` or `os.system`.",
        "remediation": "Invoke `subprocess.run([...], shell=False)` with an explicit argument list and strict input allowlisting.",
    },
]


class AuditorMCPServer:
    """MCP-compliant codebase tool server protected by deterministic guardrails."""

    def __init__(
        self,
        workspace_root: Path,
        retriever: HybridPgVectorReRanker,
        guardrails: PreExecutionGuardrailChain | None = None,
        redactor: SecretRedactionGuardrail | None = None,
        max_read_lines: int = 160,
    ) -> None:
        self.workspace_root = workspace_root.resolve()
        self.retriever = retriever
        self.guardrails = guardrails or PreExecutionGuardrailChain.default(self.workspace_root)
        self.redactor = redactor or SecretRedactionGuardrail()
        self.max_read_lines = max_read_lines

    @staticmethod
    def tool_registry_schemas() -> list[dict[str, Any]]:
        return [
            {
                "name": "search_codebase_hybrid",
                "description": (
                    "Hybrid semantic + BM25 code search fused with Reciprocal Rank Fusion (RRF) "
                    "and AST cross-feature re-ranking."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "description": "Technical or security search query"},
                        "top_k": {"type": "integer", "default": 5, "minimum": 1, "maximum": 15},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "inspect_symbol_ast",
                "description": "Inspect AST metadata (decorators, parameters, callees, security sinks, line span) for a symbol.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symbol_query": {"type": "string", "description": "Function, method, or class name"},
                    },
                    "required": ["symbol_query"],
                },
            },
            {
                "name": "scan_security_sinks",
                "description": "Run deterministic AST + pattern sink scanner across indexed code chunks for CWE patterns.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "file_filter": {
                            "type": "string",
                            "description": "Optional substring filter on relative file path",
                        }
                    },
                },
            },
            {
                "name": "read_file_slice",
                "description": "Read a line-numbered slice of a repository source file within the workspace jail.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "file_path": {"type": "string", "description": "Workspace-relative file path"},
                        "start_line": {"type": "integer", "default": 1, "minimum": 1},
                        "end_line": {"type": "integer", "default": 120, "minimum": 1},
                    },
                    "required": ["file_path"],
                },
            },
        ]

    def call_tool(self, tool_name: str, tool_args: dict[str, Any] | None = None) -> dict[str, Any]:
        args = tool_args or {}
        verdict = self.guardrails.check(tool_name, args)
        if not verdict.allowed:
            return {
                "isError": True,
                "guardrail": verdict.guardrail_name,
                "content": [{"type": "text", "text": f"GUARDRAIL_BLOCKED: {verdict.reason}"}],
            }

        if tool_name == "search_codebase_hybrid":
            raw_payload = self._tool_search_hybrid(args)
        elif tool_name == "inspect_symbol_ast":
            raw_payload = self._tool_inspect_symbol(args)
        elif tool_name == "scan_security_sinks":
            raw_payload = self._tool_scan_sinks(args)
        elif tool_name == "read_file_slice":
            raw_payload = self._tool_read_slice(args)
        else:  # pragma: no cover - guarded by allowlist
            raw_payload = {"error": f"Unsupported tool: {tool_name}"}

        serialized = json.dumps(raw_payload, indent=2)
        sanitized = self.redactor.sanitize(serialized)
        return {
            "isError": False,
            "content": [{"type": "text", "text": sanitized}],
            "structured": json.loads(sanitized) if not sanitized.endswith("GUARDRAIL]") else raw_payload,
        }

    def _tool_search_hybrid(self, args: dict[str, Any]) -> dict[str, Any]:
        query = str(args.get("query", "")).strip()
        top_k = max(1, min(15, int(args.get("top_k", 5))))
        telemetry = self.retriever.retrieve(query=query, final_top_k=top_k)
        return {
            "query": query,
            "latency_ms": round(telemetry.elapsed_ms, 3),
            "results": [
                {
                    "chunk_id": hit.chunk.chunk_id,
                    "citation": hit.chunk.citation,
                    "file_path": hit.chunk.file_path,
                    "symbol_name": hit.chunk.symbol_name,
                    "symbol_kind": hit.chunk.symbol_kind,
                    "start_line": hit.chunk.start_line,
                    "end_line": hit.chunk.end_line,
                    "rerank_score": hit.rerank_score,
                    "dense_score": hit.dense_score,
                    "bm25_score": hit.bm25_score,
                    "security_sinks": hit.chunk.ast_metadata.get("security_sinks", []),
                    "snippet": hit.chunk.content,
                }
                for hit in telemetry.hits
            ],
        }

    def _tool_inspect_symbol(self, args: dict[str, Any]) -> dict[str, Any]:
        needle = str(args.get("symbol_query", "")).strip().lower()
        matches = [
            {
                "chunk_id": ch.chunk_id,
                "file_path": ch.file_path,
                "symbol_name": ch.symbol_name,
                "symbol_kind": ch.symbol_kind,
                "start_line": ch.start_line,
                "end_line": ch.end_line,
                "ast_metadata": ch.ast_metadata,
            }
            for ch in self.retriever.all_indexed_chunks()
            if needle and needle in ch.symbol_name.lower()
        ]
        return {"symbol_query": needle, "matches": matches[:10]}

    def _tool_scan_sinks(self, args: dict[str, Any]) -> dict[str, Any]:
        file_filter = str(args.get("file_filter", "")).strip().lower()
        detections: list[dict[str, Any]] = []

        for chunk in self.retriever.all_indexed_chunks():
            if file_filter and file_filter not in chunk.file_path.lower():
                continue

            raw_lines = chunk.content.splitlines()
            offset = 1 if raw_lines and raw_lines[0].startswith("# scope:") else 0
            code_lines = raw_lines[offset:]
            code_body = "\n".join(code_lines)

            for rule in DETERMINISTIC_VULN_PATTERNS:
                if rule["cwe_id"] == "CWE-22" and "is_relative_to" in code_body:
                    continue
                for match in rule["regex"].finditer(code_body):
                    rel_line_idx = code_body[: match.start()].count("\n")
                    actual_line = chunk.start_line + rel_line_idx
                    matched_line = code_lines[rel_line_idx].strip() if rel_line_idx < len(code_lines) else ""
                    detections.append(
                        {
                            "category": rule["category"],
                            "cwe_id": rule["cwe_id"],
                            "severity": rule["severity"],
                            "file_path": chunk.file_path,
                            "line": actual_line,
                            "chunk_start_line": chunk.start_line,
                            "chunk_end_line": chunk.end_line,
                            "symbol_name": chunk.symbol_name,
                            "evidence_sha256": chunk.content_sha256,
                            "matched_line": matched_line,
                            "summary": rule["summary"],
                            "remediation": rule["remediation"],
                        }
                    )
        return {"total_detections": len(detections), "detections": detections}

    def _tool_read_slice(self, args: dict[str, Any]) -> dict[str, Any]:
        rel_path = str(args["file_path"])
        target = (self.workspace_root / rel_path).resolve()
        if not target.is_file():
            return {"error": f"File not found: {rel_path}"}

        all_lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(args.get("start_line", 1)))
        requested_end = int(args.get("end_line", start + self.max_read_lines - 1))
        end = min(len(all_lines), requested_end, start + self.max_read_lines - 1)

        numbered = [
            f"{ln:4d} | {all_lines[ln - 1]}" for ln in range(start, end + 1)
        ]
        return {
            "file_path": rel_path,
            "start_line": start,
            "end_line": end,
            "total_lines": len(all_lines),
            "slice": "\n".join(numbered),
        }

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any] | None:
        """Handles a single JSON-RPC 2.0 MCP message."""
        method = request.get("method", "")
        req_id = request.get("id")
        params = request.get("params") or {}

        if method == "notifications/initialized":
            return None

        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {}, "resources": {}},
                "serverInfo": {"name": "agentic-codebase-auditor", "version": "1.0.0"},
            }
        elif method == "tools/list":
            result = {"tools": self.tool_registry_schemas()}
        elif method == "tools/call":
            name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            result = self.call_tool(name, arguments)
        elif method == "resources/list":
            result = {
                "resources": [
                    {
                        "uri": "auditor://index/stats",
                        "name": "AST Index Statistics",
                        "mimeType": "application/json",
                    }
                ]
            }
        elif method == "resources/read":
            uri = str(params.get("uri", ""))
            if uri == "auditor://index/stats":
                chunks = self.retriever.all_indexed_chunks()
                stats = {
                    "indexed_chunks": len(chunks),
                    "files": sorted({c.file_path for c in chunks}),
                }
                result = {
                    "contents": [
                        {
                            "uri": uri,
                            "mimeType": "application/json",
                            "text": json.dumps(stats),
                        }
                    ]
                }
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown resource URI: {uri}"},
                }
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }

        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        """Line-delimited JSON-RPC 2.0 STDIO transport loop for MCP clients."""
        for raw_line in stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                resp = self.handle_jsonrpc(req)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            if resp is not None:
                stdout.write(json.dumps(resp) + "\n")
                stdout.flush()
