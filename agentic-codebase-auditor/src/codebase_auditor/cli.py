"""Command-line interface for AST indexing, hybrid RAG search, ReAct auditing, and MCP STDIO."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Sequence

from codebase_auditor.agents.react_orchestrator import ReActMultiAgentOrchestrator
from codebase_auditor.config import AuditorConfig


def _format_markdown_report(report_dict: dict) -> str:
    lines = [
        "# Grounded Security Audit Report",
        "",
        f"- **Report ID:** `{report_dict['report_id']}`",
        f"- **Reasoner Backend:** `{report_dict['reasoner_backend']}`",
        f"- **Indexed AST Chunks:** `{report_dict['indexed_chunks']}`",
        f"- **ReAct Steps Executed:** `{report_dict['total_steps']}`",
        f"- **Hybrid Retrieval Latency (P95):** `{report_dict['retrieval_p95_ms']} ms`",
        f"- **End-to-End Triage Latency:** `{report_dict['total_latency_ms']} ms`",
        f"- **Ungrounded Hallucinations Rejected:** `{report_dict['rejected_ungrounded_count']}`",
        "",
        f"## Verified Findings ({len(report_dict['findings'])})",
        "",
    ]
    for finding in report_dict["findings"]:
        lines.extend(
            [
                f"### [{finding['severity']}] {finding['title']} ({finding['cwe_id']})",
                f"- **Citation:** `{finding['citation']}` (`{finding['symbol_name']}`)",
                f"- **AST Evidence SHA-256:** `{finding['evidence_sha256'][:16]}...`",
                f"- **Root Cause:** {finding['root_cause']}",
                f"- **Remediation:** {finding['remediation']}",
                "",
            ]
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codebase-auditor",
        description="Agentic Codebase RAG & Security Auditor (Claude Agent SDK + MCP + pgvector)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_index = sub.add_parser("index", help="Index repository AST chunks into vector store")
    p_index.add_argument("--repo", required=True, help="Path to target repository")
    p_index.add_argument("--namespace", default="default", help="Repository namespace")

    p_query = sub.add_parser("query", help="Run hybrid dense + BM25 + RRF + re-ranked search")
    p_query.add_argument("--repo", required=True, help="Path to target repository")
    p_query.add_argument("--query", required=True, help="Technical or security search query")
    p_query.add_argument("--top-k", type=int, default=5)

    p_audit = sub.add_parser("audit", help="Execute multi-agent ReAct security vulnerability audit")
    p_audit.add_argument("--repo", required=True, help="Path to target repository")
    p_audit.add_argument(
        "--query",
        default="Audit authentication, SQL queries, and file handlers for critical vulnerabilities",
    )
    p_audit.add_argument("--format", choices=["markdown", "json"], default="markdown")

    p_mcp = sub.add_parser("mcp-stdio", help="Start JSON-RPC 2.0 MCP server over STDIO")
    p_mcp.add_argument("--repo", required=True, help="Path to target repository")

    p_check = sub.add_parser("mcp-selfcheck", help="Verify MCP initialize + tools/list + tools/call")
    p_check.add_argument("--repo", required=True, help="Path to target repository")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = AuditorConfig.from_env(
        workspace_root=args.repo,
        repo_namespace=getattr(args, "namespace", "default"),
    )
    orchestrator = ReActMultiAgentOrchestrator(config)

    if args.command == "index":
        count = orchestrator.index_workspace()
        print(json.dumps({"status": "indexed", "chunks": count, "repo": str(config.workspace_root)}))
        return 0

    if args.command == "query":
        orchestrator.index_workspace()
        telemetry = orchestrator.retriever.retrieve(args.query, final_top_k=args.top_k)
        output = {
            "query": args.query,
            "latency_ms": round(telemetry.elapsed_ms, 3),
            "hits": [
                {
                    "citation": h.chunk.citation,
                    "symbol": h.chunk.symbol_name,
                    "rerank_score": h.rerank_score,
                    "signals": h.rank_signals,
                }
                for h in telemetry.hits
            ],
        }
        print(json.dumps(output, indent=2))
        return 0

    if args.command == "audit":
        report = orchestrator.run_audit(args.query)
        payload = report.to_dict()
        if args.format == "json":
            print(json.dumps(payload, indent=2))
        else:
            print(_format_markdown_report(payload))
        return 0

    if args.command == "mcp-stdio":
        orchestrator.index_workspace()
        orchestrator.mcp_server.serve_stdio()
        return 0

    if args.command == "mcp-selfcheck":
        orchestrator.index_workspace()
        init_resp = orchestrator.mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        list_resp = orchestrator.mcp_server.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert init_resp is not None and list_resp is not None
        print(
            json.dumps(
                {
                    "protocolVersion": init_resp["result"]["protocolVersion"],
                    "registeredTools": [t["name"] for t in list_resp["result"]["tools"]],
                    "indexedChunks": len(orchestrator.retriever.all_indexed_chunks()),
                },
                indent=2,
            )
        )
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
