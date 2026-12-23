"""Reproducible latency benchmark verifying sub-200ms SLA for hybrid RAG & ReAct triage."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import tempfile
from pathlib import Path

from codebase_auditor.agents.react_orchestrator import ReActMultiAgentOrchestrator
from codebase_auditor.config import AuditorConfig

QUERIES = [
    "SQL injection in dynamic order lookup execute query",
    "IDOR client person_id identity spoofing in token exchange",
    "Path traversal in invoice file download handler",
    "Hardcoded JWT signing secret in authentication service",
    "Verify RBAC authorization headers and session validation",
]


def _generate_synthetic_corpus(root: Path, module_count: int = 80) -> None:
    """Generates ~240+ realistic AST chunks across 80 service modules plus vulnerable fixtures."""
    src_dir = root / "services"
    src_dir.mkdir(parents=True, exist_ok=True)

    for idx in range(module_count):
        code = f'''"""Generated microservice module {idx}."""

class InventoryService{idx}:
    def get_stock_level(self, sku_id: str, warehouse_code: str) -> dict:
        normalized = sku_id.strip().upper()
        return {{"sku": normalized, "warehouse": warehouse_code, "qty": {idx * 10}}}

    def reserve_allocation(self, order_id: str, units: int) -> bool:
        if units <= 0:
            raise ValueError("units must be positive")
        return len(order_id) > 3

    def reconcile_ledger_snapshot(self, partition_key: str) -> int:
        return hash(partition_key) % 1000
'''
        (src_dir / f"inventory_service_{idx:03d}.py").write_text(code, encoding="utf-8")

    # Copy real vulnerable fixtures so audit also exercises full CWE grounding
    fixture_dir = Path(__file__).resolve().parent.parent / "examples" / "vulnerable_service"
    vuln_dest = root / "vulnerable_core"
    vuln_dest.mkdir(parents=True, exist_ok=True)
    for py_file in fixture_dir.glob("*.py"):
        (vuln_dest / py_file.name).write_text(py_file.read_text(encoding="utf-8"), encoding="utf-8")


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def main() -> int:
    parser = argparse.ArgumentParser(description="Run hybrid RAG & ReAct latency benchmark")
    parser.add_argument("--modules", type=int, default=80, help="Number of synthetic modules")
    parser.add_argument("--iterations", type=int, default=50, help="Hybrid search iterations")
    parser.add_argument("--enforce-sla-ms", type=float, default=200.0, help="Max allowed P95 ms")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_path = Path(tmp_dir)
        _generate_synthetic_corpus(tmp_path, module_count=args.modules)

        config = AuditorConfig.from_env(workspace_root=tmp_path, repo_namespace="bench")
        orchestrator = ReActMultiAgentOrchestrator(config)
        indexed_count = orchestrator.index_workspace()

        retrieval_times: list[float] = []
        for i in range(args.iterations):
            q = QUERIES[i % len(QUERIES)]
            tel = orchestrator.retriever.retrieve(q, final_top_k=6)
            retrieval_times.append(tel.elapsed_ms)

        triage_times: list[float] = []
        last_report = None
        for q in QUERIES:
            rep = orchestrator.run_audit(q)
            triage_times.append(rep.total_latency_ms)
            last_report = rep

        ret_sorted = sorted(retrieval_times)
        tri_sorted = sorted(triage_times)

        summary = {
            "indexed_ast_chunks": indexed_count,
            "hybrid_retrieval_ms": {
                "mean": round(statistics.mean(ret_sorted), 2),
                "p50": round(percentile(ret_sorted, 50), 2),
                "p95": round(percentile(ret_sorted, 95), 2),
                "p99": round(percentile(ret_sorted, 99), 2),
            },
            "end_to_end_react_triage_ms": {
                "mean": round(statistics.mean(tri_sorted), 2),
                "p50": round(percentile(tri_sorted, 50), 2),
                "p95": round(percentile(tri_sorted, 95), 2),
            },
            "verified_findings": len(last_report.findings) if last_report else 0,
            "sla_target_ms": args.enforce_sla_ms,
            "sla_passed": percentile(tri_sorted, 95) < args.enforce_sla_ms,
        }
        print(json.dumps(summary, indent=2))

        if not summary["sla_passed"]:
            print(
                f"SLA FAILURE: P95 triage {summary['end_to_end_react_triage_ms']['p95']}ms "
                f">= {args.enforce_sla_ms}ms",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
