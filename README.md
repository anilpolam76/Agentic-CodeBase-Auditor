# Agentic Codebase RAG & Security Auditor

[![CI — Tests & Sub-200ms SLA Gate](https://github.com/anilpolam76/agentic-codebase-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/anilpolam76/agentic-codebase-auditor/actions)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)
![MCP 2024-11-05](https://img.shields.io/badge/MCP-2024--11--05-green.svg)
![pgvector HNSW](https://img.shields.io/badge/PostgreSQL-pgvector%20HNSW-336791.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey.svg)

A production-grade **ReAct multi-agent security auditor** and **hybrid codebase RAG engine** built with **Python**, **Claude Agent SDK**, **Model Context Protocol (MCP)**, **PostgreSQL (`pgvector`)**, and **Docker**.

Standard RAG pipelines break on source code: fixed token windows slice decorators away from controller methods, NLP tokenizers mangled `camelCase`/`snake_case` symbols, and unconstrained LLM agents hallucinate line numbers or leak credentials. This engine solves all three failure modes via **syntax-preserving AST chunking**, **two-stage hybrid `pgvector` + BM25 Reciprocal Rank Fusion (RRF) re-ranking**, and **fail-closed deterministic tool guardrails**.

---

## System Architecture

```mermaid
flowchart LR
    subgraph Indexing["1. Syntax-Preserving Ingestion"]
        REPO["Source Repository\n(Python / Java / TS / SQL)"] --> AST["ASTCodeChunker\n(Strategy Pattern)"]
        AST --> EMB["FeatureHash / Dense\nCode Embedder (256-d)"]
        AST --> BM25["Identifier-Aware\nOkapi BM25 Index"]
        EMB --> PG[("PostgreSQL 16 + pgvector\nHNSW Cosine + SHA-256 Upsert")]
    end

    subgraph Runtime["2. Bounded ReAct Multi-Agent Triage"]
        USER["Audit Objective / PR"] --> ORCH["ReActMultiAgentOrchestrator\n+ Loop Circuit Breaker"]
        ORCH <-->|"Claude Agent SDK /\nDeterministic Graph"| LLM["Planner -> Triage ->\nAST Inspector Agents"]
        ORCH -->|"JSON-RPC 2.0"| GUARD_IN["PreExecutionGuardrailChain\n(Allowlist + Workspace Jail)"]
        GUARD_IN --> MCP["AuditorMCPServer\n(STDIO & In-Process)"]
        MCP --> HYB["HybridPgVectorReRanker\n(RRF + AST Cross-Features)"]
        HYB --> PG
        HYB --> BM25
        MCP --> REDACT["SecretRedactionGuardrail\n(AWS / API / JWT / PEM)"]
        REDACT --> ORCH
        ORCH --> VERIFY["GroundedCitationVerifier\n(SHA-256 Span Proof)"]
        VERIFY --> REPORT["Verified AuditReport\n(CWE + Exact Citations)"]
    end
```

---

## Core Engineering Highlights

### 1. AST-Aware Code Chunking (`src/codebase_auditor/chunking/`)
* **Decorator & Annotation Preservation:** Keeps `@PreAuthorize`, `@require_role`, and route decorators attached to their callable spans (`start_line` through `end_line`) so authorization context is never severed from business logic.
* **Static Call-Graph & Sink Extraction:** Walks AST subtrees during indexing to extract qualified symbol names (`ClassName.method`), imported modules, callee edges, and dangerous sinks (`interpolated_sql_query`, `command_execution`, `filesystem_access`, `hardcoded_secret`).
* **Content-Addressed Idempotency:** Computes `SHA-256` digests per AST chunk; `PgVectorStore` executes conditional `ON CONFLICT (chunk_id) DO UPDATE ... WHERE content_sha256 <> EXCLUDED.content_sha256` upserts so unchanged code skips redundant writes.

### 2. Two-Stage Hybrid `pgvector` Retrieval & Re-Ranking (`src/codebase_auditor/retrieval/`)
* **Stage 1 — Candidate Generation + Reciprocal Rank Fusion (RRF):** Combines dense `pgvector` HNSW cosine similarity (`embedding <=> query::vector`) with an identifier-splitting **Okapi BM25** index (`exchangeTokenForJwt` $\rightarrow$ `exchange`, `token`, `jwt`) using scale-invariant RRF ($k = 60$):
  $$\text{RRF}(d) = \frac{1}{k + r_{\text{dense}}(d)} + \frac{1}{k + r_{\text{bm25}}(d)}$$
* **Stage 2 — Deterministic Cross-Feature Re-Ranker:** Re-scores top candidates across normalized RRF ($0.45$), dense cosine ($0.20$), exact symbol-token overlap ($0.15$), AST security-sink & call-graph alignment ($0.12$), and callable scope completeness ($0.08$).

### 3. Fail-Closed Deterministic Guardrails (`src/codebase_auditor/guardrails/`)
* **`PreExecutionGuardrailChain` (Chain of Responsibility):** Enforces a strict read-only MCP tool allowlist, blocks null-byte/oversized payloads, canonicalizes file paths via `Path.resolve()` + `is_relative_to(workspace_root)` to defeat `../` and symlink escapes, and prohibits reading `.env`/`.pem`/`.key` secrets.
* **`SecretRedactionGuardrail`:** Scrubs AWS keys (`AKIA*`), Anthropic/OpenAI keys (`sk-*`), JWTs, and PEM private keys from tool observations before context is sent to an external LLM.
* **`GroundedCitationVerifier`:** Post-generation anti-hallucination gate verifying that every reported `file_path:start_line-end_line` exists on disk, falls within file bounds, and overlaps an indexed AST chunk—attaching the chunk's `SHA-256` evidence hash and quarantining ungrounded claims.

### 4. Official JSON-RPC 2.0 MCP Server & ReAct Multi-Agent Loop
* Implements MCP (`2024-11-05`) over `STDIO` and in-memory transport (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`), exposing `search_codebase_hybrid`, `inspect_symbol_ast`, `scan_security_sinks`, and `read_file_slice`.
* Includes a **Loop-Detection Circuit Breaker** that halts duplicate `(tool_name, sorted_args)` invocations within the ReAct turn budget.

---

## Verified Latency Benchmark (`sub-200ms` SLA)

Measured across **490 AST chunks** (123 Python service modules) over 100 hybrid queries via `benchmarks/run_latency_benchmark.py`:

| Pipeline Stage | Mean | P50 | P95 | P99 | SLA Target |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Hybrid Retrieval (Dense + BM25 + RRF + Re-Rank)** | `3.36 ms` | `3.35 ms` | **`3.73 ms`** | `3.75 ms` | `< 50 ms` |
| **End-to-End Multi-Agent ReAct Grounded Triage** | `11.19 ms` | `11.47 ms` | **`11.86 ms`** | `11.86 ms` | **`< 200 ms`** |

---

## Quickstart

### 1. Zero-Dependency Local Verification (Tests + Benchmark + Sample Audit)

```bash
# Run all 13 unit, adversarial guardrail, MCP protocol, and ReAct integration tests
make test

# Run the sub-200ms SLA benchmark across ~490 generated AST chunks
make benchmark

# Audit the included vulnerable microservice fixture (SQLi, IDOR, Path Traversal, Hardcoded Secret)
make demo-audit
```

### 2. Full Stack with PostgreSQL 16 + `pgvector` (Docker Compose)

```bash
cp .env.example .env
docker compose up --build
```

### 3. Connect to Claude Code / Claude Agent SDK via MCP (`STDIO`)

```json
{
  "mcpServers": {
    "codebase-auditor": {
      "command": "python3",
      "args": ["-m", "codebase_auditor.cli", "mcp-stdio", "--repo", "/path/to/target/repo"],
      "env": {
        "PYTHONPATH": "/path/to/agentic-codebase-auditor/src"
      }
    }
  }
}
```

To drive live Claude reasoning directly from the CLI, install the optional SDK extras (`pip install -e ".[claude,postgres]"`) and set `ANTHROPIC_API_KEY` (`AUDITOR_REASONER_MODE=claude`).

---

## Design Patterns Used

| Pattern | Implementation | Architectural Purpose |
| :--- | :--- | :--- |
| **Strategy** | `LanguageChunkStrategy`, `EmbeddingProvider`, `ReasonerBackend` | Swap Python AST vs. Java/TS chunkers and Claude SDK vs. deterministic offline reasoners cleanly |
| **Chain of Responsibility** | `PreExecutionGuardrailChain` (`ToolAllowlistGuardrail` $\rightarrow$ `WorkspacePathJailGuardrail`) |Composable, fail-closed security policy checks prior to every MCP tool invocation |
| **Repository** | `VectorStoreRepository` (`PgVectorStore`, `InMemoryVectorStore`) | Decouples hybrid RRF retrieval logic from PostgreSQL `pgvector` HNSW SQL vs. in-memory tests |
| **Adapter** | `ClaudeAgentSDKReasoner` | Bridges MCP JSON Schema tools seamlessly into Anthropic `messages.create` tool-use blocks |
| **Circuit Breaker** | `ReActMultiAgentOrchestrator` signature tracker | Prevents runaway agent loops and bounds token/latency consumption |

See [`docs/ARCHITECTURE_AND_INTERVIEW_GUIDE.md`](docs/ARCHITECTURE_AND_INTERVIEW_GUIDE.md) for deep-dive system design trade-offs and ADRs.
