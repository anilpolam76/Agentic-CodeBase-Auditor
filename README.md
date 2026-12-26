<div align="center">

# 🛡️ Agentic Codebase RAG & Security Auditor

### A ReAct multi-agent security auditor and hybrid codebase-RAG engine.<br/>Syntax-aware retrieval · fail-closed guardrails · citations you can verify.

[![CI](https://github.com/anilpolam76/agentic-codebase-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/anilpolam76/agentic-codebase-auditor/actions)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat&logo=python&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-2024--11--05-8A2BE2?style=flat)
![pgvector](https://img.shields.io/badge/PostgreSQL_16-pgvector_HNSW-336791?style=flat&logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?style=flat&logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/tests-13_passing-2EA043?style=flat)
![Dependencies](https://img.shields.io/badge/core_runtime_deps-0-2EA043?style=flat)
![License](https://img.shields.io/badge/License-MIT-lightgrey?style=flat)

[**Why**](#-why-this-exists) ·
[**Demo**](#-demo-output) ·
[**Architecture**](#-architecture) ·
[**Highlights**](#-core-engineering-highlights) ·
[**Benchmark**](#-latency-benchmark) ·
[**Quickstart**](#-quickstart) ·
[**MCP Tools**](#-mcp-tools) ·
[**Docs**](#-documentation)

</div>

---

## 🎯 Why This Exists

Generic RAG pipelines and unconstrained LLM agents fail on source code in three predictable ways. This project fixes each one directly.

| ❌ Failure mode | 💥 What goes wrong | ✅ How this engine fixes it |
| :--- | :--- | :--- |
| **Fixed-size chunking** | A 512-token window slices `@PreAuthorize` or `@require_role` away from the method it protects, so the auditor reports false positives and misses taint flow. | **Syntax-preserving AST chunking.** Every chunk is a whole callable, with its decorators, callees and security sinks recorded as metadata. |
| **NLP-style retrieval** | Tokenizers mangle `exchangeTokenForJwt` and `exchange_user_session`. Dense-only search loses exact symbols, and BM25-only search misses concepts. | **Hybrid retrieval.** pgvector HNSW and an identifier-aware BM25 index are fused with **Reciprocal Rank Fusion**, then re-ranked with AST features. |
| **Unbounded agents** | The LLM hallucinates line numbers, leaks credentials into prompts, reads `../../etc/passwd` or loops forever. | **Fail-closed guardrails outside the prompt.** There is a tool allowlist, a workspace path jail, secret redaction, a loop circuit breaker and a citation verifier. |

> [!IMPORTANT]
> The model is never trusted to police itself. Every safety property is enforced by deterministic Python code that sits **between** the agent and the tools.

---

## 🎬 Demo Output

Run `make demo-audit` against the bundled intentionally vulnerable microservice. Real output from the repository:

| Severity | CWE | Finding | Verified citation |
| :---: | :---: | :--- | :--- |
| 🔴 **CRITICAL** | CWE-639 | Identity spoofing / IDOR in `AuthController.exchange_user_session` | `auth_controller.py:15-23` |
| 🔴 **CRITICAL** | CWE-89 | SQL injection in `OrderRepository.find_orders_unsafe` | `order_repository.py:15-21` |
| 🟠 **HIGH** | CWE-798 | Hardcoded signing secret in `auth_controller` | `auth_controller.py:1-13` |
| 🟠 **HIGH** | CWE-22 | Path traversal in `download_invoice_unsafe` | `file_gateway.py:11-15` |

<details>
<summary><b>📋 Show the full generated report</b></summary>

<br/>

```markdown
# Grounded Security Audit Report

- Reasoner Backend:                   deterministic-react-graph
- Indexed AST Chunks:                 10
- ReAct Steps Executed:               4
- Ungrounded Hallucinations Rejected: 0

### [CRITICAL] SQL Injection in `OrderRepository.find_orders_unsafe` (CWE-89)
- Citation:       order_repository.py:15-21 (OrderRepository.find_orders_unsafe)
- AST Evidence:   SHA-256 1ab127acc9587483...
- Root Cause:     Line 18: Non-parameterized dynamic SQL query construction reaches execution sink.
- Remediation:    Use bound query parameters (cursor.execute(sql, (param,))) instead of string interpolation.
```

</details>

Every finding carries an **exact `file:start-end` citation** and the **SHA-256 of the AST chunk** that backs it. Claims that cannot be grounded are quarantined, not reported.

---

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph IDX["1 · Syntax-Preserving Ingestion"]
        direction TB
        REPO["📁 Source repository<br/>Python · Java · TS · JS · SQL"] --> AST["ASTCodeChunker<br/>Strategy pattern"]
        AST --> EMB["Feature-hash embedder<br/>256-d, L2-normalised"]
        AST --> BM25["Identifier-aware<br/>Okapi BM25 index"]
        EMB --> PG[("🐘 PostgreSQL 16 + pgvector<br/>HNSW cosine · SHA-256 upsert")]
    end

    subgraph RUN["2 · Bounded ReAct Multi-Agent Triage"]
        direction TB
        USER["🎯 Audit objective"] --> ORCH["ReActMultiAgentOrchestrator<br/>+ loop circuit breaker"]
        ORCH <--> LLM["Planner → Triage → AST Inspector<br/>Claude tool-use or deterministic graph"]
        ORCH --> GIN["PreExecutionGuardrailChain<br/>allowlist + workspace jail"]
        GIN --> MCP["AuditorMCPServer<br/>JSON-RPC 2.0 · STDIO or in-process"]
        MCP --> HYB["HybridPgVectorReRanker<br/>RRF + AST cross-features"]
        MCP --> RED["SecretRedactionGuardrail<br/>AWS · API keys · JWT · PEM"]
        RED --> ORCH
        ORCH --> VER["GroundedCitationVerifier<br/>SHA-256 span proof"]
        VER --> REP["✅ Verified AuditReport<br/>CWE + exact citations"]
    end

    PG -.-> HYB
    BM25 -.-> HYB
```

### 🔁 One Audit, Step by Step

```mermaid
sequenceDiagram
    autonumber
    participant U as User / CLI
    participant O as ReAct Orchestrator
    participant G as Guardrail Chain
    participant M as MCP Server
    participant R as Hybrid Retriever
    participant V as Citation Verifier

    U->>O: Audit objective
    loop Bounded by AUDITOR_MAX_REACT_STEPS
        O->>O: Reason: choose the next tool call
        O->>G: tools/call (name, args)
        alt Duplicate call, disallowed tool or path escape
            G-->>O: ❌ Blocked (fail closed)
        else Allowed
            G->>M: Forward request
            M->>R: search / inspect / scan / read
            R-->>M: Ranked AST chunks
            M-->>O: Observation (secrets redacted)
        end
    end
    O->>V: Candidate findings
    V->>V: File exists? Lines in bounds? Overlaps an indexed chunk?
    V-->>U: ✅ Grounded findings with SHA-256 evidence, ❌ rest quarantined
```

---

## ⚙️ Core Engineering Highlights

### 1️⃣ AST-Aware Code Chunking · `src/codebase_auditor/chunking/`

| Language | Strategy | Behaviour |
| :--- | :--- | :--- |
| **Python** | `PythonASTChunkStrategy` | Real `ast` parse. One chunk per function, async function or method, qualified as `Class.method`. |
| **Java · TypeScript · JavaScript** | `BraceScopedPolyglotStrategy` | Brace-scoped declarations, annotations and decorators included. |
| **SQL · Vue · other** | `FallbackLineWindowStrategy` | Line-window fallback for formats without a parser. |

- **Decorators stay attached.** `@PreAuthorize`, `@require_role` and route decorators remain inside the chunk span (`start_line` to `end_line`), so authorization context is never severed from business logic.
- **Static call-graph and sink extraction.** Index-time metadata records qualified symbols, imports, callee edges and dangerous sinks such as `interpolated_sql_query`, `command_execution`, `filesystem_access` and `hardcoded_secret`.
- **Content-addressed idempotency.** Each chunk gets a `SHA-256`. `PgVectorStore` upserts with `ON CONFLICT (chunk_id) DO UPDATE ... WHERE content_sha256 <> EXCLUDED.content_sha256`, so unchanged code causes no write.

### 2️⃣ Two-Stage Hybrid Retrieval · `src/codebase_auditor/retrieval/`

**Stage 1: candidate generation and fusion.** Dense pgvector HNSW cosine search (`embedding <=> query::vector`) runs alongside an identifier-splitting **Okapi BM25** index. For example, `exchangeTokenForJwt` becomes `exchange`, `token` and `jwt`, and the full symbol is kept too. The two rankings are fused with scale-invariant **Reciprocal Rank Fusion**:

$$
\mathrm{RRF}(d)=\frac{1}{k+r_{\text{dense}}(d)}+\frac{1}{k+r_{\text{bm25}}(d)},\qquad k=60
$$

**Stage 2: deterministic cross-feature re-ranker.** The top candidates are re-scored with a transparent weighted sum:

| Signal | Weight |
| :--- | :---: |
| Normalised RRF score | **0.45** |
| Dense cosine similarity | **0.20** |
| Exact symbol-token overlap | **0.15** |
| AST security-sink and call-graph alignment | **0.12** |
| Callable scope completeness | **0.08** |

> [!NOTE]
> Linear score blending is avoided on purpose. Cosine is bounded in [-1, 1] and BM25 is unbounded, so RRF fuses by **rank** and needs no calibration. See [ADR-002](docs/ARCHITECTURE_AND_INTERVIEW_GUIDE.md).

### 3️⃣ Fail-Closed Deterministic Guardrails · `src/codebase_auditor/guardrails/`

| Guardrail | Stage | What it enforces |
| :--- | :---: | :--- |
| **`ToolAllowlistGuardrail`** | Pre-call | Only four **read-only** MCP tools may run. Anything else is rejected. |
| **`WorkspacePathJailGuardrail`** | Pre-call | Rejects absolute paths, `..` segments and null bytes. Resolves symlinks with `Path.resolve()` and requires `is_relative_to(workspace_root)`. Blocks `.env*`, `.pem`, `.key`, `.p12`, `.jks` and `.pfx`. |
| **`PreExecutionGuardrailChain`** | Pre-call | Chain of Responsibility that runs every check before any tool executes. The first failure stops the call. |
| **Loop circuit breaker** | Per run | Halts duplicate `(tool_name, canonical_json_args)` calls inside the step budget. |
| **`SecretRedactionGuardrail`** | Post-call | Scrubs AWS keys (`AKIA…`), Anthropic and OpenAI keys (`sk-…`), JWTs and PEM private keys, and truncates oversized output **before** it reaches an external LLM. |
| **`GroundedCitationVerifier`** | Post-generation | Confirms each `file:start-end` exists, is within file bounds and overlaps an indexed AST chunk. Attaches the chunk's SHA-256 and quarantines the rest. |

### 4️⃣ MCP Server and Multi-Agent ReAct Loop

- **Spec-compliant JSON-RPC 2.0 MCP server** (`2024-11-05`) over **STDIO** and in-process transport. It handles `initialize`, `tools/list`, `tools/call`, `resources/list` and `resources/read`.
- **Four agent roles over the same guarded tools:** `ReconPlannerAgent` → `SecurityTriageAgent` → `ASTInspectorAgent` → `GroundingVerifierAgent`.
- **Two interchangeable reasoners (Strategy pattern):**
  - `DeterministicGraphReasoner` runs offline with no API key. It is used for tests, CI and demos.
  - `ClaudeAgentSDKReasoner` runs live Claude reasoning through Anthropic tool use. It adapts the MCP JSON-Schema tools into `messages.create` tool definitions.

---

## ⏱️ Latency Benchmark

Measured with `benchmarks/run_latency_benchmark.py --modules 123 --iterations 100`: **502 AST chunks** (123 synthetic service modules plus the vulnerable fixtures) and **100 hybrid queries**.

| Pipeline stage | Mean | P50 | P95 | SLA target |
| :--- | :---: | :---: | :---: | :---: |
| **Hybrid retrieval** (dense + BM25 + RRF + re-rank) | `3.32 ms` | `3.31 ms` | **`3.50 ms`** | `< 50 ms` |
| **End-to-end grounded ReAct triage** | `11.91 ms` | `11.73 ms` | **`12.44 ms`** | **`< 200 ms`** |

The CI pipeline runs this benchmark with `--enforce-sla-ms 200`, so **a latency regression fails the build**.

> [!NOTE]
> The benchmark uses the in-memory vector store and the deterministic reasoner, so it isolates pipeline overhead. It does not include network time for PostgreSQL or live Claude calls. Absolute numbers vary by machine.

---

## 🚀 Quickstart

### 1. Run locally with zero dependencies

The core engine has **no runtime dependencies**. You only need Python 3.11 or newer.

```bash
git clone https://github.com/anilpolam76/agentic-codebase-auditor.git
cd agentic-codebase-auditor

make test         # 13 unit, guardrail, MCP-protocol and ReAct integration tests
make benchmark    # latency benchmark with the SLA gate
make demo-audit   # audit the intentionally vulnerable example service
make mcp-check    # verify initialize, tools/list and tools/call end to end
```

### 2. Full stack with PostgreSQL 16 + pgvector (Docker)

```bash
cp .env.example .env      # edit the passwords and, optionally, ANTHROPIC_API_KEY
docker compose up --build
```

This starts a healthchecked `pgvector/pgvector:pg16` database, applies [`sql/01_init_pgvector.sql`](sql/01_init_pgvector.sql) (HNSW and GIN indexes), then runs a sample audit with the app container as a non-root user.

### 3. Use it from Claude Code or any MCP client (STDIO)

```json
{
  "mcpServers": {
    "codebase-auditor": {
      "command": "python3",
      "args": ["-m", "codebase_auditor.cli", "mcp-stdio", "--repo", "/path/to/target/repo"],
      "env": { "PYTHONPATH": "/path/to/agentic-codebase-auditor/src" }
    }
  }
}
```

### 4. Enable live Claude reasoning (optional)

```bash
pip install -e ".[claude,postgres]"
export ANTHROPIC_API_KEY="sk-ant-..."
export AUDITOR_REASONER_MODE=claude        # auto | claude | deterministic
codebase-auditor audit --repo /path/to/repo --query "Find authz bypasses"
```

---

## 🧰 CLI Reference

Run with `python3 -m codebase_auditor.cli <command>` (with `PYTHONPATH=src`), or `codebase-auditor <command>` after `pip install -e .`.

| Command | Purpose | Key flags |
| :--- | :--- | :--- |
| `index` | Index a repository's AST chunks into the vector store | `--repo`, `--namespace` |
| `query` | Hybrid dense + BM25 + RRF + re-ranked search | `--repo`, `--query`, `--top-k` |
| `audit` | Run the multi-agent ReAct security audit | `--repo`, `--query`, `--format markdown\|json` |
| `mcp-stdio` | Serve the MCP server over STDIO | `--repo` |
| `mcp-selfcheck` | Verify the MCP handshake and tool calls | `--repo` |

---

## 🔌 MCP Tools

| Tool | Description |
| :--- | :--- |
| `search_codebase_hybrid` | Hybrid dense + BM25 + RRF retrieval with AST re-ranking |
| `inspect_symbol_ast` | Fetch a symbol's AST metadata, decorators, callees and sinks |
| `scan_security_sinks` | Scan indexed chunks for CWE-mapped dangerous sinks |
| `read_file_slice` | Read a bounded line range, paginated at 160 lines and path-jailed |

All four are **read-only** and pass through the guardrail chain on every call.

---

## 🔧 Configuration

Configuration is 12-factor and read from environment variables (see [`.env.example`](.env.example)).

| Variable | Default | Description |
| :--- | :---: | :--- |
| `AUDITOR_VECTOR_BACKEND` | `memory` | `memory` or `postgres` |
| `AUDITOR_REASONER_MODE` | `auto` | `auto`, `claude` or `deterministic` |
| `ANTHROPIC_API_KEY` | none | Required only for live Claude reasoning |
| `AUDITOR_CLAUDE_MODEL` | `claude-sonnet-4-5-20250929` | Model used in Claude mode |
| `AUDITOR_MAX_REACT_STEPS` | `8` | ReAct turn budget |
| `AUDITOR_MAX_TOOL_OUTPUT_CHARS` | `12000` | Observation size cap |
| `AUDITOR_RRF_K` | `60` | RRF smoothing constant |
| `AUDITOR_EMBEDDING_DIM` | `256` | Embedding dimensions |
| `POSTGRES_*` / `DATABASE_URL` | see file | PostgreSQL connection |

---

## 🗂️ Project Structure

```text
agentic-codebase-auditor/
├── src/codebase_auditor/
│   ├── chunking/          # ASTCodeChunker + per-language strategies
│   ├── retrieval/         # embeddings, BM25, vector stores, hybrid re-ranker
│   ├── guardrails/        # allowlist, path jail, redaction, citation verifier
│   ├── mcp_server/        # JSON-RPC 2.0 MCP server (STDIO + in-process)
│   ├── agents/            # ReAct orchestrator + Claude / deterministic reasoners
│   ├── domain/            # typed models (chunks, findings, reports)
│   ├── config.py          # immutable env-driven configuration
│   └── cli.py             # index · query · audit · mcp-stdio · mcp-selfcheck
├── tests/                 # 13 tests: chunker, guardrails, reranker, MCP, ReAct
├── benchmarks/            # latency benchmark with SLA gate
├── examples/vulnerable_service/   # SQLi, IDOR, path traversal, hardcoded secret
├── sql/01_init_pgvector.sql       # schema, HNSW + GIN indexes, audit ledger
├── docs/ARCHITECTURE_AND_INTERVIEW_GUIDE.md
├── Dockerfile · docker-compose.yml · Makefile · pyproject.toml
└── .github/workflows/ci.yml       # tests (3.11, 3.12) + SLA gate
```

---

## 🧩 Design Patterns

| Pattern | Implementation | Purpose |
| :--- | :--- | :--- |
| **Strategy** | `LanguageChunkStrategy`, `EmbeddingProvider`, `ReasonerBackend` | Swap chunkers, embedders and Claude-vs-offline reasoners without touching callers |
| **Chain of Responsibility** | `PreExecutionGuardrailChain` (allowlist → path jail) | Composable, fail-closed policy checks before every tool call |
| **Repository** | `VectorStoreRepository` (`PgVectorStore`, `InMemoryVectorStore`) | Keeps retrieval logic independent of PostgreSQL, so tests run without a database |
| **Adapter** | `ClaudeAgentSDKReasoner` | Maps MCP JSON-Schema tools onto Anthropic tool-use blocks |
| **Circuit Breaker** | Signature tracker in `ReActMultiAgentOrchestrator` | Prevents runaway loops and bounds token and latency cost |

---

## 🧪 Testing and CI

- **13 tests** use the standard-library `unittest`, so no test dependencies are needed. They cover AST chunking, adversarial guardrails (path traversal, secrets, allowlist), the hybrid re-ranker, MCP protocol conformance and the ReAct loop.
- **GitHub Actions** runs everything on **Python 3.11 and 3.12**, then enforces the **P95 < 200 ms** latency gate.

```bash
python3 -m unittest discover -s tests -v          # or: make test
```

---

## 🚧 Limitations

- Only **Python** is parsed with a real AST. Java, TypeScript and JavaScript use brace-scoped heuristics, and SQL and Vue use line windows.
- Sink detection is **pattern-based static analysis**, not full inter-procedural taint tracking. Treat findings as triaged leads for review.
- The default embedder is a deterministic **feature-hash** model chosen for speed and reproducibility. A neural code-embedding provider can be plugged in through `EmbeddingProvider`.
- Benchmark numbers exclude PostgreSQL and live LLM network latency.

## 🗺️ Roadmap

- [ ] Neural code-embedding provider (drop-in `EmbeddingProvider`)
- [ ] Tree-sitter parsers for Java, TypeScript and Go
- [ ] SARIF export for GitHub code scanning
- [ ] Incremental re-indexing from `git diff` for pull-request audits
- [ ] Inter-procedural taint tracking across the call graph

---

## 📚 Documentation

Deep-dive design decisions live in [`docs/ARCHITECTURE_AND_INTERVIEW_GUIDE.md`](docs/ARCHITECTURE_AND_INTERVIEW_GUIDE.md).

| ADR | Decision |
| :--- | :--- |
| **ADR-001** | AST-aware chunking instead of fixed 512-token windows |
| **ADR-002** | Hybrid pgvector HNSW + BM25 with Reciprocal Rank Fusion |
| **ADR-003** | Defense-in-depth against agentic failure modes |

---

## 📜 License

Released under the [MIT License](LICENSE).

## 👤 Author

**Anil Polam** · [@anilpolam76](https://github.com/anilpolam76)

<div align="center">

⭐ **If this project helps you, please consider giving it a star.** ⭐

</div>
