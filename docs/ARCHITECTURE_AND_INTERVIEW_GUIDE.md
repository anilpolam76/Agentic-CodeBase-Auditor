# Architecture Deep-Dive & System Design Trade-Offs

This document records the core **Architecture Decision Records (ADRs)**, mathematical formulations, and failure-mode mitigations behind `agentic-codebase-auditor`.

---

## ADR-001: Why AST-Aware Chunking Instead of Fixed 512-Token Sliding Windows?

* **Problem:** Fixed character/token windows split functions mid-body and detach class/method decorators (`@PreAuthorize`, `@require_role`) from downstream SQL or filesystem sinks. During security triage, missing a decorator causes false-positive authorization findings, while splitting a function hides taint flow from request parameter to sink.
* **Decision:** Parse source files into complete syntactic units (`FunctionDef`, `AsyncFunctionDef`, `ClassDef` methods, and annotation-inclusive Java/TS declarations) and enrich `ast_metadata` at index time with static callees, decorators, and sink tags.
* **Trade-Off:** Very large legacy methods (>500 lines) produce wider chunks; mitigated via `FallbackLineWindowStrategy` and line-bounded `read_file_slice` pagination (`max_file_read_lines = 160`).

---

## ADR-002: Why Hybrid Retrieval (`pgvector` HNSW + Code BM25) with Reciprocal Rank Fusion (RRF)?

* **Problem:**
  * **Pure Dense Embeddings** capture semantic intent (*"identity spoofing during token exchange"*) well, but lose exact-match precision on rare identifiers (`CWE-639`, `exchange_user_session`, `X-Verified-User-Id`).
  * **Pure Lexical BM25** excels on exact symbol names, but misses conceptual synonyms when a query says *"SQL injection"* and the code writes `cursor.execute(f"SELECT ...")`.
  * **Linear Score Combination ($\alpha \cdot s_{\text{dense}} + (1-\alpha) \cdot s_{\text{bm25}}$)** is brittle because cosine similarity is bounded in $[-1, 1]$ whereas BM25 scores are unbounded $[0, \infty)$ and vary wildly with query length.
* **Decision:**
  1. Split identifiers on `camelCase`, `PascalCase`, and `snake_case` boundaries while keeping full symbol tokens in `CodeAwareBM25Index`.
  2. Index 256-dim L2-normalized embeddings in PostgreSQL using an **HNSW** index (`USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64)`), chosen over `IVFFlat` because HNSW maintains high recall under incremental inserts without periodic centroid `VACUUM`/re-clustering.
  3. Fuse dense and BM25 rank lists via nonparametric **Reciprocal Rank Fusion** ($k = 60$), then apply a **deterministic cross-feature re-ranker** weighting RRF, dense cosine, symbol overlap, AST sink alignment, and callable completeness.

---

## ADR-003: Defense-in-Depth Against Agentic Failure Modes

Autonomous LLM security agents face four production risks—each mitigated deterministically outside the prompt:

1. **Workspace Escape / Arbitrary File Read:** `WorkspacePathJailGuardrail` rejects absolute paths and `..` segments, resolves symlinks via `Path.resolve()`, verifies `resolved.is_relative_to(workspace_root)`, and blocks credential artifacts (`.env`, `*.pem`, `*.key`).
2. **Destructive Tool Invocation:** `ToolAllowlistGuardrail` restricts MCP dispatch to 4 read-only inspection tools (`search_codebase_hybrid`, `inspect_symbol_ast`, `scan_security_sinks`, `read_file_slice`).
3. **Credential Exfiltration to External LLM APIs:** `SecretRedactionGuardrail` scrubs AWS keys, API tokens, JWTs, and private keys from tool payloads *before* they enter LLM message history.
4. **Hallucinated Vulnerability Citations & Infinite Loops:**
   * **Circuit Breaker:** Tracks `(tool_name, canonical_json_args)` signatures per audit run and halts duplicate invocations immediately.
   * **`GroundedCitationVerifier`:** Rejects any `AuditFinding` whose `file_path` or `start_line..end_line` fails to overlap a real indexed AST chunk on disk, attaching a `SHA-256` chunk digest to every surviving finding.
