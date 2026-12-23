-- =============================================================================
-- Agentic Codebase RAG & Security Auditor — PostgreSQL 16 + pgvector Schema
-- Enables low-latency hybrid retrieval (HNSW cosine distance + GIN lexical FTS)
-- and SHA-256 content-addressed idempotent chunk indexing.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS vector;

CREATE SCHEMA IF NOT EXISTS auditor;
SET search_path TO auditor, public;

CREATE TABLE IF NOT EXISTS code_chunks (
    chunk_id        TEXT PRIMARY KEY,
    repo_namespace  TEXT        NOT NULL,
    file_path       TEXT        NOT NULL,
    language        TEXT        NOT NULL,
    symbol_name     TEXT        NOT NULL,
    symbol_kind     TEXT        NOT NULL,
    start_line      INTEGER     NOT NULL CHECK (start_line >= 1),
    end_line        INTEGER     NOT NULL CHECK (end_line >= start_line),
    content         TEXT        NOT NULL,
    content_sha256  CHAR(64)    NOT NULL,
    ast_metadata    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    embedding       vector(256) NOT NULL,
    lexical_tsv     tsvector GENERATED ALWAYS AS (
                        to_tsvector('simple', coalesce(symbol_name, '') || ' ' || coalesce(content, ''))
                    ) STORED,
    indexed_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Sub-millisecond Approximate Nearest Neighbor (ANN) HNSW cosine index
CREATE INDEX IF NOT EXISTS idx_code_chunks_embedding_hnsw
    ON code_chunks
    USING hnsw (embedding vector_cosine_ops)
    WITH (m = 16, ef_construction = 64);

-- GIN full-text index + namespace filter index for hybrid candidate retrieval
CREATE INDEX IF NOT EXISTS idx_code_chunks_lexical_gin
    ON code_chunks
    USING gin (lexical_tsv);

CREATE INDEX IF NOT EXISTS idx_code_chunks_namespace_path
    ON code_chunks (repo_namespace, file_path);

-- Immutable audit trail ledger for ReAct vulnerability triage runs
CREATE TABLE IF NOT EXISTS audit_reports (
    report_id       UUID PRIMARY KEY,
    repo_namespace  TEXT        NOT NULL,
    query           TEXT        NOT NULL,
    total_steps     INTEGER     NOT NULL,
    latency_ms      NUMERIC(10, 2) NOT NULL,
    findings_json   JSONB       NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);
