"""Immutable 12-factor configuration with fail-closed security defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote_plus


@dataclass(frozen=True)
class AuditorConfig:
    """Runtime configuration resolved from environment variables."""

    workspace_root: Path
    repo_namespace: str = "default"
    vector_backend: str = "memory"  # "memory" | "postgres"
    postgres_dsn: str = ""
    embedding_dim: int = 256
    rrf_k: int = 60
    dense_top_k: int = 20
    lexical_top_k: int = 20
    final_top_k: int = 6
    max_react_steps: int = 8
    max_tool_output_chars: int = 12_000
    max_file_read_lines: int = 160
    claude_model: str = "claude-sonnet-4-5-20250929"
    reasoner_mode: str = "auto"  # "auto" | "claude" | "deterministic"
    anthropic_api_key: str = ""

    @classmethod
    def from_env(cls, workspace_root: str | Path, repo_namespace: str = "default") -> AuditorConfig:
        resolved_root = Path(workspace_root).resolve()
        if not resolved_root.exists() or not resolved_root.is_dir():
            raise ValueError(f"Workspace root does not exist or is not a directory: {resolved_root}")

        pg_host = os.getenv("POSTGRES_HOST", "localhost")
        pg_port = os.getenv("POSTGRES_PORT", "5432")
        pg_db = os.getenv("POSTGRES_DB", "codebase_auditor")
        pg_user = quote_plus(os.getenv("POSTGRES_USER", "auditor_app"))
        pg_pass = quote_plus(os.getenv("POSTGRES_PASSWORD", ""))
        dsn = os.getenv(
            "DATABASE_URL",
            f"postgresql://{pg_user}:{pg_pass}@{pg_host}:{pg_port}/{pg_db}",
        )

        return cls(
            workspace_root=resolved_root,
            repo_namespace=repo_namespace,
            vector_backend=os.getenv("AUDITOR_VECTOR_BACKEND", "memory").strip().lower(),
            postgres_dsn=dsn,
            embedding_dim=int(os.getenv("AUDITOR_EMBEDDING_DIM", "256")),
            rrf_k=int(os.getenv("AUDITOR_RRF_K", "60")),
            max_react_steps=int(os.getenv("AUDITOR_MAX_REACT_STEPS", "8")),
            max_tool_output_chars=int(os.getenv("AUDITOR_MAX_TOOL_OUTPUT_CHARS", "12000")),
            claude_model=os.getenv("AUDITOR_CLAUDE_MODEL", "claude-sonnet-4-5-20250929"),
            reasoner_mode=os.getenv("AUDITOR_REASONER_MODE", "auto").strip().lower(),
            anthropic_api_key=os.getenv("ANTHROPIC_API_KEY", "").strip(),
        )
