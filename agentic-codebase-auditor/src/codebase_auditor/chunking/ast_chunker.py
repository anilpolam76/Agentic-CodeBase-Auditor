"""Syntax-aware AST chunking engine (Strategy Pattern).

Replaces naive fixed-token window splitting with AST boundary extraction so decorators,
method signatures, docstrings, call-graph edges, and security sinks stay intact.
"""

from __future__ import annotations

import ast
import re
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Iterable

from codebase_auditor.domain.models import CodeChunk

# Known dangerous sinks and security-sensitive primitives indexed into AST metadata
PYTHON_SECURITY_SINKS: dict[str, str] = {
    "execute": "sql_execution",
    "executemany": "sql_execution",
    "raw": "sql_execution",
    "eval": "code_execution",
    "exec": "code_execution",
    "Popen": "command_execution",
    "system": "command_execution",
    "run": "command_execution",
    "loads": "deserialization",
    "load": "deserialization",
    "open": "filesystem_access",
    "send_file": "filesystem_access",
    "decode": "token_verification",
    "encode": "token_signing",
}

POLYGLOT_SINK_PATTERNS: dict[str, re.Pattern[str]] = {
    "sql_execution": re.compile(r"\b(createNativeQuery|executeQuery|jdbcTemplate\.query|SELECT\s+.+\s+FROM)\b", re.I),
    "command_execution": re.compile(r"\b(Runtime\.getRuntime\(\)\.exec|ProcessBuilder|child_process\.exec)\b"),
    "filesystem_access": re.compile(r"\b(Files\.readAllBytes|FileInputStream|Paths\.get|fs\.readFile)\b"),
    "identity_trust_boundary": re.compile(r"\b(personId|userId|X-User-Id|exchangeTokenForJwt|JwtParser)\b"),
}

SECRET_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(secret|api[_-]?key|jwt[_-]?key|password|private[_-]?key|signing[_-]?key)\b\s*=\s*['\"][^'\"]{8,}['\"]"
)

EXCLUDED_DIRS = {
    ".git",
    "__pycache__",
    ".venv",
    "venv",
    "node_modules",
    "dist",
    "build",
    "target",
    ".pytest_cache",
}


class LanguageChunkStrategy(ABC):
    """Strategy interface for language-specific syntax-aware chunking."""

    @abstractmethod
    def chunk_source(self, repo_namespace: str, rel_path: str, source: str) -> list[CodeChunk]:
        raise NotImplementedError


class PythonASTChunkStrategy(LanguageChunkStrategy):
    """Parses Python AST to emit decorator-inclusive class/method/function chunks."""

    def chunk_source(self, repo_namespace: str, rel_path: str, source: str) -> list[CodeChunk]:
        lines = source.splitlines()
        if not lines:
            return []

        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError:
            return FallbackLineWindowStrategy("python").chunk_source(repo_namespace, rel_path, source)

        module_imports = self._extract_imports(tree)
        chunks: list[CodeChunk] = []
        covered_lines: set[int] = set()

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                chunk = self._build_callable_chunk(
                    repo_namespace, rel_path, lines, node, parent_class=None, imports=module_imports
                )
                chunks.append(chunk)
                covered_lines.update(range(chunk.start_line, chunk.end_line + 1))

            elif isinstance(node, ast.ClassDef):
                methods = [
                    child for child in node.body if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
                if not methods:
                    chunk = self._build_class_chunk(repo_namespace, rel_path, lines, node, module_imports)
                    chunks.append(chunk)
                    covered_lines.update(range(chunk.start_line, chunk.end_line + 1))
                else:
                    for method in methods:
                        chunk = self._build_callable_chunk(
                            repo_namespace,
                            rel_path,
                            lines,
                            method,
                            parent_class=node.name,
                            imports=module_imports,
                        )
                        chunks.append(chunk)
                        covered_lines.update(range(chunk.start_line, chunk.end_line + 1))

        # Capture module-level constants / config / routes not inside functions or classes
        module_top_lines = [
            (idx, line)
            for idx, line in enumerate(lines, start=1)
            if idx not in covered_lines and line.strip()
        ]
        if module_top_lines:
            start_ln = module_top_lines[0][0]
            end_ln = module_top_lines[-1][0]
            snippet = "\n".join(lines[start_ln - 1 : end_ln])
            sinks = self._detect_module_sinks(snippet)
            chunks.append(
                CodeChunk.build(
                    repo_namespace=repo_namespace,
                    file_path=rel_path,
                    language="python",
                    symbol_name=f"{Path(rel_path).stem}.<module>",
                    symbol_kind="module_block",
                    start_line=start_ln,
                    end_line=end_ln,
                    content=snippet,
                    ast_metadata={
                        "imports": module_imports,
                        "calls": [],
                        "decorators": [],
                        "security_sinks": sinks,
                        "has_hardcoded_secret": bool(SECRET_ASSIGNMENT_RE.search(snippet)),
                    },
                )
            )

        return sorted(chunks, key=lambda c: (c.start_line, c.end_line))

    @staticmethod
    def _extract_imports(tree: ast.Module) -> list[str]:
        imports: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                imports.extend(f"{mod}.{alias.name}".strip(".") for alias in node.names)
        return sorted(set(imports))

    def _build_callable_chunk(
        self,
        repo_namespace: str,
        rel_path: str,
        lines: list[str],
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        parent_class: str | None,
        imports: list[str],
    ) -> CodeChunk:
        decorator_lines = [dec.lineno for dec in node.decorator_list if hasattr(dec, "lineno")]
        start_line = min([node.lineno, *decorator_lines])
        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno

        raw_body = "\n".join(lines[start_line - 1 : end_line])
        qualified_name = f"{parent_class}.{node.name}" if parent_class else node.name
        content = f"# scope: {rel_path}::{qualified_name}\n{raw_body}" if parent_class else raw_body

        decorators = [ast.unparse(d) for d in node.decorator_list]
        params = [arg.arg for arg in node.args.args if arg.arg != "self"]
        calls, sinks, uses_fstring_sql = self._analyze_subtrees(node)

        if SECRET_ASSIGNMENT_RE.search(raw_body):
            sinks.append("hardcoded_secret")
        if uses_fstring_sql:
            sinks.append("interpolated_sql_query")

        kind = (
            "method"
            if parent_class
            else ("async_function" if isinstance(node, ast.AsyncFunctionDef) else "function")
        )
        return CodeChunk.build(
            repo_namespace=repo_namespace,
            file_path=rel_path,
            language="python",
            symbol_name=qualified_name,
            symbol_kind=kind,
            start_line=start_line,
            end_line=end_line,
            content=content,
            ast_metadata={
                "imports": imports,
                "decorators": decorators,
                "parameters": params,
                "calls": calls,
                "security_sinks": sorted(set(sinks)),
                "docstring": ast.get_docstring(node) or "",
            },
        )

    def _build_class_chunk(
        self,
        repo_namespace: str,
        rel_path: str,
        lines: list[str],
        node: ast.ClassDef,
        imports: list[str],
    ) -> CodeChunk:
        decorator_lines = [dec.lineno for dec in node.decorator_list if hasattr(dec, "lineno")]
        start_line = min([node.lineno, *decorator_lines])
        end_line = getattr(node, "end_lineno", node.lineno) or node.lineno
        snippet = "\n".join(lines[start_line - 1 : end_line])
        calls, sinks, _ = self._analyze_subtrees(node)
        return CodeChunk.build(
            repo_namespace=repo_namespace,
            file_path=rel_path,
            language="python",
            symbol_name=node.name,
            symbol_kind="class",
            start_line=start_line,
            end_line=end_line,
            content=snippet,
            ast_metadata={
                "imports": imports,
                "decorators": [ast.unparse(d) for d in node.decorator_list],
                "calls": calls,
                "security_sinks": sorted(set(sinks)),
            },
        )

    @staticmethod
    def _analyze_subtrees(node: ast.AST) -> tuple[list[str], list[str], bool]:
        calls: list[str] = []
        sinks: list[str] = []
        uses_fstring_sql = False

        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                func_name = ""
                if isinstance(sub.func, ast.Name):
                    func_name = sub.func.id
                elif isinstance(sub.func, ast.Attribute):
                    owner = sub.func.value.id if isinstance(sub.func.value, ast.Name) else ""
                    func_name = f"{owner}.{sub.func.attr}".strip(".")
                    leaf = sub.func.attr
                    if leaf in PYTHON_SECURITY_SINKS:
                        sinks.append(PYTHON_SECURITY_SINKS[leaf])
                if func_name:
                    calls.append(func_name)
                    leaf_only = func_name.split(".")[-1]
                    if leaf_only in PYTHON_SECURITY_SINKS:
                        sinks.append(PYTHON_SECURITY_SINKS[leaf_only])

                # Detect non-parameterized f-string or % formatting inside SQL execute()
                if func_name.endswith(("execute", "raw")) and sub.args:
                    first_arg = sub.args[0]
                    if isinstance(first_arg, (ast.JoinedStr, ast.BinOp)):
                        uses_fstring_sql = True

        return sorted(set(calls)), sinks, uses_fstring_sql

    @staticmethod
    def _detect_module_sinks(snippet: str) -> list[str]:
        sinks: list[str] = []
        if SECRET_ASSIGNMENT_RE.search(snippet):
            sinks.append("hardcoded_secret")
        return sinks


class BraceScopedPolyglotStrategy(LanguageChunkStrategy):
    """Annotation-preserving structural chunker for Java, TypeScript, and JavaScript."""

    DECLARATION_RE = re.compile(
        r"^\s*(?:public|private|protected|static|async|export|default|\s)*"
        r"(?:class|interface|function|[A-Za-z0-9_<>\[\]]+\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\()"
    )
    SYMBOL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(|\{)")

    def __init__(self, language: str) -> None:
        self.language = language

    def chunk_source(self, repo_namespace: str, rel_path: str, source: str) -> list[CodeChunk]:
        lines = source.splitlines()
        if not lines:
            return []

        chunks: list[CodeChunk] = []
        idx = 0
        total = len(lines)

        while idx < total:
            line = lines[idx]
            if self.DECLARATION_RE.match(line) and "{" in line:
                # Include preceding annotations (@RestController, @PreAuthorize, etc.)
                start_idx = idx
                while start_idx > 0 and lines[start_idx - 1].strip().startswith("@"):
                    start_idx -= 1

                brace_depth = 0
                end_idx = idx
                while end_idx < total:
                    brace_depth += lines[end_idx].count("{") - lines[end_idx].count("}")
                    if brace_depth <= 0 and end_idx >= idx:
                        break
                    end_idx += 1
                end_idx = min(end_idx, total - 1)

                snippet = "\n".join(lines[start_idx : end_idx + 1])
                match = self.SYMBOL_RE.search(line)
                symbol = match.group(1) if match else f"{Path(rel_path).stem}_{start_idx + 1}"
                sinks = [
                    name for name, pat in POLYGLOT_SINK_PATTERNS.items() if pat.search(snippet)
                ]
                if SECRET_ASSIGNMENT_RE.search(snippet):
                    sinks.append("hardcoded_secret")

                chunks.append(
                    CodeChunk.build(
                        repo_namespace=repo_namespace,
                        file_path=rel_path,
                        language=self.language,
                        symbol_name=symbol,
                        symbol_kind="declaration",
                        start_line=start_idx + 1,
                        end_line=end_idx + 1,
                        content=snippet,
                        ast_metadata={"security_sinks": sorted(set(sinks))},
                    )
                )
                idx = end_idx + 1
            else:
                idx += 1

        if not chunks:
            return FallbackLineWindowStrategy(self.language).chunk_source(repo_namespace, rel_path, source)
        return chunks


class FallbackLineWindowStrategy(LanguageChunkStrategy):
    """Bounded line-window chunker with overlap for SQL, YAML, Vue templates, or malformed files."""

    def __init__(self, language: str, window_lines: int = 60, overlap_lines: int = 10) -> None:
        self.language = language
        self.window_lines = window_lines
        self.overlap_lines = overlap_lines

    def chunk_source(self, repo_namespace: str, rel_path: str, source: str) -> list[CodeChunk]:
        lines = source.splitlines()
        if not lines:
            return []
        chunks: list[CodeChunk] = []
        step = max(1, self.window_lines - self.overlap_lines)
        for start in range(0, len(lines), step):
            end = min(len(lines), start + self.window_lines)
            snippet = "\n".join(lines[start:end])
            chunks.append(
                CodeChunk.build(
                    repo_namespace=repo_namespace,
                    file_path=rel_path,
                    language=self.language,
                    symbol_name=f"{Path(rel_path).name}:{start + 1}-{end}",
                    symbol_kind="module_block",
                    start_line=start + 1,
                    end_line=end,
                    content=snippet,
                    ast_metadata={},
                )
            )
            if end == len(lines):
                break
        return chunks


class ASTCodeChunker:
    """Context router mapping repository files to their syntax-aware chunking strategy."""

    EXTENSION_MAP: dict[str, LanguageChunkStrategy] = {
        ".py": PythonASTChunkStrategy(),
        ".java": BraceScopedPolyglotStrategy("java"),
        ".ts": BraceScopedPolyglotStrategy("typescript"),
        ".js": BraceScopedPolyglotStrategy("javascript"),
        ".vue": FallbackLineWindowStrategy("vue"),
        ".sql": FallbackLineWindowStrategy("sql"),
    }

    def __init__(self, repo_namespace: str = "default") -> None:
        self.repo_namespace = repo_namespace

    def chunk_directory(self, workspace_root: Path) -> list[CodeChunk]:
        root = workspace_root.resolve()
        chunks: list[CodeChunk] = []
        for file_path in sorted(self._iter_supported_files(root)):
            rel_path = file_path.relative_to(root).as_posix()
            source = file_path.read_text(encoding="utf-8", errors="replace")
            strategy = self.EXTENSION_MAP[file_path.suffix.lower()]
            chunks.extend(strategy.chunk_source(self.repo_namespace, rel_path, source))
        return chunks

    def _iter_supported_files(self, root: Path) -> Iterable[Path]:
        for path in root.rglob("*"):
            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue
            if path.is_file() and path.suffix.lower() in self.EXTENSION_MAP:
                yield path
