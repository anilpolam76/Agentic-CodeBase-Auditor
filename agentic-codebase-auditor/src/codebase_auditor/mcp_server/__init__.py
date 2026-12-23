"""Model Context Protocol (MCP) JSON-RPC 2.0 server exposing codebase RAG & AST audit tools."""

from codebase_auditor.mcp_server.server import AuditorMCPServer

__all__ = ["AuditorMCPServer"]
