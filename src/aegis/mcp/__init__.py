"""MCP middleware and tool-schema adapter (optional ``mcp`` SDK extra)."""

from aegis.mcp.adapter import (
    SchemaValidationError,
    filter_tools_list,
    normalize_tool_call,
    normalize_tool_output,
    validate_tool_arguments,
)
from aegis.mcp.middleware import (
    AegisBlockedError,
    AegisMCPGuard,
    MCPToolMiddleware,
    guard_mcp_tool,
    wrap_mcp_server,
)

__all__ = [
    "AegisBlockedError",
    "AegisMCPGuard",
    "MCPToolMiddleware",
    "SchemaValidationError",
    "filter_tools_list",
    "guard_mcp_tool",
    "normalize_tool_call",
    "normalize_tool_output",
    "validate_tool_arguments",
    "wrap_mcp_server",
]
