"""Protocol-level helpers for MCP tools/list and tools/call payloads."""

from __future__ import annotations

from typing import Any

from aegis.core.models import ToolCallRequest, ToolOutputRequest


class SchemaValidationError(ValueError):
    """Raised when MCP tool arguments fail inputSchema validation."""

    def __init__(self, message: str, *, path: str = "") -> None:
        self.path = path
        super().__init__(message)


def normalize_tool_call(
    payload: dict[str, Any],
    *,
    session_id: str,
    tenant_id: str = "default",
    user_message: str = "",
) -> ToolCallRequest:
    """Normalize an MCP ``tools/call`` params object into ``ToolCallRequest``.

    Accepts ``{"name": ..., "arguments": ...}`` (MCP) and fail-closes on
    malformed payloads.
    """
    if not isinstance(payload, dict):
        raise ValueError("MCP tools/call payload must be an object")
    name = payload.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("MCP tools/call requires a non-empty string `name`")
    arguments = payload.get("arguments", {})
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        raise ValueError("MCP tools/call `arguments` must be an object")
    return ToolCallRequest(
        session_id=session_id,
        tenant_id=tenant_id,
        tool_name=name,
        arguments=dict(arguments),
        user_message=user_message,
    )


def normalize_tool_output(
    tool_name: str,
    content: Any,
    *,
    session_id: str,
    tenant_id: str = "default",
    decision_id: str | None = None,
) -> ToolOutputRequest:
    """Wrap raw tool return content into ``ToolOutputRequest``."""
    return ToolOutputRequest(
        session_id=session_id,
        tenant_id=tenant_id,
        tool_name=tool_name,
        output=_unwrap_mcp_content(content),
        decision_id=decision_id,
    )


def filter_tools_list(
    tools: list[dict[str, Any]] | dict[str, Any],
    *,
    policy,
    tenant_id: str,
) -> list[dict[str, Any]]:
    """Filter MCP ``tools/list`` entries so disallowed tools are not advertised."""
    items = _extract_tools(tools)
    return [t for t in items if _tool_name(t) and policy.tool_allowed(tenant_id, _tool_name(t))]


def validate_tool_arguments(
    arguments: dict[str, Any],
    input_schema: dict[str, Any] | None,
    *,
    fail_closed: bool = True,
) -> list[str]:
    """Validate arguments against an MCP ``inputSchema`` (JSON Schema subset).

    Returns a list of human-readable issues. When ``fail_closed`` is True and
    the schema is malformed, returns a single blocking issue instead of
    silently allowing.
    """
    if input_schema is None:
        return []
    if not isinstance(input_schema, dict):
        return ["inputSchema must be an object"] if fail_closed else []
    try:
        _validate_node(arguments, input_schema, path="$")
    except SchemaValidationError as exc:
        return [str(exc)]
    return []


def _extract_tools(tools: list[dict[str, Any]] | dict[str, Any]) -> list[dict[str, Any]]:
    if isinstance(tools, list):
        return [t for t in tools if isinstance(t, dict)]
    if isinstance(tools, dict):
        nested = tools.get("tools", tools.get("result", []))
        if isinstance(nested, list):
            return [t for t in nested if isinstance(t, dict)]
    return []


def _tool_name(tool: dict[str, Any]) -> str:
    name = tool.get("name")
    return name if isinstance(name, str) else ""


def _unwrap_mcp_content(content: Any) -> Any:
    """Prefer plain text when every MCP content block is ``type: text``.

    Mixed payloads (text + resource/image/etc.) keep the full structure so
    downstream scanners can recurse into non-text blocks.
    """
    if not isinstance(content, dict):
        return content
    parts = content.get("content")
    if isinstance(parts, list) and parts:
        if all(isinstance(part, dict) and part.get("type") == "text" for part in parts):
            texts = [part.get("text", "") for part in parts]
            return "\n".join(texts) if len(texts) > 1 else texts[0]
    return content


def _validate_node(value: Any, schema: dict[str, Any], *, path: str) -> None:
    schema_type = schema.get("type")
    if schema_type == "object" or ("properties" in schema and schema_type is None):
        if not isinstance(value, dict):
            raise SchemaValidationError(f"{path}: expected object", path=path)
        props = schema.get("properties") or {}
        required = schema.get("required") or []
        for key in required:
            if key not in value:
                raise SchemaValidationError(f"{path}: missing required property `{key}`", path=path)
        additional = schema.get("additionalProperties", True)
        for key, child in value.items():
            if key in props:
                _validate_node(child, props[key], path=f"{path}.{key}")
            elif additional is False:
                raise SchemaValidationError(
                    f"{path}: unexpected property `{key}`",
                    path=f"{path}.{key}",
                )
            elif isinstance(additional, dict):
                _validate_node(child, additional, path=f"{path}.{key}")
        _check_enum(value, schema, path=path)
        return

    if schema_type == "array":
        if not isinstance(value, list):
            raise SchemaValidationError(f"{path}: expected array", path=path)
        item_schema = schema.get("items")
        if isinstance(item_schema, dict):
            for i, item in enumerate(value):
                _validate_node(item, item_schema, path=f"{path}[{i}]")
        _check_enum(value, schema, path=path)
        return

    if schema_type == "string":
        if not isinstance(value, str):
            raise SchemaValidationError(f"{path}: expected string", path=path)
        _check_enum(value, schema, path=path)
        return
    if schema_type == "integer":
        if not isinstance(value, int) or isinstance(value, bool):
            raise SchemaValidationError(f"{path}: expected integer", path=path)
        _check_enum(value, schema, path=path)
        return
    if schema_type == "number":
        if not isinstance(value, (int, float)) or isinstance(value, bool):
            raise SchemaValidationError(f"{path}: expected number", path=path)
        _check_enum(value, schema, path=path)
        return
    if schema_type == "boolean":
        if not isinstance(value, bool):
            raise SchemaValidationError(f"{path}: expected boolean", path=path)
        _check_enum(value, schema, path=path)
        return
    if schema_type == "null":
        if value is not None:
            raise SchemaValidationError(f"{path}: expected null", path=path)
        _check_enum(value, schema, path=path)
        return

    _check_enum(value, schema, path=path)


def _check_enum(value: Any, schema: dict[str, Any], *, path: str) -> None:
    enum = schema.get("enum")
    if enum is not None and value not in enum:
        raise SchemaValidationError(f"{path}: value not in enum", path=path)
