"""MCP tool-call guard: inspect calls and outputs around tool handlers."""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import Any

from aegis.core.models import (
    AuditEventType,
    GuardDecision,
    GuardVerdict,
    ThreatLevel,
    ThreatSignal,
    ToolCallRequest,
)
from aegis.core.policy import Policy
from aegis.guard.pipeline import GuardPipeline
from aegis.mcp.adapter import (
    filter_tools_list,
    normalize_tool_call,
    normalize_tool_output,
    validate_tool_arguments,
)

ToolHandler = Callable[..., Any]
AsyncToolHandler = Callable[..., Awaitable[Any]]


class AegisBlockedError(Exception):
    """Raised when Aegis blocks an MCP tool call or tool result.

    The message and ``to_mcp_result()`` deliberately omit raw evidence so
    sensitive match details are not echoed back to the model.
    """

    def __init__(
        self,
        message: str,
        *,
        decision_id: str,
        verdict: GuardVerdict | str = GuardVerdict.BLOCK,
        tool_name: str | None = None,
    ) -> None:
        self.decision_id = decision_id
        self.verdict = GuardVerdict(verdict) if not isinstance(verdict, GuardVerdict) else verdict
        self.tool_name = tool_name
        super().__init__(message)

    def to_mcp_result(self) -> dict[str, Any]:
        return {
            "isError": True,
            "content": [{"type": "text", "text": str(self)}],
            "decision_id": self.decision_id,
        }


class AegisMCPGuard:
    """Protocol-level MCP tool middleware (sync + async)."""

    def __init__(
        self,
        pipeline: GuardPipeline,
        *,
        tenant_id: str | None = None,
        session_id: str = "mcp",
        context_id: str | None = None,
        raise_on_block: bool = True,
        validate_schemas: bool = True,
        tool_schemas: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.pipeline = pipeline
        self.tenant_id = tenant_id or pipeline.policy.default_tenant
        self.session_id = session_id
        self.context_id = context_id
        self.raise_on_block = raise_on_block
        self.validate_schemas = validate_schemas
        self.tool_schemas = tool_schemas or {}

    @property
    def policy(self) -> Policy:
        return self.pipeline.policy

    def filter_listed_tools(
        self,
        tools: list[dict[str, Any]] | dict[str, Any],
        *,
        tenant_id: str | None = None,
    ) -> list[dict[str, Any]]:
        return filter_tools_list(
            tools,
            policy=self.policy,
            tenant_id=tenant_id or self.tenant_id,
        )

    def register_schema(self, tool_name: str, input_schema: dict[str, Any]) -> None:
        self.tool_schemas[tool_name] = input_schema

    def inspect_call(
        self,
        payload: dict[str, Any],
        *,
        session_id: str | None = None,
        tenant_id: str | None = None,
        user_message: str = "",
        input_schema: dict[str, Any] | None = None,
    ) -> GuardDecision:
        try:
            request = normalize_tool_call(
                payload,
                session_id=session_id or self.session_id,
                tenant_id=tenant_id or self.tenant_id,
                user_message=user_message,
            )
        except ValueError as exc:
            return self._block_malformed(
                payload,
                exc,
                session_id=session_id or self.session_id,
                tenant_id=tenant_id or self.tenant_id,
            )

        schema = input_schema or self.tool_schemas.get(request.tool_name)
        if self.validate_schemas and schema is not None:
            issues = validate_tool_arguments(request.arguments, schema, fail_closed=True)
            if issues:
                return self._block_schema(request, issues[0])

        request.context_id = self.context_id
        decision = self.pipeline.inspect_tool_call(request)
        if decision.verdict == GuardVerdict.BLOCK and self.raise_on_block:
            raise AegisBlockedError(
                f"Tool call blocked by policy ({request.tool_name})",
                decision_id=decision.decision_id,
                verdict=decision.verdict,
                tool_name=request.tool_name,
            )
        return decision

    def _block_malformed(
        self,
        payload: Any,
        exc: ValueError,
        *,
        session_id: str,
        tenant_id: str,
    ) -> GuardDecision:
        tool_name = (
            str(payload.get("name"))
            if isinstance(payload, dict) and payload.get("name") is not None
            else None
        )
        signals = [
            ThreatSignal(
                rule_id="mcp_malformed_payload",
                level=ThreatLevel.HIGH,
                message=str(exc),
            )
        ]
        decision = GuardDecision(verdict=GuardVerdict.BLOCK, signals=signals)
        self.pipeline.audit.append(
            AuditEventType.TOOL_DECISION,
            session_id,
            tenant_id,
            {
                "tool": tool_name or "",
                "verdict": decision.verdict,
                "decision_id": decision.decision_id,
                "signals": [s.model_dump() for s in signals],
            },
        )
        if self.raise_on_block:
            raise AegisBlockedError(
                f"Malformed MCP tools/call payload: {exc}",
                decision_id=decision.decision_id,
                tool_name=tool_name,
            ) from exc
        return decision

    def _block_schema(self, request: ToolCallRequest, issue: str) -> GuardDecision:
        signals = [
            ThreatSignal(
                rule_id="mcp_schema_invalid",
                level=ThreatLevel.HIGH,
                message=issue,
            )
        ]
        decision = GuardDecision(verdict=GuardVerdict.BLOCK, signals=signals)
        self.pipeline.audit.append(
            AuditEventType.TOOL_DECISION,
            request.session_id,
            request.tenant_id,
            {
                "tool": request.tool_name,
                "verdict": decision.verdict,
                "decision_id": decision.decision_id,
                "signals": [s.model_dump() for s in signals],
            },
        )
        if self.raise_on_block:
            raise AegisBlockedError(
                f"Invalid tool arguments: {issue}",
                decision_id=decision.decision_id,
                tool_name=request.tool_name,
            )
        return decision

    def inspect_result(
        self,
        tool_name: str,
        content: Any,
        *,
        session_id: str | None = None,
        tenant_id: str | None = None,
        decision_id: str | None = None,
    ) -> GuardDecision:
        request = normalize_tool_output(
            tool_name,
            content,
            session_id=session_id or self.session_id,
            tenant_id=tenant_id or self.tenant_id,
            decision_id=decision_id,
        )
        request.context_id = self.context_id
        decision = self.pipeline.inspect_tool_output(request)
        if decision.verdict == GuardVerdict.BLOCK and self.raise_on_block:
            raise AegisBlockedError(
                f"Tool output blocked by policy ({tool_name})",
                decision_id=decision.decision_id,
                verdict=decision.verdict,
                tool_name=tool_name,
            )
        return decision

    def call_tool(
        self,
        handler: ToolHandler,
        payload: dict[str, Any],
        *,
        session_id: str | None = None,
        tenant_id: str | None = None,
        user_message: str = "",
        input_schema: dict[str, Any] | None = None,
    ) -> Any:
        decision = self.inspect_call(
            payload,
            session_id=session_id,
            tenant_id=tenant_id,
            user_message=user_message,
            input_schema=input_schema,
        )
        if decision.verdict == GuardVerdict.BLOCK:
            return AegisBlockedError(
                "Tool call blocked by policy",
                decision_id=decision.decision_id,
                tool_name=str(payload.get("name", "")),
            ).to_mcp_result()

        args = decision.sanitized_arguments or {}
        result = handler(**args) if _wants_kwargs(handler) else handler(args)
        out_decision = self.inspect_result(
            str(payload.get("name", "")),
            result,
            session_id=session_id,
            tenant_id=tenant_id,
            decision_id=decision.decision_id,
        )
        if out_decision.verdict == GuardVerdict.BLOCK:
            return AegisBlockedError(
                "Tool output blocked by policy",
                decision_id=out_decision.decision_id,
                tool_name=str(payload.get("name", "")),
            ).to_mcp_result()
        return _maybe_wrap_content(out_decision.sanitized_output, result)

    async def call_tool_async(
        self,
        handler: AsyncToolHandler | ToolHandler,
        payload: dict[str, Any],
        *,
        session_id: str | None = None,
        tenant_id: str | None = None,
        user_message: str = "",
        input_schema: dict[str, Any] | None = None,
    ) -> Any:
        decision = self.inspect_call(
            payload,
            session_id=session_id,
            tenant_id=tenant_id,
            user_message=user_message,
            input_schema=input_schema,
        )
        if decision.verdict == GuardVerdict.BLOCK:
            return AegisBlockedError(
                "Tool call blocked by policy",
                decision_id=decision.decision_id,
                tool_name=str(payload.get("name", "")),
            ).to_mcp_result()

        args = decision.sanitized_arguments or {}
        raw = handler(**args) if _wants_kwargs(handler) else handler(args)
        result = await raw if inspect.isawaitable(raw) else raw
        out_decision = self.inspect_result(
            str(payload.get("name", "")),
            result,
            session_id=session_id,
            tenant_id=tenant_id,
            decision_id=decision.decision_id,
        )
        if out_decision.verdict == GuardVerdict.BLOCK:
            return AegisBlockedError(
                "Tool output blocked by policy",
                decision_id=out_decision.decision_id,
                tool_name=str(payload.get("name", "")),
            ).to_mcp_result()
        return _maybe_wrap_content(out_decision.sanitized_output, result)


# Backward-compatible alias
MCPToolMiddleware = AegisMCPGuard


def guard_mcp_tool(
    guard: AegisMCPGuard | GuardPipeline,
    *,
    tool_name: str | None = None,
    tenant_id: str | None = None,
    session_id: str | None = None,
    input_schema: dict[str, Any] | None = None,
) -> Callable[[ToolHandler], ToolHandler]:
    """Decorator wrapping a plain tool handler with call + output inspection."""

    mcp_guard = guard if isinstance(guard, AegisMCPGuard) else AegisMCPGuard(guard)
    if input_schema and tool_name:
        mcp_guard.register_schema(tool_name, input_schema)

    def decorator(fn: ToolHandler) -> ToolHandler:
        name = tool_name or getattr(fn, "__name__", "tool")

        if inspect.iscoroutinefunction(fn):

            @wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                payload = _payload_from_call(name, args, kwargs)
                return await mcp_guard.call_tool_async(
                    fn,
                    payload,
                    session_id=session_id,
                    tenant_id=tenant_id,
                    input_schema=input_schema,
                )

            return async_wrapper  # type: ignore[return-value]

        @wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            payload = _payload_from_call(name, args, kwargs)
            return mcp_guard.call_tool(
                fn,
                payload,
                session_id=session_id,
                tenant_id=tenant_id,
                input_schema=input_schema,
            )

        return sync_wrapper

    return decorator


def wrap_mcp_server(
    server: Any,
    guard: AegisMCPGuard | GuardPipeline,
    *,
    tenant_id: str | None = None,
    session_id: str = "mcp",
) -> Any:
    """Best-effort wrap of an official ``mcp`` SDK server when installed.

    Always attaches an ``aegis_guard`` attribute and patches common list/call
    hooks when present. Safe no-op enrichment when the SDK object has no
    recognized hooks — unit tests can still use ``AegisMCPGuard`` directly.
    """
    mcp_guard = (
        guard
        if isinstance(guard, AegisMCPGuard)
        else AegisMCPGuard(guard, tenant_id=tenant_id, session_id=session_id)
    )
    if tenant_id:
        mcp_guard.tenant_id = tenant_id
    mcp_guard.session_id = session_id
    server.aegis_guard = mcp_guard

    list_attr = _first_attr(server, ("list_tools", "listTools", "_list_tools"))
    if list_attr is not None:
        original = getattr(server, list_attr)

        if inspect.iscoroutinefunction(original):

            async def filtered_list(*args: Any, **kwargs: Any) -> Any:
                tools = await original(*args, **kwargs)
                return mcp_guard.filter_listed_tools(tools)

            setattr(server, list_attr, filtered_list)
        else:

            def filtered_list_sync(*args: Any, **kwargs: Any) -> Any:
                tools = original(*args, **kwargs)
                return mcp_guard.filter_listed_tools(tools)

            setattr(server, list_attr, filtered_list_sync)

    call_attr = _first_attr(server, ("call_tool", "callTool", "_call_tool"))
    if call_attr is not None:
        original_call = getattr(server, call_attr)

        if inspect.iscoroutinefunction(original_call):

            async def guarded_call(name: str, arguments: dict[str, Any] | None = None, *a, **kw):
                payload = {"name": name, "arguments": arguments or {}}
                return await mcp_guard.call_tool_async(
                    lambda **tool_args: original_call(name, tool_args, *a, **kw),
                    payload,
                )

            setattr(server, call_attr, guarded_call)
        else:

            def guarded_call_sync(name: str, arguments: dict[str, Any] | None = None, *a, **kw):
                payload = {"name": name, "arguments": arguments or {}}
                return mcp_guard.call_tool(
                    lambda **tool_args: original_call(name, tool_args, *a, **kw),
                    payload,
                )

            setattr(server, call_attr, guarded_call_sync)

    return server


def _payload_from_call(name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
    if args and isinstance(args[0], dict) and "name" in args[0]:
        return dict(args[0])
    if args and isinstance(args[0], dict) and not kwargs:
        return {"name": name, "arguments": dict(args[0])}
    return {"name": name, "arguments": dict(kwargs)}


def _wants_kwargs(handler: Callable[..., Any]) -> bool:
    try:
        params = list(inspect.signature(handler).parameters.values())
    except (TypeError, ValueError):
        return True
    if not params:
        return False
    if any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params):
        return True
    if len(params) == 1 and params[0].name in {"arguments", "args", "payload"}:
        return False
    return True


def _maybe_wrap_content(sanitized: Any, original: Any) -> Any:
    if sanitized is None:
        return original
    # Already an MCP-shaped result (e.g. mixed text/resource after scan) — keep it.
    if isinstance(sanitized, dict) and "content" in sanitized:
        return sanitized
    if isinstance(original, dict) and "content" in original and isinstance(sanitized, str):
        return {
            **original,
            "content": [{"type": "text", "text": sanitized}],
            "isError": original.get("isError", False),
        }
    return sanitized


def _first_attr(obj: Any, names: tuple[str, ...]) -> str | None:
    for name in names:
        if hasattr(obj, name) and callable(getattr(obj, name)):
            return name
    return None
