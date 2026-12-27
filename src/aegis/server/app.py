"""Starlette HTTP sidecar: REST inspect APIs + ACS Guardian endpoint."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Any, Literal

from aegis import __version__
from aegis.audit.chain import AuditChain
from aegis.core.models import GuardDecision, GuardVerdict, ToolCallRequest, ToolOutputRequest
from aegis.core.policy import Policy
from aegis.guard.pipeline import GuardPipeline
from aegis.server.acs import failure_response, handle_acs_envelope
from aegis.server.auth import AuthError, HmacConfig, signed_headers, verify_request

logger = logging.getLogger("aegis.server")

FailurePosture = Literal["deny", "proceed"]
DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB


class BodyTooLargeError(Exception):
    """Raised when an inbound request body exceeds the configured limit."""


@dataclass
class ServerState:
    pipeline: GuardPipeline
    hmac: HmacConfig | None
    failure_posture: FailurePosture = "deny"
    allow_insecure_no_auth: bool = False
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES

    @property
    def hmac_required(self) -> bool:
        return self.hmac is not None and self.hmac.enabled and not self.allow_insecure_no_auth


def require_server_deps() -> None:
    try:
        import starlette  # noqa: F401
        import uvicorn  # noqa: F401
    except ImportError as exc:  # pragma: no cover - exercised when extras missing
        raise ImportError(
            'HTTP sidecar requires optional deps. Install with: pip install "agent-aegis[server]"'
        ) from exc


def create_app(
    *,
    policy: Policy | None = None,
    audit: AuditChain | None = None,
    hmac: HmacConfig | None = None,
    failure_posture: FailurePosture = "deny",
    allow_insecure_no_auth: bool = False,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> Any:
    """Build the Starlette application (imports starlette lazily)."""
    require_server_deps()
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse, Response
    from starlette.routing import Route

    state = ServerState(
        pipeline=GuardPipeline(policy or Policy.default_demo(), audit=audit or AuditChain()),
        hmac=hmac,
        failure_posture=failure_posture if failure_posture in {"deny", "proceed"} else "deny",
        allow_insecure_no_auth=allow_insecure_no_auth,
        max_body_bytes=max_body_bytes,
    )
    if any(tenant.stateful.enabled for tenant in state.pipeline.policy.tenants):
        if not state.hmac_required or state.failure_posture != "deny":
            raise ValueError("stateful security requires authenticated, fail-closed sidecar")
    if state.hmac is None and not allow_insecure_no_auth:
        logger.warning(
            "HMAC secret not configured; requests will be rejected unless "
            "--allow-insecure-no-auth is set"
        )
    if allow_insecure_no_auth:
        logger.warning(
            "HMAC authentication disabled via --allow-insecure-no-auth (local/dev only)"
        )

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "version": __version__,
                "failure_posture": state.failure_posture,
                "hmac_required": state.hmac_required,
            }
        )

    async def inspect_input(request: Request) -> Response:
        body, err = await _read_and_authenticate(request, state)
        if err is not None:
            return err
        assert body is not None
        try:
            payload = json.loads(body.decode("utf-8") or "null")
        except Exception:  # noqa: BLE001
            return _error_json(request, state, "invalid JSON body", status=400)
        if not isinstance(payload, dict):
            return _error_json(request, state, "body must be a JSON object", status=400)
        text = payload.get("text")
        session_id = payload.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            return _error_json(request, state, "session_id is required", status=400)
        if not isinstance(text, str):
            return _error_json(request, state, "text must be a string", status=400)
        tenant_id = str(payload.get("tenant_id") or "default")
        decision = state.pipeline.inspect_user_input(session_id, tenant_id, text)
        return _signed_json(request, state, _decision_payload(decision, kind="input"))

    async def inspect_tool_call(request: Request) -> Response:
        body, err = await _read_and_authenticate(request, state)
        if err is not None:
            return err
        assert body is not None
        try:
            payload = json.loads(body.decode("utf-8") or "null")
            req = ToolCallRequest.model_validate(payload)
        except Exception as exc:  # noqa: BLE001
            return _error_json(request, state, f"invalid tool-call payload: {exc}", status=400)
        decision = state.pipeline.inspect_tool_call(req)
        return _signed_json(request, state, _decision_payload(decision, kind="tool_call"))

    async def inspect_tool_output(request: Request) -> Response:
        body, err = await _read_and_authenticate(request, state)
        if err is not None:
            return err
        assert body is not None
        try:
            payload = json.loads(body.decode("utf-8") or "null")
            req = ToolOutputRequest.model_validate(payload)
        except Exception as exc:  # noqa: BLE001
            return _error_json(request, state, f"invalid tool-output payload: {exc}", status=400)
        decision = state.pipeline.inspect_tool_output(req)
        return _signed_json(request, state, _decision_payload(decision, kind="tool_output"))

    async def stateful_session(request: Request) -> Response:
        body, err = await _read_and_authenticate(request, state)
        if err is not None:
            return err
        assert body is not None
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("body must be an object")
            tenant_id = payload.get("tenant_id")
            if not isinstance(tenant_id, str) or not tenant_id:
                raise ValueError("tenant_id is required")
            if request.url.path == "/v1/session/open":
                session_id = state.pipeline.open_stateful_session(tenant_id)
                return _signed_json(request, state, {"session_id": session_id})
            session_id = payload.get("session_id")
            if not isinstance(session_id, str) or not session_id:
                raise ValueError("session_id is required")
            if request.url.path == "/v1/context/open":
                parents = payload.get("parents")
                if parents is not None and not isinstance(parents, list):
                    raise ValueError("parents must be a list")
                context_id = state.pipeline.open_stateful_context(
                    tenant_id, session_id, parents=parents
                )
                return _signed_json(request, state, {"context_id": context_id})
            closed = state.pipeline.close_stateful_session(tenant_id, session_id)
            return _signed_json(request, state, {"closed": closed})
        except (ValueError, TypeError):
            return _error_json(request, state, "invalid stateful session request", status=400)
        except RuntimeError:
            return _error_json(
                request, state, "stateful session/context capacity reached", status=503
            )

    async def audit_verify(request: Request) -> Response:
        _body, err = await _read_and_authenticate(request, state)
        if err is not None:
            return err
        ok, detail = state.pipeline.audit.verify()
        return _signed_json(request, state, {"valid": ok, "detail": detail})

    async def acs_guardian(request: Request) -> Response:
        body, err = await _read_and_authenticate(request, state)
        if err is not None:
            return err
        assert body is not None
        try:
            payload = json.loads(body.decode("utf-8") or "null")
        except Exception as exc:  # noqa: BLE001
            response = failure_response(
                state.pipeline,
                exc,
                envelope={},
                failure_posture=state.failure_posture,
            )
            return _signed_json(request, state, response)
        if not isinstance(payload, dict):
            response = failure_response(
                state.pipeline,
                ValueError("ACS envelope must be a JSON object"),
                envelope={},
                failure_posture=state.failure_posture,
            )
            return _signed_json(request, state, response)
        try:
            response = handle_acs_envelope(
                state.pipeline,
                payload,
                failure_posture=state.failure_posture,
            )
        except Exception as exc:  # noqa: BLE001 — belt-and-suspenders fail posture
            response = failure_response(
                state.pipeline,
                exc,
                envelope=payload,
                failure_posture=state.failure_posture,
            )
        return _signed_json(request, state, response)

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/v1/inspect/input", inspect_input, methods=["POST"]),
        Route("/v1/inspect/tool-call", inspect_tool_call, methods=["POST"]),
        Route("/v1/inspect/tool-output", inspect_tool_output, methods=["POST"]),
        Route("/v1/session/open", stateful_session, methods=["POST"]),
        Route("/v1/session/close", stateful_session, methods=["POST"]),
        Route("/v1/context/open", stateful_session, methods=["POST"]),
        Route("/v1/audit/verify", audit_verify, methods=["POST"]),
        Route("/acs", acs_guardian, methods=["POST"]),
    ]
    app = Starlette(routes=routes)
    app.state.aegis = state  # type: ignore[attr-defined]
    return app


async def _read_body_limited(request: Any, max_body_bytes: int) -> bytes:
    """Read the request body with a hard size cap (Content-Length + stream)."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > max_body_bytes:
                raise BodyTooLargeError()
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_body_bytes:
            raise BodyTooLargeError()
        chunks.append(chunk)
    return b"".join(chunks)


async def _read_and_authenticate(
    request: Any, state: ServerState
) -> tuple[bytes | None, Any | None]:
    """Bound the body, then authenticate. Returns ``(body, error_response)``."""
    from starlette.responses import JSONResponse

    try:
        body = await _read_body_limited(request, state.max_body_bytes)
    except BodyTooLargeError:
        return None, JSONResponse(
            {"detail": "request body too large"},
            status_code=413,
        )

    auth_err = _authenticate_body(request, state, body)
    if auth_err is not None:
        return None, auth_err
    return body, None


def _authenticate_body(request: Any, state: ServerState, body: bytes) -> Any | None:
    from starlette.responses import JSONResponse

    if not state.hmac_required:
        if state.hmac is None and not state.allow_insecure_no_auth:
            return JSONResponse(
                {
                    "detail": (
                        "HMAC not configured; set ACS_HMAC_SECRET "
                        "or pass --allow-insecure-no-auth"
                    )
                },
                status_code=401,
            )
        return None
    assert state.hmac is not None
    try:
        verify_request(
            state.hmac,
            method=request.method,
            path=request.url.path,
            body=body,
            headers=request.headers,
        )
    except AuthError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=401)
    return None


def _decision_payload(decision: GuardDecision, *, kind: str) -> dict[str, Any]:
    strip_evidence = decision.verdict == GuardVerdict.BLOCK
    signals = []
    for signal in decision.signals:
        signals.append(
            {
                "rule_id": signal.rule_id,
                "level": signal.level,
                "message": signal.message,
                "evidence": "" if strip_evidence else signal.evidence,
            }
        )
    payload: dict[str, Any] = {
        "verdict": decision.verdict,
        "decision_id": decision.decision_id,
        "signals": signals,
    }
    if kind == "input":
        payload["sanitized_user_text"] = decision.sanitized_user_text
    elif kind == "tool_call":
        payload["sanitized_arguments"] = decision.sanitized_arguments
    else:
        payload["sanitized_output"] = decision.sanitized_output
    return payload


def _signed_json(request: Any, state: ServerState, data: dict[str, Any], *, status: int = 200):
    from starlette.responses import Response

    body = json.dumps(data, default=str, separators=(",", ":")).encode("utf-8")
    headers: dict[str, str] = {}
    if state.hmac is not None and state.hmac.enabled:
        headers.update(
            signed_headers(
                state.hmac,
                method=request.method,
                path=request.url.path,
                body=body,
            )
        )
    return Response(body, status_code=status, media_type="application/json", headers=headers)


def _error_json(request: Any, state: ServerState, detail: str, *, status: int = 400):
    return _signed_json(request, state, {"detail": detail}, status=status)


def run_server(
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    policy: Policy | None = None,
    audit: AuditChain | None = None,
    hmac: HmacConfig | None = None,
    failure_posture: FailurePosture = "deny",
    allow_insecure_no_auth: bool = False,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> None:
    require_server_deps()
    import uvicorn

    app = create_app(
        policy=policy,
        audit=audit,
        hmac=hmac,
        failure_posture=failure_posture,
        allow_insecure_no_auth=allow_insecure_no_auth,
        max_body_bytes=max_body_bytes,
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
