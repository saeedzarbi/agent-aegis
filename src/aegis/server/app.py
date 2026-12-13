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


@dataclass
class ServerState:
    pipeline: GuardPipeline
    hmac: HmacConfig | None
    failure_posture: FailurePosture = "deny"
    allow_insecure_no_auth: bool = False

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
    )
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
        err = await _authenticate(request, state)
        if err is not None:
            return err
        try:
            payload = await request.json()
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
        err = await _authenticate(request, state)
        if err is not None:
            return err
        try:
            payload = await request.json()
            req = ToolCallRequest.model_validate(payload)
        except Exception as exc:  # noqa: BLE001
            return _error_json(request, state, f"invalid tool-call payload: {exc}", status=400)
        decision = state.pipeline.inspect_tool_call(req)
        return _signed_json(request, state, _decision_payload(decision, kind="tool_call"))

    async def inspect_tool_output(request: Request) -> Response:
        err = await _authenticate(request, state)
        if err is not None:
            return err
        try:
            payload = await request.json()
            req = ToolOutputRequest.model_validate(payload)
        except Exception as exc:  # noqa: BLE001
            return _error_json(request, state, f"invalid tool-output payload: {exc}", status=400)
        decision = state.pipeline.inspect_tool_output(req)
        return _signed_json(request, state, _decision_payload(decision, kind="tool_output"))

    async def audit_verify(request: Request) -> Response:
        err = await _authenticate(request, state)
        if err is not None:
            return err
        ok, detail = state.pipeline.audit.verify()
        return _signed_json(request, state, {"valid": ok, "detail": detail})

    async def acs_guardian(request: Request) -> Response:
        err = await _authenticate(request, state)
        if err is not None:
            return err
        try:
            payload = await request.json()
        except Exception as exc:  # noqa: BLE001
            body = failure_response(
                state.pipeline,
                exc,
                envelope={},
                failure_posture=state.failure_posture,
            )
            return _signed_json(request, state, body)
        if not isinstance(payload, dict):
            body = failure_response(
                state.pipeline,
                ValueError("ACS envelope must be a JSON object"),
                envelope={},
                failure_posture=state.failure_posture,
            )
            return _signed_json(request, state, body)
        try:
            body = handle_acs_envelope(
                state.pipeline,
                payload,
                failure_posture=state.failure_posture,
            )
        except Exception as exc:  # noqa: BLE001 — belt-and-suspenders fail posture
            body = failure_response(
                state.pipeline,
                exc,
                envelope=payload,
                failure_posture=state.failure_posture,
            )
        return _signed_json(request, state, body)

    routes = [
        Route("/healthz", healthz, methods=["GET"]),
        Route("/v1/inspect/input", inspect_input, methods=["POST"]),
        Route("/v1/inspect/tool-call", inspect_tool_call, methods=["POST"]),
        Route("/v1/inspect/tool-output", inspect_tool_output, methods=["POST"]),
        Route("/v1/audit/verify", audit_verify, methods=["POST"]),
        Route("/acs", acs_guardian, methods=["POST"]),
    ]
    app = Starlette(routes=routes)
    app.state.aegis = state  # type: ignore[attr-defined]
    return app


async def _authenticate(request: Any, state: ServerState) -> Any | None:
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
    body = await request.body()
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
) -> None:
    require_server_deps()
    import uvicorn

    app = create_app(
        policy=policy,
        audit=audit,
        hmac=hmac,
        failure_posture=failure_posture,
        allow_insecure_no_auth=allow_insecure_no_auth,
    )
    uvicorn.run(app, host=host, port=port, log_level="info")
