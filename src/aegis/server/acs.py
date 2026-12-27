"""OWASP Agent Control Standard (ACS) Guardian hook mapping."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from aegis.core.models import (
    AuditEventType,
    GuardDecision,
    GuardVerdict,
    ThreatLevel,
    ThreatSignal,
    ToolCallRequest,
    ToolOutputRequest,
)
from aegis.guard.pipeline import GuardPipeline

_LEVEL_ORDER = {
    ThreatLevel.NONE: 0,
    ThreatLevel.LOW: 1,
    ThreatLevel.MEDIUM: 2,
    ThreatLevel.HIGH: 3,
    ThreatLevel.CRITICAL: 4,
}


def handle_acs_envelope(
    pipeline: GuardPipeline,
    envelope: dict[str, Any],
    *,
    failure_posture: str = "deny",
) -> dict[str, Any]:
    """Map an ACS PreToolUse / PostToolUse envelope to a Guardian response."""
    try:
        event = str(envelope.get("hook_event_name") or envelope.get("hook_event") or "")
        if event not in {"PreToolUse", "PostToolUse"}:
            raise ValueError(f"unsupported hook_event_name: {event or '<missing>'}")

        session_id = str(envelope.get("session_id") or "")
        if not session_id:
            raise ValueError("session_id is required")
        tenant_id = str(envelope.get("tenant_id") or "default")
        tool_name = str(envelope.get("tool_name") or "")
        if not tool_name:
            raise ValueError("tool_name is required")

        if event == "PreToolUse":
            tool_input = envelope.get("tool_input")
            if tool_input is None:
                tool_input = envelope.get("arguments", {})
            if not isinstance(tool_input, dict):
                raise ValueError("tool_input must be an object")
            decision = pipeline.inspect_tool_call(
                ToolCallRequest(
                    session_id=session_id,
                    tenant_id=tenant_id,
                    tool_name=tool_name,
                    context_id=envelope.get("context_id"),
                    arguments=tool_input,
                    user_message=str(envelope.get("user_message") or ""),
                    agent_reasoning=str(envelope.get("agent_reasoning") or ""),
                )
            )
            response = decision_to_acs(decision, event="PreToolUse")
        else:
            output = envelope.get("tool_response", envelope.get("tool_output"))
            if output is None:
                raise ValueError("PostToolUse requires tool_response or tool_output")
            decision = pipeline.inspect_tool_output(
                ToolOutputRequest(
                    session_id=session_id,
                    tenant_id=tenant_id,
                    tool_name=tool_name,
                    context_id=envelope.get("context_id"),
                    output=output,
                    decision_id=(
                        str(envelope["decision_id"])
                        if envelope.get("decision_id") is not None
                        else None
                    ),
                )
            )
            response = decision_to_acs(decision, event="PostToolUse")

        pipeline.audit.append(
            AuditEventType.ACS_HOOK,
            session_id,
            tenant_id,
            {
                "hook_event_name": event,
                "tool": tool_name,
                "action": response.get("action"),
                "decision_id": response.get("decision_id"),
            },
        )
        return response
    except Exception as exc:  # noqa: BLE001 — ACS failure posture must be deterministic
        return failure_response(
            pipeline,
            exc,
            envelope=envelope if isinstance(envelope, dict) else {},
            failure_posture=failure_posture,
        )


def decision_to_acs(decision: GuardDecision, *, event: str) -> dict[str, Any]:
    if decision.verdict == GuardVerdict.BLOCK:
        top = _highest_signal(decision.signals)
        return {
            "action": "deny",
            "decision_id": decision.decision_id,
            "reason_code": top.rule_id if top else "policy_block",
            "reason": top.message if top else "Blocked by policy",
        }

    # REDACT, or ALLOW with PII/PCI masking — ACS host must use sanitized values.
    masked = any(s.rule_id == "sensitive_masked" for s in decision.signals)
    if decision.verdict == GuardVerdict.REDACT or (
        decision.verdict == GuardVerdict.ALLOW and masked
    ):
        body: dict[str, Any] = {
            "action": "modify",
            "decision_id": decision.decision_id,
        }
        if event == "PreToolUse":
            body["modified_input"] = decision.sanitized_arguments or {}
        else:
            body["modified_output"] = decision.sanitized_output
        return body

    return {"action": "permit", "decision_id": decision.decision_id}


def failure_response(
    pipeline: GuardPipeline,
    exc: BaseException,
    *,
    envelope: dict[str, Any],
    failure_posture: str = "deny",
) -> dict[str, Any]:
    """Deterministic ACS response when the envelope or guardian path fails."""
    posture = failure_posture if failure_posture in {"deny", "proceed"} else "deny"
    decision_id = str(uuid4())
    session_id = str(envelope.get("session_id") or "unknown")
    tenant_id = str(envelope.get("tenant_id") or "default")
    tool_name = str(envelope.get("tool_name") or "")

    if any(tenant.stateful.enabled for tenant in pipeline.policy.tenants):
        posture = "deny"

    if posture == "proceed":
        response = {
            "action": "permit",
            "decision_id": decision_id,
            "reason_code": "acs_failure_proceed",
            "reason": "Guardian failure; proceeding per failure_posture",
        }
    else:
        response = {
            "action": "deny",
            "decision_id": decision_id,
            "reason_code": "acs_failure",
            "reason": "Guardian failure; denying per failure_posture",
        }

    pipeline.audit.append(
        AuditEventType.ACS_HOOK,
        session_id,
        tenant_id,
        {
            "hook_event_name": envelope.get("hook_event_name") or "unknown",
            "tool": tool_name,
            "action": response["action"],
            "decision_id": decision_id,
            "failure_posture": posture,
            "error": type(exc).__name__,
            "signals": [
                ThreatSignal(
                    rule_id="acs_failure",
                    level=ThreatLevel.HIGH,
                    message=str(exc)[:200],
                ).model_dump()
            ],
        },
    )
    return response


def _highest_signal(signals: list[ThreatSignal]) -> ThreatSignal | None:
    if not signals:
        return None
    return max(signals, key=lambda s: _LEVEL_ORDER[s.level])
