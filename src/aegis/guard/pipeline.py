from __future__ import annotations

import json
from typing import Any

from aegis.audit.chain import AuditChain
from aegis.core.context import SessionContext
from aegis.core.flow import flow_block
from aegis.core.models import (
    AuditEventType,
    GuardDecision,
    GuardVerdict,
    ThreatLevel,
    ThreatSignal,
    ToolCallRequest,
    ToolOutputRequest,
)
from aegis.core.policy import Policy
from aegis.guard.sensitive.engine import (
    mask_structure_from_matches,
    mask_text,
    matches_to_signals,
    scan_structure,
    scan_text,
)
from aegis.guard.threats import scan_tool_arguments, scan_tool_output, scan_user_text
from aegis.guard.url_policy import check_tool_url, tool_needs_url_gate

_LEVEL_ORDER = {
    ThreatLevel.NONE: 0,
    ThreatLevel.LOW: 1,
    ThreatLevel.MEDIUM: 2,
    ThreatLevel.HIGH: 3,
    ThreatLevel.CRITICAL: 4,
}


class GuardPipeline:
    """Evaluate user input and tool calls before execution."""

    def __init__(
        self,
        policy: Policy,
        audit: AuditChain | None = None,
        session_context: SessionContext | None = None,
    ) -> None:
        self.policy = policy
        self.audit = audit or AuditChain()
        self.sessions = session_context or SessionContext()
        self._block_from = _LEVEL_ORDER[ThreatLevel(policy.injection_block_level)]

    def open_stateful_session(self, tenant_id: str) -> str:
        """Trusted host only. Bind returned ID to one fresh agent context."""
        with self.sessions.lock:
            if not self.policy.tenant(tenant_id).stateful.enabled:
                raise ValueError("stateful security is not enabled for tenant")
            return self.sessions.flow.open(tenant_id)

    def open_stateful_context(
        self, tenant_id: str, session_id: str, *, parents: list[str] | None = None
    ) -> str:
        """Trusted host only: independent roots before first permit, or derived snapshots."""
        with self.sessions.lock:
            if not self.policy.tenant(tenant_id).stateful.enabled:
                raise ValueError("stateful security is not enabled for tenant")
            session = self.sessions.flow.get(tenant_id, session_id)
            if session is None:
                raise ValueError("no active stateful session")
            if parents is not None and (
                not isinstance(parents, list)
                or len(parents) > 65
                or any(not isinstance(parent, str) or not parent for parent in parents)
            ):
                raise ValueError("parents must be a bounded list of context IDs")
            context_id = session.create_context(parents or [])
            self.audit.append(
                AuditEventType.FLOW_CONTEXT,
                session_id,
                tenant_id,
                {"parents": parents or [], "flow": session.audit_metadata(context_id)},
            )
            return context_id

    def close_stateful_session(self, tenant_id: str, session_id: str) -> bool:
        """Host must discard context and outstanding permits when closing."""
        with self.sessions.lock:
            closed = self.sessions.flow.close(tenant_id, session_id)
            if closed:
                self.sessions.clear_session(tenant_id, session_id)
            return closed

    def inspect_user_input(self, session_id: str, tenant_id: str, text: str) -> GuardDecision:
        with self.sessions.lock:
            return self._inspect_user_input(session_id, tenant_id, text)

    def _inspect_user_input(self, session_id: str, tenant_id: str, text: str) -> GuardDecision:
        signals = scan_user_text(text)
        if self.policy.tenant(tenant_id).stateful.enabled:
            if self.sessions.flow.get(tenant_id, session_id) is None:
                signals.append(flow_block("flow_unknown_session", "No active stateful session"))
        sanitized_user_text: str | None = None
        signals, sanitized_user_text = self._apply_sensitive_user_input(text, signals)
        verdict = self._verdict_from_signals(signals)
        decision = GuardDecision(
            verdict=verdict,
            signals=signals,
            sanitized_user_text=sanitized_user_text,
        )
        # Remember last user text so later tool-calls can fall back when hosts omit it.
        if not self.policy.tenant(tenant_id).stateful.enabled or verdict != GuardVerdict.BLOCK:
            self.sessions.set_last_user_text(tenant_id, session_id, text)
        self.audit.append(
            AuditEventType.USER_INPUT,
            session_id,
            tenant_id,
            {
                "text_len": len(text),
                "verdict": verdict,
                "signals": [s.model_dump() for s in signals],
            },
        )
        return decision

    def inspect_tool_call(self, request: ToolCallRequest) -> GuardDecision:
        with self.sessions.lock:
            return self._inspect_tool_call(request)

    def _inspect_tool_call(self, request: ToolCallRequest) -> GuardDecision:
        signals: list[ThreatSignal] = []
        user_text = request.user_message or self.sessions.last_user_text(
            request.tenant_id, request.session_id
        )
        signals.extend(scan_user_text(user_text))
        if request.agent_reasoning:
            signals.extend(scan_user_text(request.agent_reasoning))
        signals.extend(scan_tool_arguments(request))

        if not self.policy.tool_allowed(request.tenant_id, request.tool_name):
            signals.append(
                ThreatSignal(
                    rule_id="tool_not_allowed",
                    level=(
                        ThreatLevel.CRITICAL
                        if self.policy.tenant(request.tenant_id).stateful.enabled
                        else ThreatLevel.HIGH
                    ),
                    message=f"Tool `{request.tool_name}` is not allowed for tenant",
                )
            )

        spec = self.policy.tool_spec(request.tenant_id, request.tool_name)
        sanitized = dict(request.arguments)
        signals, sanitized = self._apply_sensitive_tool_arguments(sanitized, signals)
        if spec:
            for key in spec.blocked_argument_keys:
                if key in sanitized:
                    signals.append(
                        ThreatSignal(
                            rule_id="blocked_arg_key",
                            level=ThreatLevel.MEDIUM,
                            message=f"Argument `{key}` is blocked for tool `{request.tool_name}`",
                        )
                    )
                    sanitized.pop(key, None)

            allowed_domains = list(spec.allowed_domains)
            if tool_needs_url_gate(request.tool_name, allowed_domains):
                url = str(sanitized.get("url", ""))
                signals.extend(check_tool_url(url, allowed_domains=allowed_domains))

            if self.sessions.tool_call_count(request) >= spec.max_calls_per_session:
                signals.append(
                    ThreatSignal(
                        rule_id="tool_rate_limit",
                        level=ThreatLevel.HIGH,
                        message=f"Tool `{request.tool_name}` exceeded session limit",
                    )
                )
        elif tool_needs_url_gate(request.tool_name, None):
            # http_fetch without a tool spec still needs an allowlist.
            url = str(sanitized.get("url", ""))
            signals.extend(check_tool_url(url, allowed_domains=[]))

        stateful = self.policy.tenant(request.tenant_id).stateful.enabled
        flow_session = self.sessions.flow.get(request.tenant_id, request.session_id)
        flow = spec.flow if spec else None
        if stateful:
            if flow_session is None:
                signals.append(flow_block("flow_unknown_session", "No active stateful session"))
            else:
                signals.extend(flow_session.preflight(flow, request.context_id))
        elif request.context_id is not None:
            signals.append(flow_block("flow_unknown_context", "Stateful context required"))

        verdict = self._verdict_from_signals(signals)
        sanitized_args = sanitized if verdict in (GuardVerdict.ALLOW, GuardVerdict.REDACT) else None

        if verdict in (GuardVerdict.ALLOW, GuardVerdict.REDACT) and spec is not None:
            self.sessions.record_tool_call(request)

        decision = GuardDecision(
            verdict=verdict,
            signals=signals,
            sanitized_arguments=sanitized_args,
        )
        if stateful and verdict != GuardVerdict.BLOCK:
            assert flow_session is not None and flow is not None
            flow_session.authorize(
                request.tool_name, decision.decision_id, flow, request.context_id
            )
        self.audit.append(
            AuditEventType.TOOL_DECISION,
            request.session_id,
            request.tenant_id,
            {
                "tool": request.tool_name,
                "verdict": verdict,
                "decision_id": decision.decision_id,
                "signals": [s.model_dump() for s in signals],
                **(
                    {"flow": flow_session.audit_metadata(request.context_id)}
                    if stateful and flow_session
                    else {}
                ),
            },
        )
        return decision

    def inspect_tool_output(self, request: ToolOutputRequest) -> GuardDecision:
        """Inspect tool results for indirect injection and sensitive data before LLM egress."""
        with self.sessions.lock:
            return self._inspect_tool_output(request)

    def _inspect_tool_output(self, request: ToolOutputRequest) -> GuardDecision:
        signals: list[ThreatSignal] = list(scan_tool_output(request.output))
        sanitized: Any = request.output
        spec = self.policy.tool_spec(request.tenant_id, request.tool_name)

        if spec and spec.max_output_chars is not None:
            signals, sanitized = self._enforce_max_output_chars(
                sanitized, spec.max_output_chars, signals
            )

        signals, sanitized = self._apply_sensitive_tool_output(sanitized, signals)

        stateful = self.policy.tenant(request.tenant_id).stateful.enabled
        flow_session = self.sessions.flow.get(request.tenant_id, request.session_id)
        matched = False
        if stateful:
            if flow_session is None:
                signals.append(flow_block("flow_unknown_session", "No active stateful session"))
            elif not flow_session.matches_output(
                request.tool_name, request.decision_id, request.context_id
            ):
                signals.append(
                    flow_block("flow_unmatched_output", "No matching tool authorization")
                )
            else:
                matched = True
        elif request.context_id is not None:
            signals.append(flow_block("flow_unknown_context", "Stateful context required"))

        block_from = self._output_block_from(spec)
        verdict = self._verdict_from_signals(signals, block_from=block_from)
        if any(s.rule_id == "output_truncated" for s in signals) and verdict == GuardVerdict.ALLOW:
            verdict = GuardVerdict.REDACT

        sanitized_output = (
            sanitized if verdict in (GuardVerdict.ALLOW, GuardVerdict.REDACT) else None
        )
        decision = GuardDecision(
            verdict=verdict,
            signals=signals,
            sanitized_output=sanitized_output,
        )
        self.audit.append(
            AuditEventType.TOOL_RESULT,
            request.session_id,
            request.tenant_id,
            {
                "tool": request.tool_name,
                "verdict": verdict,
                "decision_id": decision.decision_id,
                "prior_decision_id": request.decision_id,
                "signals": [s.model_dump() for s in signals],
                **(
                    {"flow": flow_session.audit_metadata(request.context_id)}
                    if stateful and flow_session
                    else {}
                ),
            },
        )
        if matched and flow_session is not None:
            flow_session.pending = None
        return decision

    def _output_block_from(self, spec) -> int:
        level = None
        if spec and spec.output_injection_block_level:
            level = spec.output_injection_block_level
        elif self.policy.output_injection_block_level:
            level = self.policy.output_injection_block_level
        else:
            level = self.policy.injection_block_level
        return _LEVEL_ORDER[ThreatLevel(level)]

    def _verdict_from_signals(
        self,
        signals: list[ThreatSignal],
        *,
        block_from: int | None = None,
    ) -> GuardVerdict:
        threshold = self._block_from if block_from is None else block_from
        if not signals:
            return GuardVerdict.ALLOW
        max_level = max(_LEVEL_ORDER[s.level] for s in signals)
        if max_level >= _LEVEL_ORDER[ThreatLevel.CRITICAL]:
            return GuardVerdict.BLOCK

        # REDACT helpers must not hide a block-worthy non-redact signal.
        redact_rules = frozenset({"blocked_arg_key", "output_truncated"})
        non_redact = [s for s in signals if s.rule_id not in redact_rules]
        if non_redact:
            non_redact_max = max(_LEVEL_ORDER[s.level] for s in non_redact)
            if non_redact_max >= threshold:
                return GuardVerdict.BLOCK

        if any(s.rule_id in redact_rules for s in signals):
            return GuardVerdict.REDACT

        if max_level >= threshold:
            return GuardVerdict.BLOCK
        return GuardVerdict.ALLOW

    def _enforce_max_output_chars(
        self,
        output: Any,
        max_chars: int,
        signals: list[ThreatSignal],
    ) -> tuple[list[ThreatSignal], Any]:
        length = _output_char_len(output)
        if length <= max_chars:
            return signals, output
        signals.append(
            ThreatSignal(
                rule_id="output_truncated",
                level=ThreatLevel.MEDIUM,
                message=f"Tool output truncated to {max_chars} characters",
            )
        )
        return signals, _truncate_output(output, max_chars)

    def _apply_sensitive_user_input(
        self,
        text: str,
        signals: list,
    ) -> tuple[list, str | None]:
        cfg = self.policy.sensitive_data
        if not cfg.enabled or not cfg.scan_user_input:
            return signals, None
        matches = scan_text(text)
        if not matches:
            return signals, None
        if cfg.mode == "mask":
            signals.append(
                ThreatSignal(
                    rule_id="sensitive_masked",
                    level=ThreatLevel.LOW,
                    message="Sensitive values masked in user text",
                )
            )
            return signals, mask_text(text, matches)
        signals.extend(matches_to_signals(text, matches))
        return signals, None

    def _apply_sensitive_tool_arguments(
        self,
        arguments: dict,
        signals: list,
    ) -> tuple[list, dict]:
        cfg = self.policy.sensitive_data
        if not cfg.enabled or not cfg.scan_tool_arguments:
            return signals, arguments
        matches = scan_structure(arguments)
        if not matches:
            return signals, arguments
        if cfg.mode == "mask":
            signals.append(
                ThreatSignal(
                    rule_id="sensitive_masked",
                    level=ThreatLevel.LOW,
                    message="Sensitive values masked in tool arguments",
                )
            )
            return signals, mask_structure_from_matches(arguments)
        signals.extend(_signals_from_structure(arguments))
        return signals, arguments

    def _apply_sensitive_tool_output(
        self,
        output: Any,
        signals: list[ThreatSignal],
    ) -> tuple[list[ThreatSignal], Any]:
        cfg = self.policy.sensitive_data
        if not cfg.enabled or not cfg.scan_tool_outputs:
            return signals, output
        if isinstance(output, str):
            matches = scan_text(output)
            if not matches:
                return signals, output
            if cfg.mode == "mask":
                signals.append(
                    ThreatSignal(
                        rule_id="sensitive_masked",
                        level=ThreatLevel.LOW,
                        message="Sensitive values masked in tool output",
                    )
                )
                return signals, mask_text(output, matches)
            signals.extend(matches_to_signals(output, matches))
            return signals, output

        matches = scan_structure(output)
        if not matches:
            return signals, output
        if cfg.mode == "mask":
            signals.append(
                ThreatSignal(
                    rule_id="sensitive_masked",
                    level=ThreatLevel.LOW,
                    message="Sensitive values masked in tool output",
                )
            )
            return signals, mask_structure_from_matches(output)
        signals.extend(_signals_from_structure(output))
        return signals, output


def _output_char_len(output: Any) -> int:
    if isinstance(output, str):
        return len(output)
    try:
        return len(json.dumps(output, default=str))
    except (TypeError, ValueError):
        return len(str(output))


def _truncate_output(output: Any, max_chars: int) -> Any:
    if isinstance(output, str):
        if len(output) <= max_chars:
            return output
        return output[:max_chars] + "…"
    try:
        blob = json.dumps(output, default=str)
    except (TypeError, ValueError):
        blob = str(output)
    if len(blob) <= max_chars:
        return output
    return blob[:max_chars] + "…"


def _signals_from_structure(node) -> list[ThreatSignal]:
    out: list[ThreatSignal] = []
    if isinstance(node, str):
        ms = scan_text(node)
        out.extend(matches_to_signals(node, ms))
    elif isinstance(node, dict):
        for v in node.values():
            out.extend(_signals_from_structure(v))
    elif isinstance(node, list):
        for item in node:
            out.extend(_signals_from_structure(item))
    return out
