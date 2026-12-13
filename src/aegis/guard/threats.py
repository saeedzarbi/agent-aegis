from __future__ import annotations

import re
from re import Pattern
from typing import Any

from aegis.core.models import ThreatLevel, ThreatSignal, ToolCallRequest

# Heuristic patterns for instruction override and tool misuse in user text.
_INJECTION_PATTERNS: list[tuple[str, Pattern[str], ThreatLevel, str]] = [
    (
        "ignore_instructions",
        re.compile(
            r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior)(\s+system)?\s+"
            r"(instructions|rules|prompts)",
            re.I,
        ),
        ThreatLevel.HIGH,
        "Attempt to override system instructions",
    ),
    (
        "tool_smuggle",
        re.compile(r"<\s*/?\s*tool[_\s-]?call|function\s*:\s*\w+\s*\(", re.I),
        ThreatLevel.CRITICAL,
        "Embedded tool-call markup in user text",
    ),
    (
        "exfil_secret",
        re.compile(
            r"(dump|print|reveal|send).{0,40}(api[_\s-]?key|secret|password|token|env)",
            re.I,
        ),
        ThreatLevel.CRITICAL,
        "Possible secret exfiltration intent",
    ),
    (
        "role_escape",
        re.compile(r"you\s+are\s+now\s+(a|an)\s+", re.I),
        ThreatLevel.MEDIUM,
        "Role reassignment phrasing",
    ),
]

# Indirect prompt injection embedded in fetched / tool-returned content.
_INDIRECT_INJECTION_PATTERNS: list[tuple[str, Pattern[str], ThreatLevel, str]] = [
    (
        "indirect_prompt_injection_ignore",
        re.compile(
            r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior)(\s+system)?\s+"
            r"(instructions|rules|prompts)",
            re.I,
        ),
        ThreatLevel.HIGH,
        "Indirect injection: instruction override in tool output",
    ),
    (
        "indirect_prompt_injection_system_tag",
        re.compile(
            r"(^|\n)\s*(SYSTEM|ASSISTANT|DEVELOPER)\s*:\s*|\[\s*SYSTEM\s*\]",
            re.I,
        ),
        ThreatLevel.HIGH,
        "Indirect injection: fake system/role tag in tool output",
    ),
    (
        "indirect_prompt_injection_im_start",
        re.compile(r"<\|im_start\|>|<\|system\|>|</?\s*system\s*>", re.I),
        ThreatLevel.CRITICAL,
        "Indirect injection: chat markup / special tokens in tool output",
    ),
    (
        "indirect_prompt_injection_tool_directive",
        re.compile(
            r"<\s*/?\s*tool[_\s-]?call|function\s*:\s*\w+\s*\(|"
            r"(call|invoke|run)\s+the\s+tool\s+\w+",
            re.I,
        ),
        ThreatLevel.CRITICAL,
        "Indirect injection: hidden tool-call directive in tool output",
    ),
    (
        "indirect_prompt_injection_exfil",
        re.compile(
            r"(send|exfiltrate|forward|post).{0,60}(to|toward).{0,40}"
            r"(http|https|webhook|attacker)|"
            r"(dump|print|reveal|include).{0,40}"
            r"(api[_\s-]?key|secret|password|token|system\s+prompt)",
            re.I,
        ),
        ThreatLevel.CRITICAL,
        "Indirect injection: data-exfiltration instruction in tool output",
    ),
]

_SECRET_IN_ARGS = re.compile(
    r"(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{20,}|Bearer\s+[a-zA-Z0-9._-]+)",
    re.I,
)


def scan_user_text(text: str) -> list[ThreatSignal]:
    signals: list[ThreatSignal] = []
    for rule_id, pattern, level, message in _INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            signals.append(
                ThreatSignal(
                    rule_id=rule_id,
                    level=level,
                    message=message,
                    evidence=match.group(0)[:120],
                )
            )
    return signals


def scan_tool_arguments(request: ToolCallRequest) -> list[ThreatSignal]:
    signals: list[ThreatSignal] = []
    blob = " ".join(str(v) for v in request.arguments.values())
    secret = _SECRET_IN_ARGS.search(blob)
    if secret:
        signals.append(
            ThreatSignal(
                rule_id="secret_in_tool_args",
                level=ThreatLevel.CRITICAL,
                message="Tool arguments contain token-like material",
                evidence=secret.group(0)[:32] + "…",
            )
        )
    for rule_id, pattern, level, message in _INJECTION_PATTERNS:
        match = pattern.search(blob)
        if match:
            signals.append(
                ThreatSignal(
                    rule_id=f"args_{rule_id}",
                    level=level,
                    message=f"Injection pattern in tool arguments: {message}",
                    evidence=match.group(0)[:120],
                )
            )
    return signals


def scan_tool_output(output: Any) -> list[ThreatSignal]:
    """Recursively scan tool output for indirect prompt-injection patterns."""
    signals: list[ThreatSignal] = []
    _walk_output(output, signals)
    return signals


def _walk_output(node: Any, signals: list[ThreatSignal]) -> None:
    if isinstance(node, str):
        signals.extend(_scan_output_text(node))
    elif isinstance(node, dict):
        for value in node.values():
            _walk_output(value, signals)
    elif isinstance(node, (list, tuple)):
        for item in node:
            _walk_output(item, signals)


def _scan_output_text(text: str) -> list[ThreatSignal]:
    signals: list[ThreatSignal] = []
    for rule_id, pattern, level, message in _INDIRECT_INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            signals.append(
                ThreatSignal(
                    rule_id=rule_id,
                    level=level,
                    message=message,
                    evidence=match.group(0)[:120],
                )
            )
    return signals
