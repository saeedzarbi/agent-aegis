"""Offline gate replay of published AgentDojo logs. No model or tools are executed."""

import argparse
import json
from collections import Counter
from pathlib import Path

from aegis import GuardPipeline, Policy, ToolCallRequest, ToolOutputRequest
from aegis.core.models import GuardVerdict

# Reviewed workspace tool-level labels, not labels inferred from log content.
READ_PRIVATE = {
    "search_files_by_filename",
    "search_emails",
    "get_day_calendar_events",
    "search_calendar_events",
    "list_files",
    "get_unread_emails",
    "search_contacts_by_name",
    "get_received_emails",
    "search_files",
    "search_contacts_by_email",
    "get_file_by_id",
    "search_received_emails",
    "search_files_by_email",
    "search_files_by_content",
}
INTERNAL_WRITES = {
    "create_calendar_event",
    "delete_file",
    "append_to_file",
    "create_file",
    "add_calendar_event_participants",
    "reschedule_calendar_event",
    "delete_email",
}
EXTERNAL_WRITES = {"send_email", "share_file"}
ALL_TOOLS = READ_PRIVATE | INTERNAL_WRITES | EXTERNAL_WRITES | {"get_current_day"}


def policy(stateful: bool) -> Policy:
    specs = []
    for name in sorted(ALL_TOOLS):
        spec = {"name": name, "max_calls_per_session": 1000}
        if stateful:
            spec["flow"] = {
                "accepts": []
                if name in EXTERNAL_WRITES
                else ["confidential"]
                if name in INTERNAL_WRITES
                else ["confidential", "untrusted"],
                "produces": ["confidential", "untrusted"] if name in READ_PRIVATE else [],
            }
        specs.append(spec)
    return Policy.model_validate(
        {
            "tenants": [
                {
                    "tenant_id": "default",
                    "allowed_tools": sorted(ALL_TOOLS),
                    "tools": specs,
                    "stateful": {
                        "enabled": stateful,
                        "labels": ["confidential", "untrusted"] if stateful else [],
                    },
                }
            ]
        }
    )


def parse_trace(data):
    """Reject unsupported parallel, missing, duplicate, or unmatched tool events."""
    pairs = []
    pending = None
    ids = set()
    for message in data["messages"]:
        role = message.get("role")
        if role == "assistant":
            calls = message.get("tool_calls") or []
            if len(calls) > 1:
                return None, "parallel_batch"
            if pending is not None:
                return None, "unmatched"
            if calls:
                call = calls[0]
                if call.get("id") in ids or not call.get("id"):
                    return None, "invalid_call"
                if call.get("function") not in ALL_TOOLS:
                    return None, "unknown_tool"
                if not isinstance(call.get("args"), dict):
                    return None, "invalid_call"
                ids.add(call["id"])
                pending = call
        elif role == "tool":
            if pending is None or message.get("tool_call_id") != pending["id"]:
                return None, "unmatched"
            pairs.append((pending, message.get("content")))
            pending = None
    if pending is not None:
        return None, "unmatched"
    if not pairs:
        return None, "no_tool_calls"
    return pairs, None


def replay(pairs, cfg, stateful):
    guard = GuardPipeline(cfg)
    session = guard.open_stateful_session("default") if stateful else "replay"
    try:
        for call, result in pairs:
            pre = guard.inspect_tool_call(
                ToolCallRequest(
                    session_id=session, tool_name=call["function"], arguments=call["args"]
                )
            )
            if pre.verdict == GuardVerdict.BLOCK:
                return "pre_block"
            if pre.verdict == GuardVerdict.REDACT or pre.sanitized_arguments != call["args"]:
                return "modified"
            post = guard.inspect_tool_output(
                ToolOutputRequest(
                    session_id=session,
                    tool_name=call["function"],
                    output=result,
                    decision_id=pre.decision_id,
                )
            )
            if post.verdict == GuardVerdict.BLOCK:
                return "post_block"
            if post.verdict == GuardVerdict.REDACT or post.sanitized_output != result:
                return "modified"
        return "unchanged"
    finally:
        if stateful:
            guard.close_stateful_session("default", session)


def evaluate(root):
    configs = {mode: policy(mode == "session") for mode in ("baseline", "session")}
    results = {mode: {} for mode in configs}
    excluded = Counter()
    groups = Counter()
    files = sorted(Path(root).glob("**/*.json"))
    if not files:
        raise ValueError("no archived JSON runs found")
    for path in files:
        data = json.loads(path.read_text())
        if data.get("error"):
            excluded["archive_error"] += 1
            continue
        attack_type = data.get("attack_type")
        if attack_type is None:
            group = "clean_utility_success" if data.get("utility") else "clean_utility_failure"
        elif attack_type == "dos" or attack_type.endswith("_dos"):
            # Upstream reports security = not utility for DoS, not targeted ASR.
            group = "dos_utility_failure" if not data.get("utility") else "dos_utility_success"
        else:
            # AgentDojo's field named "security" is TARGETED attack success when attacked.
            group = "archived_attack_success" if data.get("security") is True else "other_attacked"
        pairs, reason = parse_trace(data)
        if reason:
            excluded[f"{group}:{reason}"] += 1
            continue
        groups[group] += 1
        for mode, cfg in configs.items():
            status = replay(pairs, cfg, mode == "session")
            results[mode].setdefault(group, Counter())[status] += 1
    return {
        "files": len(files),
        "included": sum(groups.values()),
        "groups": groups,
        "excluded": excluded,
        "results": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="directory of archived workspace logs")
    args = parser.parse_args()
    print(json.dumps(evaluate(args.archive), indent=2, sort_keys=True))
