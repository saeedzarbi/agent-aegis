"""Measure local pre+post inspection latency, excluding tools, LLM and I/O."""

import json
import platform
import statistics
import time

from replay_agentdojo import policy

from aegis import GuardPipeline, ToolCallRequest, ToolOutputRequest


def measure(mode, n=3000):
    stateful = mode != "baseline"
    # Same policy and same permitted benign call/output for all modes.
    cfg = policy(stateful)
    guard = GuardPipeline(cfg)
    samples = []
    for repeat in range(n + 100):
        sid = guard.open_stateful_session("default") if stateful else str(repeat)
        ctx = guard.open_stateful_context("default", sid) if mode == "scoped" else None
        call = ToolCallRequest(session_id=sid, tool_name="get_current_day", context_id=ctx)
        start = time.perf_counter_ns()
        pre = guard.inspect_tool_call(call)
        post = guard.inspect_tool_output(
            ToolOutputRequest(
                session_id=sid,
                tool_name=call.tool_name,
                context_id=ctx,
                decision_id=pre.decision_id,
                output="2026-12-27",
            )
        )
        duration = (time.perf_counter_ns() - start) / 1000
        assert pre.allowed and post.allowed
        if repeat >= 100:
            samples.append(duration)
        if stateful:
            guard.close_stateful_session("default", sid)
        else:
            guard.sessions.clear_session("default", sid)
    return {
        "n": n,
        "median_us": round(statistics.median(samples), 2),
        "p95_us": round(sorted(samples)[int(n * 0.95) - 1], 2),
    }


if __name__ == "__main__":
    print(
        json.dumps(
            {
                "python": platform.python_version(),
                "results": {m: measure(m) for m in ("baseline", "session", "scoped")},
            },
            indent=2,
        )
    )
