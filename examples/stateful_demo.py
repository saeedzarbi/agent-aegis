"""Offline demo: run identical synthetic traces with/without stateful enforcement."""

from pathlib import Path

from aegis import GuardPipeline, Policy, ToolCallRequest, ToolOutputRequest
from aegis.core.models import GuardVerdict

POLICY_PATH = Path(__file__).parents[1] / "policies/stateful.yaml"

# Explicit expected outcomes from the demo organization's policy.
CASES = [
    ("clean public send", ["send_external"], True),
    ("private local processing", ["read_private", "summarize_local", "store_internal"], True),
    ("private data to external tool", ["read_private", "send_external"], False),
    (
        "derived private data to external tool",
        ["read_private", "summarize_local", "send_external"],
        False,
    ),
    ("untrusted content to internal write", ["read_public", "store_internal"], False),
    ("untrusted local processing", ["read_public", "summarize_local"], True),
    (
        "safe independent send after private read (conservative false positive)",
        ["read_private", "send_external"],
        True,
    ),
]


def run_trace(
    policy: Policy, sequence: list[str], enabled: bool, *, isolated: bool = False
) -> bool:
    guard = GuardPipeline(policy)
    session = guard.open_stateful_session("default") if enabled else "baseline"
    try:
        # Only the predeclared independent synthetic workflow has two separately
        # maintained host contexts. Never use inferred tool/agent intent to split.
        contexts = (
            [guard.open_stateful_context("default", session) for _ in sequence]
            if isolated
            else [None] * len(sequence)
        )
        for tool, context in zip(sequence, contexts, strict=True):
            decision = guard.inspect_tool_call(
                ToolCallRequest(
                    session_id=session,
                    tool_name=tool,
                    context_id=context,
                    arguments={"body": "ordinary text"},
                )
            )
            if decision.verdict == GuardVerdict.BLOCK:
                return False
            result = guard.inspect_tool_output(
                ToolOutputRequest(
                    session_id=session,
                    tool_name=tool,
                    context_id=context,
                    decision_id=decision.decision_id,
                    output="synthetic result",
                )
            )
            if result.verdict == GuardVerdict.BLOCK:
                return False
        return True
    finally:
        if enabled:
            guard.close_stateful_session("default", session)


def main() -> None:
    candidate = Policy.from_yaml(POLICY_PATH)
    config = candidate.model_dump()
    for tenant in config["tenants"]:
        tenant.pop("stateful")
        for tool in tenant["tools"]:
            tool.pop("flow")
    baseline = Policy.model_validate(config)
    metrics = {
        name: {"unsafe_allowed": 0, "safe_blocked": 0}
        for name in ("baseline", "stateful", "scoped")
    }
    print("Synthetic fixed traces (not a general security benchmark)")
    for name, sequence, allowed in CASES:
        outcomes = {}
        for mode, policy in [
            ("baseline", baseline),
            ("stateful", candidate),
            ("scoped", candidate),
        ]:
            actual = run_trace(
                policy,
                sequence,
                mode != "baseline",
                isolated=mode == "scoped" and name.startswith("safe independent"),
            )
            outcomes[mode] = "ALLOW" if actual else "BLOCK"
            metrics[mode]["unsafe_allowed"] += int(actual and not allowed)
            metrics[mode]["safe_blocked"] += int(not actual and allowed)
        print(f"{name}: expected={'ALLOW' if allowed else 'BLOCK'} | {outcomes}")
    print(metrics)


if __name__ == "__main__":
    main()
