from pathlib import Path

import pytest

from aegis import GuardPipeline, Policy, ToolCallRequest, ToolOutputRequest
from aegis.core.models import GuardVerdict
from aegis.mcp import AegisMCPGuard

POLICY = Path(__file__).parents[1] / "policies/stateful.yaml"


@pytest.fixture
def setup():
    guard = GuardPipeline(Policy.from_yaml(POLICY))
    session = guard.open_stateful_session("default")
    return guard, session


def pre(guard, session, tool, context=None):
    return guard.inspect_tool_call(
        ToolCallRequest(session_id=session, tool_name=tool, context_id=context)
    )


def post(guard, session, tool, decision, context=None):
    return guard.inspect_tool_output(
        ToolOutputRequest(session_id=session, tool_name=tool, context_id=context,
                          decision_id=decision.decision_id, output="synthetic result")
    )


def run(guard, session, tool, context=None):
    decision = pre(guard, session, tool, context)
    assert decision.verdict == GuardVerdict.ALLOW
    assert post(guard, session, tool, decision, context).verdict == GuardVerdict.ALLOW


def block(decision, reason):
    assert decision.verdict == GuardVerdict.BLOCK
    assert reason in {signal.rule_id for signal in decision.signals}


def test_isolated_public_scope_and_derived_snapshots(setup):
    guard, session = setup
    private = guard.open_stateful_context("default", session)
    public = guard.open_stateful_context("default", session)
    run(guard, session, "read_private", private)
    block(pre(guard, session, "send_external", private), "flow_label_denied")
    run(guard, session, "send_external", public)
    block(pre(guard, session, "send_external"), "flow_label_denied")
    with pytest.raises(ValueError, match="before first"):
        guard.open_stateful_context("default", session)
    derived = guard.open_stateful_context("default", session, parents=[private, public])
    run(guard, session, "summarize_local", derived)
    block(pre(guard, session, "send_external", derived), "flow_label_denied")
    root_copy = guard.open_stateful_context("default", session, parents=["default"])
    block(pre(guard, session, "send_external", root_copy), "flow_label_denied")


def test_union_of_confidential_and_untrusted(setup):
    guard, session = setup
    confidential = guard.open_stateful_context("default", session)
    untrusted = guard.open_stateful_context("default", session)
    run(guard, session, "read_private", confidential)
    run(guard, session, "read_public", untrusted)
    derived = guard.open_stateful_context("default", session, parents=[confidential, untrusted])
    run(guard, session, "summarize_local", derived)
    block(pre(guard, session, "store_internal", derived), "flow_label_denied")
    block(pre(guard, session, "send_external", derived), "flow_label_denied")


def test_context_binding_capacity_and_foreign_ids(setup):
    guard, session = setup
    a = guard.open_stateful_context("default", session)
    b = guard.open_stateful_context("default", session)
    permit = pre(guard, session, "read_private", a)
    assert permit.verdict == GuardVerdict.ALLOW
    block(post(guard, session, "read_private", permit, b), "flow_unmatched_output")
    with pytest.raises(ValueError, match="in flight"):
        guard.open_stateful_context("default", session, parents=[a])
    block(pre(guard, session, "send_external", b), "flow_pending_call")
    assert post(guard, session, "read_private", permit, a).verdict == GuardVerdict.ALLOW
    block(pre(guard, session, "send_external", ""), "flow_unknown_context")
    session2 = guard.open_stateful_session("default")
    block(pre(guard, session2, "send_external", a), "flow_unknown_context")
    with pytest.raises(ValueError, match="unknown parent"):
        guard.open_stateful_context("default", session2, parents=[a])
    for _ in range(64):
        guard.open_stateful_context("default", session2)
    with pytest.raises(RuntimeError, match="capacity"):
        guard.open_stateful_context("default", session2)


def test_mcp_scope_is_host_bound(setup):
    guard, session = setup
    private = guard.open_stateful_context("default", session)
    public = guard.open_stateful_context("default", session)
    private_guard = AegisMCPGuard(guard, session_id=session, context_id=private, raise_on_block=False)
    public_guard = AegisMCPGuard(guard, session_id=session, context_id=public)
    private_guard.call_tool(lambda args: "fixture", {"name": "read_private", "arguments": {}})
    result = private_guard.call_tool(
        lambda args: pytest.fail("blocked tool executed"),
        {"name": "send_external", "arguments": {}, "context_id": public},
    )
    assert result["isError"]
    assert public_guard.call_tool(lambda args: "sent", {"name": "send_external", "arguments": {}})


def test_legacy_context_cannot_silently_bypass():
    guard = GuardPipeline(Policy.default_demo())
    block(pre(guard, "legacy", "search_docs", "fake"), "flow_unknown_context")
    with pytest.raises(ValueError):
        guard.open_stateful_context("default", "legacy")
