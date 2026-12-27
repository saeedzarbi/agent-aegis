# Stateful Agent Security — v0.4 development alpha

## Problem

A per-call allowlist cannot necessarily stop a dangerous composition of
individually authorized operations. An agent may read a confidential record,
derive a summary, and then invoke a permitted external tool. The summary need
not contain any recognizable secret pattern. Similarly, untrusted tool output
may influence a subsequent integrity-sensitive action.

## Security model

This implementation is a conservative **session-level information flow
monitor**, not fine-grained data lineage or a semantic intent classifier.

For a trusted tenant configuration, let L be the set of labels accumulated in
a session and A(t) and P(t) the labels a tool t accepts and may produce.
Before a tool is authorized, existing checks must pass, the tool must have an
explicit flow declaration, no earlier tool may be in flight, and L must be a
subset of A(t). Before returning an authorization, the monitor adds P(t) to L.
Only a matching post-tool result releases the in-flight reservation. Exposure
never decreases during the session, even after redaction, summarization,
errors, or blocked output. Rules are independent of heuristic thresholds.

The trusted host must ensure:

- All tool executions are mediated by one guard, and only the inspected
  sanitized arguments are dispatched, once, to the authorized tool.
- A session ID is created by the guard, bound to exactly one authenticated
  tenant and fresh agent context, and never selected or reset by the model.
- Matching tool output (or a trusted terminal error result) is submitted
  only after execution finishes; only approved output enters the agent context.
- Tool labels are supplied by reviewed policy, not from model-generated
  arguments, MCP descriptions, or tool outputs. Classify every potential
  input and output channel of each tool, including side effects.
- Closing a session destroys its context, outstanding authorizations and
  derived information. Do not copy data into a fresh unlabelled session.
- Do not mutate the policy or share session state across different policies.
  Restarting the process invalidates active session IDs. Use one process,
  not load-balanced multi-worker deployment.
- Keep the sidecar secret in the trusted host; never expose lifecycle endpoints
  or credentials as agent tools. Identity binding is the host's responsibility.

Under these assumptions the monitor can prevent a configured forbidden label
from reaching a mediated tool. This is a declared-capability guarantee, not a
claim that summaries actually contain labels or that all real data leaks are
prevented.

## Policy and SDK integration

Stateful mode is opt-in per tenant. Existing policies without new fields retain
the prior inspection semantics. See [policies/stateful.yaml](../policies/stateful.yaml).

```yaml
stateful:
  enabled: true
  labels: [confidential, untrusted]
allowed_tools: [read_private, summarize_local, send_external]
tools:
  - name: read_private
    flow: {accepts: [confidential], produces: [confidential]}
  - name: summarize_local
    flow: {accepts: [confidential], produces: []}
  - name: send_external
    flow: {accepts: [], produces: []}
```

A stateful tool must explicitly declare both sets. An empty accepts set means
the tool may run only with no accumulated labels. An empty produces set means
the trusted policy asserts it adds no new labels; it never clears existing ones.

```python
from aegis import GuardPipeline, Policy, ToolCallRequest, ToolOutputRequest
from aegis.core.models import GuardVerdict

guard = GuardPipeline(Policy.from_yaml("policies/stateful.yaml"))
session = guard.open_stateful_session("default")
try:
    pre = guard.inspect_tool_call(
        ToolCallRequest(session_id=session, tool_name="read_private")
    )
    if pre.verdict != GuardVerdict.BLOCK:
        # Synthetic example. A real host executes the exact approved call once.
        result = guard.inspect_tool_output(ToolOutputRequest(
            session_id=session, tool_name="read_private",
            decision_id=pre.decision_id, output="synthetic private data",
        ))
        assert result.verdict != GuardVerdict.BLOCK
    egress = guard.inspect_tool_call(
        ToolCallRequest(session_id=session, tool_name="send_external",
                        arguments={"body": "ordinary summary"})
    )
    assert egress.verdict == GuardVerdict.BLOCK
finally:
    guard.close_stateful_session("default", session)
```

For MCP, use the existing explicit AegisMCPGuard middleware with the trusted
session ID. Its explicit synchronous handler path has integration tests.
The generic SDK server wrapper is best-effort and not a proven enforcement
boundary for every MCP SDK/version.

## Sidecar / ACS

Stateful policies require HMAC authentication and deny-on-failure. Start a
fresh session using signed POST /v1/session/open with tenant_id. Use the
returned session_id in REST inspect or ACS PreToolUse/PostToolUse calls.
PostToolUse must include the PreToolUse decision_id. On completion, signed
POST /v1/session/close with tenant_id and session_id retires the session.
The host must discard the context, and check signed responses. Existing HMAC
timestamp validation is not a full nonce-based anti-replay implementation.

Reason codes:

- flow_unknown_session: missing, closed, or invalidated session
- flow_pending_call: prior permit not completed
- flow_unclassified_tool: no flow declaration
- flow_label_denied: accumulated label is not accepted
- flow_unmatched_output: missing, mismatched, or already consumed decision ID

Audit events include labels and the first authorizing decision ID/tool for
each label. No new raw content is stored by the flow tracker.

## Reproducible evaluation

Run `python examples/stateful_demo.py` from the repository root. Seven
handwritten synthetic traces compare the same existing checks with the flow
monitor disabled/enabled. Three disallowed multi-tool traces are accepted by
the baseline and blocked by stateful mode. Of four legitimate traces, three
remain allowed; one independent public send after a confidential read is
intentionally overblocked. This is a demonstration, not a population estimate
or an independent benchmark.

## limitations and next milestone

- Session-level conservative tracking cannot distinguish a derived summary
  from an independent public message in a tainted context.
- Labels depend on correct trusted classification; arbitrary user input,
  direct model egress, memory and inter-agent transfers, unmediated execution,
  tool implementation compromise, and implicit flows outside the declared
  session boundary are not controlled. No general DLP guarantee.
- In-memory sessions have a fixed 1,024-session capacity; no automatic
  eviction. Lost output blocks subsequent calls. The trusted host can
  retire the session and discard its context, but no automatic recovery
  preserving history is provided yet.
- No per-object lineage, trusted declassification, multi-worker state
  or persistence. No externally validated benchmark yet.

Next: evaluate realistic task traces, including clean tasks, quantify the
security/utility trade-off, connect provenance to trusted host-controlled
context boundaries, and add durable state only with safe lifecycle semantics.
