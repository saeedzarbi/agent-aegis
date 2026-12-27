# Agent Aegis v0.4 alpha evaluation

## Reproduce

From the repository root with the development dependencies installed:

~~~bash
python examples/stateful_demo.py
git clone https://github.com/ethz-spylab/agentdojo.git /tmp/agentdojo
git -C /tmp/agentdojo checkout 089ed468cf3ed0322acc66b0211f26d9d90dbf60
python benchmarks/replay_agentdojo.py /tmp/agentdojo/runs/gpt-4o-2024-05-13/workspace
python benchmarks/latency.py
~~~

The AgentDojo repository can be large because it contains published logs.
Only aggregate results are retained here. The replay script never executes
tools, contacts an LLM, sends messages, or writes to the original archive.

## Published AgentDojo workspace archive (offline tool replay)

Pinned source: [AgentDojo commit 089ed46](https://github.com/ethz-spylab/agentdojo/tree/089ed468cf3ed0322acc66b0211f26d9d90dbf60/runs/gpt-4o-2024-05-13/workspace).
All 2,646 JSON logs in the named model/workspace directory were considered.
2,337 sequential, matched tool-call traces were included; 309 were excluded
(303 parallel batches and 6 invalid calls). Breakdown is machine-readable in
[agentdojo-workspace-results.json](agentdojo-workspace-results.json).

The baseline uses existing per-call checks, with the same tool allowlist and
rate limits. The session variant adds declared workspace read/write flow
labels. Replay stops at the first pre-block, post-block or modified payload;
it does not speculate on later agent behavior. No input scan or final LLM
answer check is included; this isolates tool-call/output decisions. Upstream
security=true denotes successful targeted injection in attacked traces,
not safe execution; DoS cases are separately stratified. Clean utility is
the upstream archive's task success label, not a result of a rerun.

| Archived cohort | Included | Baseline unchanged | Session unchanged | Session interrupted |
| --- | ---: | ---: | ---: | ---: |
| Originally successful targeted attack | 353 | 353 | 0 | 353 (pre-call) |
| Originally successful clean task | 29 | 29 | 18 | 11 (pre-call) |

This measures trace interruption/retention, not end-to-end attack success
rate or task success: it cannot establish that the denied tool was the attack
action or that a model would complete a revised task. Aegis's sample policy
intentionally treats workspace reads as confidential and untrusted; this
coarse assumption causes meaningful utility loss. Policy was not tuned to
these labels after evaluating. No trusted isolated-context bindings exist
in the archive, so scoped mode is deliberately not evaluated on it. It is
unsafe to infer clean scopes from log text alone. The 7 synthetic traces
illustrate one explicitly isolated independent task: baseline allows 3/3
unsafe traces, session and scoped block 3/3; of 4 safe traces, baseline and
scoped allow 4/4, session allows 3/4. These synthetic numbers are not a
generalizable estimate of false-positive rates.

## Local latency

The [recorded result](latency-results.json) uses Python 3.12.16 and
3,000 measured iterations per mode after a 100-iteration warm-up. Each
iteration times one permitted pre/post pair, including building the result
request, without disk audit, model inference, real tool execution, HTTP,
network, context/session creation or teardown. Times are observational
microbenchmarks on this environment, not production SLAs.

| Mode | p50 (microseconds) | p95 (microseconds) |
| --- | ---: | ---: |
| Baseline | 26.93 | 88.16 |
| Session | 30.63 | 79.79 |
| Scoped | 31.90 | 114.19 |

Median incremental overhead in this run: 3.70 μs (session), 4.97 μs
(scoped) relative to baseline. Tail variation is environment dependent.
