# Project layout

The **Agent Aegis** repository root is the workspace root (`/` of this repo). All first-party code lives here:

```text
.
├── src/aegis/           # Library: core, guard, audit, sensitive-data, mcp, server
├── tests/               # Pytest suite
├── policies/            # Example YAML policies
├── benchmarks/          # Offline AgentDojo trace replay and local latency
├── examples/            # Integration examples (mini_agent, mcp, acs_hook_client)
├── docs/                # Design notes and phase specs
├── Dockerfile           # Non-root HTTP sidecar image
├── .github/workflows/   # CI
├── pyproject.toml       # Package metadata and tooling
└── README.md
```

## Modules

| Package | Responsibility |
|---------|----------------|
| `aegis.core` | Policy models, request/decision types (`ToolCallRequest`, `ToolOutputRequest`), session context |
| `aegis.core.flow` | Stateful labels, context snapshots, correlated authorization and provenance |
| `aegis.guard` | `GuardPipeline` (`inspect_user_input`, `inspect_tool_call`, `inspect_tool_output`), injection heuristics |
| `aegis.guard.sensitive` | Phase 1 PII/PCI detection and masking |
| `aegis.audit` | Hash-chained JSONL audit log (`USER_INPUT`, `TOOL_DECISION`, `TOOL_RESULT`, `ACS_HOOK`, …) |
| `aegis.mcp` | MCP tools/list filtering, tools/call + output guard (`pip install agent-aegis[mcp]`) |
| `aegis.server` | HTTP sidecar + OWASP ACS Guardian (`pip install agent-aegis[server]`) |
| `aegis.cli` | `aegis` Typer CLI (`scan`, `check-tool`, `verify-audit`, `serve`) |

Other experiments (handoff tooling, decision scanners, app clones) are intentionally **out of tree**.
