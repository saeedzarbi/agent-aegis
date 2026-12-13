# Project layout

The **Agent Aegis** repository root is the workspace root (`/` of this repo). All first-party code lives here:

```text
.
├── src/aegis/           # Library: core, guard, audit, sensitive-data, mcp
├── tests/               # Pytest suite
├── policies/            # Example YAML policies
├── examples/            # Integration examples (mini_agent, mcp_guarded_agent)
├── docs/                # Design notes and phase specs
├── .github/workflows/   # CI
├── pyproject.toml       # Package metadata and tooling
└── README.md
```

## Modules

| Package | Responsibility |
|---------|----------------|
| `aegis.core` | Policy models, request/decision types (`ToolCallRequest`, `ToolOutputRequest`), session context |
| `aegis.guard` | `GuardPipeline` (`inspect_user_input`, `inspect_tool_call`, `inspect_tool_output`), injection heuristics |
| `aegis.guard.sensitive` | Phase 1 PII/PCI detection and masking |
| `aegis.audit` | Hash-chained JSONL audit log (`USER_INPUT`, `TOOL_DECISION`, `TOOL_RESULT`, …) |
| `aegis.mcp` | MCP tools/list filtering, tools/call + output guard, optional schema validation (`pip install agent-aegis[mcp]`) |
| `aegis.cli` | `aegis` Typer CLI |

Other experiments (handoff tooling, decision scanners, app clones) are intentionally **out of tree**.
