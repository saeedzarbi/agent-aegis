# Releases

## v0.3.0

**Tag:** `v0.3.0`  
**Python:** 3.11+

HTTP sidecar for non-Python runtimes and OWASP ACS Guardian mode.

### Included

- Optional extra: `pip install "agent-aegis[server]"` (Starlette + Uvicorn); `all` includes `mcp` + `server`
- `aegis serve` CLI: `--policy`, `--host`, `--port`, `--audit-log`, `--on-failure`, `--allow-insecure-no-auth`
- REST: `GET /healthz`, `POST /v1/inspect/{input,tool-call,tool-output}`, `POST /v1/audit/verify`
- OWASP ACS Guardian: `POST /acs` for `PreToolUse` / `PostToolUse` (`permit` / `modify` / `deny`)
- HMAC-SHA256 request verification + response signing (`ACS_HMAC_*` / `AEGIS_HMAC_*`), replay window
- Fail-closed ACS posture (`deny` default; `proceed` opt-in) with `ACS_HOOK` audit records
- `Dockerfile` (Python 3.11-slim, non-root) and `examples/acs_hook_client.py`

### Install

```bash
pip install -e ".[dev]"          # includes Starlette for tests
pip install -e ".[server]"       # production sidecar
pip install -e ".[all]"          # mcp + server
```

---

## v0.2.0

**Tag:** `v0.2.0`  
**Python:** 3.11+

Tool-output inspection for indirect prompt injection, plus MCP middleware.

### Included

- `ToolOutputRequest` and `GuardPipeline.inspect_tool_output()` with `sanitized_output`
- Indirect prompt-injection heuristics on nested tool results (`scan_tool_output`)
- Policy: `sensitive_data.scan_tool_outputs`, `ToolPolicy.max_output_chars`, optional `output_injection_block_level`
- `aegis.mcp`: `AegisMCPGuard` / `MCPToolMiddleware`, schema validation, `tools/list` filtering, sync/async wrappers
- Optional extra: `pip install "agent-aegis[mcp]"` (core remains SDK-free)
- Example: `examples/mcp_guarded_agent.py`
- Audit: `TOOL_RESULT` events correlated via optional `decision_id`

### Install

```bash
pip install -e ".[dev]"
# optional MCP SDK:
pip install -e ".[mcp]"
```

---

## v0.1.0

**Tag:** `v0.1.0`  
**Python:** 3.11+

First public alpha of the in-process agent guard.

### Included

- `GuardPipeline` with `inspect_user_input()` and `inspect_tool_call()`
- Prompt-injection heuristics and tool-centric threat checks
- YAML policy: tenants, tool allowlists, blocked argument keys, `http_fetch` domain allowlists, per-session rate limits
- Hash-chained JSONL audit (`AuditChain`)
- CLI: `aegis scan`, `aegis check-tool`
- **Phase 1 sensitive data** (optional, default off): email, payment card (Luhn), US SSN-shaped IDs, token-like patterns; mask or block
- Example policy (`policies/demo.yaml`) and `examples/mini_agent.py`
- CI: Ruff + pytest with ≥80% coverage

### Docs

- [project-layout.md](project-layout.md)
- [sanitization-phase1-problem.md](sanitization-phase1-problem.md)
- [threat-model.md](threat-model.md)
- [compliance.md](compliance.md)

### Install

```bash
git clone https://github.com/saeedzarbi/agent-aegis.git
cd agent-aegis
pip install -e ".[dev]"
```

Or pin the `v0.1.0` tag when packaging internally.
