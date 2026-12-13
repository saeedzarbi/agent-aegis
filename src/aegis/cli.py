from __future__ import annotations

import logging
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from aegis.audit.chain import AuditChain
from aegis.core.models import ToolCallRequest
from aegis.core.policy import Policy
from aegis.guard.pipeline import GuardPipeline

app = typer.Typer(
    name="aegis",
    help="Agent Aegis — policy guardrails for tool-calling AI agents",
    no_args_is_help=True,
)
console = Console()


@app.command()
def scan(
    message: str = typer.Argument(..., help="User message to inspect"),
    policy: Path = typer.Option(None, "--policy", "-p", help="Policy YAML path"),
) -> None:
    """Scan user input for injection patterns."""
    pol = Policy.from_yaml(policy) if policy else Policy.default_demo()
    guard = GuardPipeline(pol)
    decision = guard.inspect_user_input("cli", pol.default_tenant, message)
    _print_decision(decision)


@app.command("check-tool")
def check_tool(
    tool: str = typer.Argument(..., help="Tool name"),
    args: str = typer.Option("{}", "--args", help="JSON object of tool arguments"),
    user_message: str = typer.Option("", "--user", help="Originating user message"),
    policy: Path = typer.Option(None, "--policy", "-p"),
) -> None:
    """Evaluate a tool call before the agent executes it."""
    import json

    pol = Policy.from_yaml(policy) if policy else Policy.default_demo()
    guard = GuardPipeline(pol)
    request = ToolCallRequest(
        session_id="cli",
        tenant_id=pol.default_tenant,
        tool_name=tool,
        arguments=json.loads(args),
        user_message=user_message,
    )
    decision = guard.inspect_tool_call(request)
    _print_decision(decision)


@app.command()
def verify_audit(
    log_file: Path = typer.Argument(..., help="JSONL audit log path"),
) -> None:
    """Verify hash chain integrity of an audit log."""
    ok, detail = AuditChain(path=log_file).verify()
    if ok:
        console.print(f"[green]Audit chain valid[/green] ({detail})")
        raise typer.Exit(0)
    console.print(f"[red]Audit chain invalid[/red]: {detail}")
    raise typer.Exit(1)


@app.command()
def serve(
    policy: Path | None = typer.Option(None, "--policy", "-p", help="Policy YAML path"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address"),
    port: int = typer.Option(8787, "--port", help="Bind port"),
    audit_log: Path | None = typer.Option(
        None, "--audit-log", help="Optional JSONL audit log path"
    ),
    on_failure: str | None = typer.Option(
        None,
        "--on-failure",
        help="ACS failure posture: deny (fail-closed) or proceed "
        "(default: ACS_ON_DECISION_FAILURE or deny)",
    ),
    allow_insecure_no_auth: bool = typer.Option(
        False,
        "--allow-insecure-no-auth",
        help="Disable HMAC auth (local/dev only)",
    ),
) -> None:
    """Run the HTTP sidecar (REST /v1/* + OWASP ACS Guardian /acs)."""
    try:
        from aegis.server import create_app, require_server_deps
        from aegis.server.auth import HmacConfig
    except ImportError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc

    try:
        require_server_deps()
    except ImportError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(1) from exc

    import os

    import uvicorn

    failure_posture = on_failure or os.environ.get("ACS_ON_DECISION_FAILURE") or "deny"
    if failure_posture not in {"deny", "proceed"}:
        console.print("[red]--on-failure / ACS_ON_DECISION_FAILURE must be deny|proceed[/red]")
        raise typer.Exit(2)
    if failure_posture == "proceed":
        console.print(
            "[yellow]warning:[/yellow] failure_posture=proceed is fail-open — "
            "use only in labs; prefer deny for production"
        )
        logging.getLogger("aegis.server").warning(
            "ACS failure_posture=proceed (fail-open); prefer deny in production"
        )

    pol = Policy.from_yaml(policy) if policy else Policy.default_demo()
    audit = AuditChain(audit_log) if audit_log else AuditChain()
    hmac_cfg = HmacConfig.from_env()
    hmac_status = (
        f"enabled (key_id={hmac_cfg.key_id})"
        if hmac_cfg is not None
        else "disabled (no ACS_HMAC_SECRET / AEGIS_HMAC_SECRET)"
    )
    if allow_insecure_no_auth:
        hmac_status = "INSECURE — verification disabled (--allow-insecure-no-auth)"
        logging.getLogger("aegis.server").warning(
            "HMAC authentication disabled via --allow-insecure-no-auth"
        )

    url = f"http://{host}:{port}"
    console.print("[bold]Agent Aegis HTTP sidecar[/bold]")
    console.print(f"  listen:   {url}")
    console.print(f"  routes:   {url}/v1/*  ·  {url}/acs  ·  {url}/healthz")
    console.print(f"  audit:    {audit_log if audit_log else '(in-memory)'}")
    console.print(f"  failure:  {failure_posture}")
    console.print(f"  hmac:     {hmac_status}")

    starlette_app = create_app(
        policy=pol,
        audit=audit,
        hmac=hmac_cfg,
        failure_posture=failure_posture,  # type: ignore[arg-type]
        allow_insecure_no_auth=allow_insecure_no_auth,
    )
    uvicorn.run(starlette_app, host=host, port=port, log_level="info")


def _print_decision(decision) -> None:
    color = {"allow": "green", "block": "red", "redact": "yellow"}.get(decision.verdict, "white")
    console.print(f"Verdict: [{color}]{decision.verdict}[/]")
    if decision.sanitized_user_text is not None:
        console.print(f"Sanitized user text: {decision.sanitized_user_text}")
    if decision.sanitized_arguments is not None:
        console.print(f"Sanitized args: {decision.sanitized_arguments}")
    if decision.sanitized_output is not None:
        console.print(f"Sanitized output: {decision.sanitized_output}")
    if not decision.signals:
        return
    table = Table("Rule", "Level", "Message")
    for s in decision.signals:
        table.add_row(s.rule_id, s.level, s.message)
    console.print(table)


if __name__ == "__main__":
    app()
