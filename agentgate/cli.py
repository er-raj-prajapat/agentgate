"""agentgate CLI — policy-as-code wrapper for AI coding agents."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import List, Optional

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .audit import AuditLog, query_audit
from .policy import (
    BUILTIN_TEMPLATES,
    Policy,
    PolicyAction,
    PolicyDecision,
    PolicyEngine,
    load_policy,
    policy_from_template,
)
from .runner import AgentSession

app = typer.Typer(
    name="agentgate",
    help="Policy-as-code wrapper for AI coding agents.",
    add_completion=False,
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)

_DEFAULT_POLICY = Path(".agentpolicy")


# ─── Helpers ──────────────────────────────────────────────────────────────────


def _load_policy_or_exit(policy_path: Path) -> Policy:
    if not policy_path.exists():
        err_console.print(
            f"[red]Policy file not found: {policy_path}[/red]\n"
            "Run [bold]agentgate init[/bold] to create one."
        )
        raise typer.Exit(1)
    try:
        return load_policy(policy_path)
    except Exception as exc:
        err_console.print(f"[red]Failed to parse policy: {exc}[/red]")
        raise typer.Exit(1)


def _print_decision(action_type: str, subject: str, decision: PolicyDecision) -> None:
    colors = {"allow": "green", "block": "red", "warn": "yellow", "dry_run": "blue"}
    icons = {"allow": "✓", "block": "✗", "warn": "⚠", "dry_run": "○"}
    color = colors.get(decision.action.value, "white")
    icon = icons.get(decision.action.value, "?")
    console.print(
        f"  [{color}]{icon}[/{color}] [dim]{action_type}[/dim] "
        f"[cyan]{subject}[/cyan] → [{color}]{decision.action.value.upper()}[/{color}] "
        f"[dim]({decision.rule_matched})[/dim]"
    )


# ─── Commands ─────────────────────────────────────────────────────────────────


@app.command()
def run(
    agent_command: List[str] = typer.Argument(..., help="Agent command and args (after --)"),
    policy: Path = typer.Option(_DEFAULT_POLICY, "--policy", "-p", help="Path to .agentpolicy"),
    dashboard: bool = typer.Option(False, "--dashboard", "-d", help="Show live TUI dashboard"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Log only — do not block or revert"),
    no_intercept: bool = typer.Option(False, "--no-intercept", help="Disable shell command interceptor"),
):
    """Wrap an AI agent with policy enforcement.

    Examples:\n
      agentgate run -- claude-code\n
      agentgate run --dashboard -- aider\n
      agentgate run --policy team.agentpolicy -- copilot\n
    """
    pol = _load_policy_or_exit(policy)

    if dry_run:
        from .policy import PolicyMode
        pol.files.mode = PolicyMode.DRY_RUN
        pol.commands.mode = PolicyMode.DRY_RUN
        pol.env.mode = PolicyMode.DRY_RUN
        pol.network.mode = PolicyMode.DRY_RUN

    # ── Dashboard setup ───────────────────────────────────────────────────────
    dash = None
    if dashboard:
        from .dashboard import Dashboard
        dash = Dashboard(pol.name, "session", " ".join(agent_command))
        dash.start()

    def on_event(action_type: str, subject: str, decision: PolicyDecision) -> None:
        if dash:
            dash.record(action_type, subject, decision)
        else:
            _print_decision(action_type, subject, decision)

    # ── Run session ───────────────────────────────────────────────────────────
    console.print(
        f"\n[bold cyan]agentgate[/bold cyan] v{__version__} "
        f"— policy: [bold]{pol.name}[/bold] "
        f"— mode: [yellow]{pol.default_mode.value}[/yellow]\n"
    )

    session = AgentSession(
        policy=pol,
        command=agent_command,
        policy_path=policy,
        on_event=on_event,
        use_interceptor=not no_intercept,
    )

    try:
        exit_code = session.run()
    except KeyboardInterrupt:
        session.kill()
        exit_code = 130
    finally:
        if dash:
            dash.stop()

    # ── Summary ───────────────────────────────────────────────────────────────
    summary = session.summary()
    _print_run_summary(summary)
    raise typer.Exit(exit_code)


@app.command()
def init(
    template: str = typer.Option("no-infra-changes", "--template", "-t",
                                  help=f"Built-in template: {', '.join(BUILTIN_TEMPLATES)}"),
    output: Path = typer.Option(_DEFAULT_POLICY, "--output", "-o", help="Output path"),
    force: bool = typer.Option(False, "--force", "-f", help="Overwrite existing file"),
):
    """Create a starter .agentpolicy file from a built-in template."""
    if output.exists() and not force:
        console.print(f"[yellow]{output} already exists. Use --force to overwrite.[/yellow]")
        raise typer.Exit(1)

    if template not in BUILTIN_TEMPLATES:
        console.print(f"[red]Unknown template '{template}'. Available: {list(BUILTIN_TEMPLATES)}[/red]")
        raise typer.Exit(1)

    import yaml
    data = dict(BUILTIN_TEMPLATES[template])
    data["name"] = output.stem
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("# agentgate policy file\n# https://github.com/er-raj-prajapat/agentgate\n\n" + yaml.dump(data, default_flow_style=False, sort_keys=False))
    console.print(f"[green]Created {output} from template '{template}'[/green]")


@app.command()
def validate(
    policy: Path = typer.Argument(_DEFAULT_POLICY, help="Policy file to validate"),
):
    """Validate a .agentpolicy file for syntax and semantic correctness."""
    if not policy.exists():
        console.print(f"[red]File not found: {policy}[/red]")
        raise typer.Exit(1)
    try:
        pol = load_policy(policy)
        console.print(f"[green]✓ {policy} is valid[/green]")
        console.print(f"  name: [bold]{pol.name}[/bold]")
        console.print(f"  version: {pol.version}")
        console.print(f"  default_mode: {pol.default_mode.value}")
        console.print(f"  write allow patterns: {len(pol.files.write_allow)}")
        console.print(f"  write deny patterns: {len(pol.files.write_deny)}")
        console.print(f"  command allow patterns: {len(pol.commands.allow)}")
        console.print(f"  command deny patterns: {len(pol.commands.deny)}")
    except Exception as exc:
        console.print(f"[red]✗ Validation failed: {exc}[/red]")
        raise typer.Exit(1)


@app.command()
def check(
    subject: str = typer.Argument(..., help="File path or command string to check"),
    kind: str = typer.Option("auto", "--kind", "-k",
                              help="auto | file_write | file_delete | command"),
    policy: Path = typer.Option(_DEFAULT_POLICY, "--policy", "-p"),
):
    """Check whether a file path or command would be allowed by policy."""
    pol = _load_policy_or_exit(policy)
    engine = PolicyEngine(pol, Path.cwd())

    if kind == "auto":
        kind = "command" if not Path(subject).exists() and "/" not in subject else "file_write"

    if kind == "file_write":
        decision = engine.check_file_write(Path(subject))
    elif kind == "file_delete":
        decision = engine.check_file_delete(Path(subject))
    else:
        decision = engine.check_command(subject)

    _print_decision(kind, subject, decision)
    if decision.action == PolicyAction.BLOCK:
        raise typer.Exit(1)


@app.command()
def audit(
    db: Optional[Path] = typer.Option(None, "--db", help="Path to audit DB (default: .agentgate/agentgate.db)"),
    limit: int = typer.Option(50, "--limit", "-n"),
    action: Optional[str] = typer.Option(None, "--action", "-a",
                                          help="Filter: allow | block | warn | dry_run"),
    kind: Optional[str] = typer.Option(None, "--kind", "-k",
                                       help="Filter: file_write | file_delete | command | env_filter"),
    session: Optional[str] = typer.Option(None, "--session", "-s", help="Filter by session ID"),
    jsonl: bool = typer.Option(False, "--json", help="Output as JSONL"),
):
    """Query the append-only audit log."""
    db_path = db or (Path.cwd() / ".agentgate" / "agentgate.db")
    if not db_path.exists():
        console.print("[yellow]No audit database found. Run an agent session first.[/yellow]")
        raise typer.Exit(0)

    rows = query_audit(db_path, action=action, action_type=kind, session=session, limit=limit)

    if jsonl:
        for row in rows:
            typer.echo(json.dumps(row))
        return

    if not rows:
        console.print("[dim]No matching audit entries.[/dim]")
        return

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
    table.add_column("Time", width=22)
    table.add_column("Session", width=9)
    table.add_column("Type", width=14)
    table.add_column("Subject")
    table.add_column("Action", width=10)
    table.add_column("Rule")

    colors = {"allow": "green", "block": "red", "warn": "yellow", "dry_run": "blue"}

    for row in rows:
        color = colors.get(row["action"], "white")
        table.add_row(
            f"[dim]{row['ts'][:19]}[/dim]",
            f"[dim]{row['session'][:8]}[/dim]",
            row["type"],
            row["subject"][-50:],
            f"[{color}]{row['action']}[/{color}]",
            f"[dim]{row.get('rule', '')}[/dim]",
        )

    console.print(table)


@app.command()
def templates():
    """List available built-in policy templates."""
    table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    table.add_column("Name", style="cyan")
    table.add_column("Description")

    for name, data in BUILTIN_TEMPLATES.items():
        table.add_row(name, data.get("description", ""))

    console.print(table)
    console.print("\n[dim]Use with:[/dim] agentgate init --template <name>")


# ─── Internal subcommand (called by interceptor wrapper scripts) ───────────────


@app.command(name="_intercept", hidden=True)
def _intercept(
    cmd: str = typer.Argument(...),
    args: List[str] = typer.Argument(default=None),
):
    """Internal: validate a command invocation from an interceptor wrapper."""
    policy_path = Path(os.environ.get("AGENTGATE_POLICY", ".agentpolicy"))
    audit_db = Path(os.environ.get("AGENTGATE_AUDIT_DB", ".agentgate/agentgate.db"))
    session_id = os.environ.get("AGENTGATE_SESSION", "unknown")

    if not policy_path.exists():
        # No policy → allow through (fail-open for _intercept only)
        raise typer.Exit(0)

    try:
        pol = load_policy(policy_path)
    except Exception:
        raise typer.Exit(0)  # parse error → fail-open

    engine = PolicyEngine(pol, Path.cwd())
    full_cmd = cmd + (" " + " ".join(args) if args else "")
    decision = engine.check_command(full_cmd)

    # Write to audit
    audit_log = AuditLog(
        policy_path.parent / pol.audit.path,
        audit_db,
        session_id,
    )
    audit_log.log("command", full_cmd, decision)

    if decision.action == PolicyAction.BLOCK:
        err_console.print(
            f"[red]agentgate BLOCK[/red]: [bold]{full_cmd}[/bold]\n"
            f"  Rule: {decision.rule_matched}\n"
            f"  Reason: {decision.reason}"
        )
        raise typer.Exit(1)

    if decision.action == PolicyAction.WARN:
        err_console.print(
            f"[yellow]agentgate WARN[/yellow]: {full_cmd}\n"
            f"  Rule: {decision.rule_matched}"
        )

    raise typer.Exit(0)  # 0 = allowed, wrapper will exec real command


# ─── Summary printer ──────────────────────────────────────────────────────────


def _print_run_summary(summary: dict) -> None:
    console.print()
    blocked = summary.get("blocked", 0)
    warned = summary.get("warned", 0)
    allowed = summary.get("allowed", 0)
    total = summary.get("total", 0)
    elapsed = summary.get("elapsed_s", 0)

    if blocked:
        border = "red"
        title = "[bold red]Session complete — violations detected[/bold red]"
    elif warned:
        border = "yellow"
        title = "[bold yellow]Session complete — warnings[/bold yellow]"
    else:
        border = "green"
        title = "[bold green]Session complete — all clear[/bold green]"

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("k", style="dim")
    table.add_column("v", style="bold")
    table.add_row("Policy", summary.get("policy", "-"))
    table.add_row("Session", summary.get("session", "-"))
    table.add_row("Command", summary.get("command", "-"))
    table.add_row("Duration", f"{elapsed}s")
    table.add_row("Total events", str(total))
    table.add_row("[green]Allowed[/green]", str(allowed))
    table.add_row("[red]Blocked[/red]", str(blocked))
    table.add_row("[yellow]Warned[/yellow]", str(warned))

    console.print(Panel(table, title=title, border_style=border))


def main() -> None:
    app()


if __name__ == "__main__":
    main()
