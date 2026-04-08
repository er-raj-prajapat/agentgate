"""Rich TUI live dashboard for real-time agent monitoring."""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from datetime import datetime
from typing import Deque, Dict, Optional, Tuple

from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from .policy import PolicyAction, PolicyDecision

_ACTION_COLOR = {
    "allow": "green",
    "block": "red",
    "warn": "yellow",
    "dry_run": "blue",
}

_ACTION_ICON = {
    "allow": "✓",
    "block": "✗",
    "warn": "⚠",
    "dry_run": "○",
}


# ─── Dashboard state ──────────────────────────────────────────────────────────


class DashboardState:
    def __init__(self, policy_name: str, session_id: str, command: str):
        self.policy_name = policy_name
        self.session_id = session_id
        self.command = command
        self.start_time = time.monotonic()
        self.events: Deque[Tuple[str, str, str, str]] = deque(maxlen=30)
        # (ts, type, subject_truncated, action)
        self.counts: Counter = Counter()
        self._lock = threading.Lock()

    def add_event(
        self, action_type: str, subject: str, decision: PolicyDecision
    ) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        subject_short = subject[-45:] if len(subject) > 45 else subject
        with self._lock:
            self.events.append((ts, action_type, subject_short, decision.action.value))
            self.counts[decision.action.value] += 1

    @property
    def elapsed(self) -> str:
        secs = int(time.monotonic() - self.start_time)
        return f"{secs // 60:02d}:{secs % 60:02d}"


# ─── Layout renderers ─────────────────────────────────────────────────────────


def _header(state: DashboardState) -> Panel:
    title = Text()
    title.append("agentgate", style="bold cyan")
    title.append("  |  ", style="dim")
    title.append(state.policy_name, style="bold white")
    title.append("  |  session: ", style="dim")
    title.append(state.session_id, style="yellow")
    title.append("  |  ", style="dim")
    title.append(state.elapsed, style="green")
    return Panel(title, box=box.HORIZONTALS, padding=(0, 1))


def _activity_table(state: DashboardState) -> Panel:
    table = Table(
        show_header=True,
        header_style="bold dim",
        box=box.SIMPLE,
        expand=True,
        show_edge=False,
    )
    table.add_column("Time", width=10)
    table.add_column("Type", width=14)
    table.add_column("Subject")
    table.add_column("Action", width=8)

    with state._lock:
        events = list(reversed(state.events))

    for ts, evt_type, subject, action in events:
        color = _ACTION_COLOR.get(action, "white")
        icon = _ACTION_ICON.get(action, "?")
        table.add_row(
            f"[dim]{ts}[/dim]",
            f"[dim]{evt_type}[/dim]",
            subject,
            f"[{color}]{icon} {action}[/{color}]",
        )

    return Panel(table, title="[bold]Live Activity[/bold]", border_style="dim", box=box.ROUNDED)


def _stats_panel(state: DashboardState) -> Panel:
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Label", style="dim")
    table.add_column("Count", style="bold", justify="right")

    with state._lock:
        counts = dict(state.counts)

    total = sum(counts.values())
    rows = [
        ("TOTAL", str(total), "white"),
        ("allowed", str(counts.get("allow", 0)), "green"),
        ("blocked", str(counts.get("block", 0)), "red"),
        ("warned", str(counts.get("warn", 0)), "yellow"),
        ("dry_run", str(counts.get("dry_run", 0)), "blue"),
    ]
    for label, val, color in rows:
        table.add_row(f"[dim]{label}[/dim]", f"[{color}]{val}[/{color}]")

    return Panel(table, title="[bold]Stats[/bold]", border_style="dim", box=box.ROUNDED)


def _make_layout(state: DashboardState) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(_header(state), name="header", size=3),
        Layout(name="body"),
    )
    layout["body"].split_row(
        Layout(_activity_table(state), name="activity", ratio=3),
        Layout(_stats_panel(state), name="stats", ratio=1),
    )
    return layout


# ─── Dashboard ────────────────────────────────────────────────────────────────


class Dashboard:
    """Live TUI dashboard shown during an agent session."""

    def __init__(self, policy_name: str, session_id: str, command: str):
        self.state = DashboardState(policy_name, session_id, command)
        self._console = Console()
        self._live: Optional[Live] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False

    def start(self) -> None:
        self._running = True
        self._live = Live(
            _make_layout(self.state),
            console=self._console,
            refresh_per_second=4,
            screen=True,
        )
        self._live.__enter__()
        self._thread = threading.Thread(target=self._refresh_loop, daemon=True)
        self._thread.start()

    def _refresh_loop(self) -> None:
        while self._running:
            if self._live:
                self._live.update(_make_layout(self.state))
            time.sleep(0.25)

    def record(self, action_type: str, subject: str, decision: PolicyDecision) -> None:
        self.state.add_event(action_type, subject, decision)

    def stop(self) -> None:
        self._running = False
        if self._thread:
            self._thread.join(timeout=1.0)
        if self._live:
            self._live.__exit__(None, None, None)
