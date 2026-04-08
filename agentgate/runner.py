"""Process runner — wraps any CLI agent with agentgate enforcement."""
from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .audit import AuditLog
from .interceptor import Interceptor
from .policy import Policy, PolicyAction, PolicyDecision, PolicyEngine
from .watcher import Watcher


# ─── Session ──────────────────────────────────────────────────────────────────


class AgentSession:
    """Represents a single run of an agent under agentgate supervision."""

    def __init__(
        self,
        policy: Policy,
        command: List[str],
        policy_path: Path,
        cwd: Optional[Path] = None,
        on_event: Optional[Callable[[str, str, PolicyDecision], None]] = None,
        use_interceptor: bool = True,
    ):
        self.policy = policy
        self.command = command
        self.policy_path = policy_path.resolve()
        self.cwd = (cwd or Path.cwd()).resolve()
        self.on_event = on_event
        self.use_interceptor = use_interceptor
        self.session_id = str(uuid.uuid4())[:8]

        # Set up paths
        audit_dir = self.cwd / ".agentgate"
        audit_dir.mkdir(parents=True, exist_ok=True)
        jsonl_path = self.cwd / policy.audit.path
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        db_path = self.cwd / policy.audit.db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)

        self.audit = AuditLog(jsonl_path, db_path, self.session_id)
        self.engine = PolicyEngine(policy, self.cwd)

        self._process: Optional[subprocess.Popen] = None
        self._snap_dir = Path(tempfile.mkdtemp(prefix="agentgate-snap-"))
        self._watcher: Optional[Watcher] = None
        self._interceptor: Optional[Interceptor] = None
        self._start_time: float = 0.0
        self._end_time: float = 0.0

    # ── Run ───────────────────────────────────────────────────────────────────

    def run(self) -> int:
        """Start the agent, enforce policy, return exit code."""
        # 1. Build environment
        filtered_env, denied_vars = self.engine.filter_env(dict(os.environ))
        for var in denied_vars:
            self.audit.log(
                "env_filter",
                var,
                PolicyDecision(PolicyAction.BLOCK, "env.deny", f"Env var '{var}' stripped"),
            )
            if self.on_event:
                self.on_event(
                    "env_filter",
                    var,
                    PolicyDecision(PolicyAction.BLOCK, "env.deny", f"Env var '{var}' stripped"),
                )

        # 2. Validate the agent command itself
        cmd_str = " ".join(self.command)
        cmd_decision = self.engine.check_command(cmd_str)
        self.audit.log("command", cmd_str, cmd_decision)
        if cmd_decision.action == PolicyAction.BLOCK:
            if self.on_event:
                self.on_event("command", cmd_str, cmd_decision)
            return 126  # "command invoked cannot execute"

        # 3. Set up interceptor (PATH manipulation)
        if self.use_interceptor:
            self._interceptor = Interceptor(
                self.policy_path, self.audit.db_path, self.session_id
            )
            _, env_overrides = self._interceptor.setup()
            filtered_env.update(env_overrides)

        # 4. Start filesystem watcher
        self._watcher = Watcher(
            watch_dir=self.cwd,
            engine=self.engine,
            audit=self.audit,
            snap_dir=self._snap_dir,
            on_violation=self._violation_callback,
        )
        self._watcher.start()

        # 5. Launch agent subprocess
        self._start_time = time.monotonic()
        self._process = subprocess.Popen(
            self.command,
            env=filtered_env,
            cwd=str(self.cwd),
        )

        exit_code = self._process.wait()
        self._end_time = time.monotonic()

        # 6. Teardown
        self._watcher.stop()
        if self._interceptor:
            self._interceptor.teardown()
        import shutil
        shutil.rmtree(self._snap_dir, ignore_errors=True)

        return exit_code

    def _violation_callback(
        self, action_type: str, path: Path, decision: PolicyDecision
    ) -> None:
        if self.on_event:
            self.on_event(action_type, str(path), decision)

    def kill(self) -> None:
        if self._process and self._process.returncode is None:
            self._process.send_signal(signal.SIGTERM)

    @property
    def elapsed_seconds(self) -> float:
        if self._start_time and self._end_time:
            return self._end_time - self._start_time
        return 0.0

    def summary(self) -> Dict:
        stats = self.audit.session_summary(self.session_id)
        stats["elapsed_s"] = round(self.elapsed_seconds, 2)
        stats["command"] = " ".join(self.command)
        stats["policy"] = self.policy.name
        return stats
