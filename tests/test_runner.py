"""Tests for the process runner / AgentSession."""
import os
from pathlib import Path

import pytest

from agentgate.policy import _parse, PolicyMode
from agentgate.runner import AgentSession


def _make_policy(tmp_path, write_allow=None, write_deny=None,
                 cmd_allow=None, cmd_deny=None, mode="block"):
    data = {
        "name": "test",
        "default_mode": mode,
        "files": {
            "write": {
                "allow": write_allow or ["**"],
                "deny": write_deny or [],
            },
            "delete": {"allow": ["**"], "deny": []},
        },
        "commands": {
            "allow": cmd_allow or ["*"],
            "deny": cmd_deny or [],
        },
        "env": {"expose": [], "deny": ["*SECRET*"]},
    }
    policy_file = tmp_path / ".agentpolicy"
    import yaml
    policy_file.write_text(yaml.dump(data))
    return _parse(data, tmp_path), policy_file


def test_session_runs_simple_command(tmp_path):
    """Agent runs a simple echo command successfully."""
    pol, pf = _make_policy(tmp_path)
    events = []

    session = AgentSession(
        policy=pol,
        command=["echo", "hello"],
        policy_path=pf,
        cwd=tmp_path,
        on_event=lambda t, s, d: events.append((t, s, d)),
        use_interceptor=False,
    )
    exit_code = session.run()
    assert exit_code == 0


def test_session_blocks_denied_command(tmp_path):
    """Agent command that is in deny list returns exit code 126."""
    pol, pf = _make_policy(tmp_path, cmd_allow=["echo *"], cmd_deny=["rm *"])
    # Override: deny all except echo
    pol.commands.allow = ["echo *"]
    pol.commands.deny = ["rm *"]

    events = []
    session = AgentSession(
        policy=pol,
        command=["rm", "-rf", "/tmp/test"],
        policy_path=pf,
        cwd=tmp_path,
        on_event=lambda t, s, d: events.append((t, s, d)),
        use_interceptor=False,
    )
    exit_code = session.run()
    assert exit_code == 126


def test_session_filters_env_vars(tmp_path):
    """Denied env vars are stripped before subprocess starts."""
    import subprocess, sys

    pol, pf = _make_policy(tmp_path)
    pol.env.expose = ["PATH", "HOME"]
    pol.env.deny = ["MY_SECRET"]

    os.environ["MY_SECRET"] = "should-not-reach-agent"
    stripped_vars = []

    def on_event(t, s, d):
        if t == "env_filter":
            stripped_vars.append(s)

    session = AgentSession(
        policy=pol,
        command=["true"],
        policy_path=pf,
        cwd=tmp_path,
        on_event=on_event,
        use_interceptor=False,
    )
    session.run()

    assert "MY_SECRET" in stripped_vars
    del os.environ["MY_SECRET"]


def test_session_summary_populated(tmp_path):
    pol, pf = _make_policy(tmp_path)
    session = AgentSession(
        policy=pol,
        command=["echo", "hello"],
        policy_path=pf,
        cwd=tmp_path,
        use_interceptor=False,
    )
    session.run()
    summary = session.summary()
    assert "session" in summary
    assert "total" in summary
    assert summary["command"] == "echo hello"


def test_session_audit_files_created(tmp_path):
    pol, pf = _make_policy(tmp_path)
    session = AgentSession(
        policy=pol,
        command=["echo", "test"],
        policy_path=pf,
        cwd=tmp_path,
        use_interceptor=False,
    )
    session.run()
    assert (tmp_path / ".agentgate").exists()
