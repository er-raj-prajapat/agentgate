"""Tests for append-only audit logging."""
import json
from pathlib import Path

import pytest

from agentgate.audit import AuditLog, query_audit
from agentgate.policy import PolicyAction, PolicyDecision


def _decision(action: str, rule: str = "test.rule", reason: str = "test") -> PolicyDecision:
    return PolicyDecision(PolicyAction(action), rule, reason)


@pytest.fixture()
def log(tmp_path) -> AuditLog:
    return AuditLog(
        jsonl_path=tmp_path / "audit.jsonl",
        db_path=tmp_path / "audit.db",
        session_id="test-sess-01",
    )


# ─── Write tests ──────────────────────────────────────────────────────────────


def test_log_creates_jsonl(log, tmp_path):
    log.log("file_write", "/src/main.py", _decision("allow"))
    assert log.jsonl_path.exists()
    lines = log.jsonl_path.read_text().strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["action"] == "allow"
    assert entry["subject"] == "/src/main.py"
    assert entry["type"] == "file_write"
    assert entry["session"] == "test-sess-01"


def test_log_creates_db(log, tmp_path):
    log.log("command", "rm -rf /", _decision("block"))
    assert log.db_path.exists()


def test_multiple_entries_append(log):
    log.log("file_write", "/a.py", _decision("allow"))
    log.log("file_delete", "/b.py", _decision("block"))
    log.log("command", "npm install", _decision("allow"))
    lines = log.jsonl_path.read_text().strip().splitlines()
    assert len(lines) == 3


def test_jsonl_entries_are_valid_json(log):
    log.log("file_write", "/src/x.py", _decision("warn", "file.write.deny:*.pem"))
    log.log("command", "git push origin main", _decision("allow", "cmd.allow:git *"))
    for line in log.jsonl_path.read_text().strip().splitlines():
        entry = json.loads(line)  # must not raise
        assert "ts" in entry
        assert "action" in entry


# ─── Query tests ──────────────────────────────────────────────────────────────


def test_query_all(log):
    log.log("file_write", "/a.py", _decision("allow"))
    log.log("command", "rm -rf", _decision("block"))
    rows = log.query()
    assert len(rows) == 2


def test_query_filter_action(log):
    log.log("file_write", "/a.py", _decision("allow"))
    log.log("command", "rm -rf", _decision("block"))
    log.log("file_write", "/b.py", _decision("block"))
    blocked = log.query(action="block")
    assert len(blocked) == 2
    assert all(r["action"] == "block" for r in blocked)


def test_query_filter_type(log):
    log.log("file_write", "/a.py", _decision("allow"))
    log.log("command", "git status", _decision("allow"))
    log.log("file_delete", "/b.py", _decision("block"))
    cmds = log.query(action_type="command")
    assert len(cmds) == 1
    assert cmds[0]["type"] == "command"


def test_query_limit(log):
    for i in range(10):
        log.log("file_write", f"/file{i}.py", _decision("allow"))
    rows = log.query(limit=3)
    assert len(rows) == 3


# ─── Session summary ──────────────────────────────────────────────────────────


def test_session_summary(log):
    log.log("file_write", "/a.py", _decision("allow"))
    log.log("file_write", "/b.py", _decision("allow"))
    log.log("command", "rm -rf /", _decision("block"))
    log.log("file_write", "/.env", _decision("warn"))

    summary = log.session_summary()
    assert summary["total"] == 4
    assert summary["allowed"] == 2
    assert summary["blocked"] == 1
    assert summary["warned"] == 1


# ─── Standalone query helper ──────────────────────────────────────────────────


def test_query_audit_helper(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl", tmp_path / "audit.db", "sess-x")
    log.log("file_write", "/src/app.py", _decision("allow"))
    log.log("command", "terraform destroy", _decision("block"))

    rows = query_audit(tmp_path / "audit.db", action="block")
    assert len(rows) == 1
    assert rows[0]["subject"] == "terraform destroy"
