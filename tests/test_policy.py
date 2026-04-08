"""Tests for policy parsing and evaluation engine."""
import textwrap
from pathlib import Path

import pytest
import yaml

from agentgate.policy import (
    BUILTIN_TEMPLATES,
    PolicyAction,
    PolicyEngine,
    PolicyMode,
    _glob,
    load_policy,
    policy_from_template,
)


# ─── Glob matching ────────────────────────────────────────────────────────────


@pytest.mark.parametrize("pattern,value,expected", [
    ("**", "src/foo/bar.py", True),
    ("src/**", "src/foo/bar.py", True),
    ("src/**", "tests/foo.py", False),
    ("*.md", "README.md", True),
    ("*.md", "src/README.md", True),   # fnmatch: * matches / so *.md matches nested paths
    (".env*", ".env.local", True),
    ("**/*.pem", "certs/server.pem", True),
    ("terraform/**", "terraform/main.tf", True),
    ("terraform/**", "src/terraform/main.tf", False),
])
def test_glob(pattern, value, expected):
    assert _glob(pattern, value) == expected


# ─── Policy loading ───────────────────────────────────────────────────────────


def test_load_minimal_policy(tmp_path):
    content = textwrap.dedent("""
        version: "1"
        name: test-policy
        default_mode: warn
        files:
          write:
            allow: ["src/**"]
            deny: [".env*"]
    """)
    p = tmp_path / ".agentpolicy"
    p.write_text(content)
    pol = load_policy(p)
    assert pol.name == "test-policy"
    assert pol.default_mode == PolicyMode.WARN
    assert "src/**" in pol.files.write_allow
    assert ".env*" in pol.files.write_deny


def test_load_with_extends(tmp_path):
    p = tmp_path / ".agentpolicy"
    p.write_text("version: '1'\nname: my-policy\nextends: frontend-only\n")
    pol = load_policy(p)
    # Should inherit frontend-only write patterns
    assert any("src/**" in pat for pat in pol.files.write_allow)


def test_builtin_templates():
    for name in BUILTIN_TEMPLATES:
        pol = policy_from_template(name)
        assert pol.name == name


def test_unknown_template():
    with pytest.raises(ValueError, match="Unknown template"):
        policy_from_template("nonexistent-template")


# ─── File write checks ────────────────────────────────────────────────────────


def _engine(policy_dict: dict, cwd: Path) -> PolicyEngine:
    from agentgate.policy import _parse
    pol = _parse(policy_dict, cwd)
    return PolicyEngine(pol, cwd)


def test_file_write_allowed(tmp_path):
    eng = _engine({
        "files": {"write": {"allow": ["src/**"], "deny": [".env*"]}}
    }, tmp_path)
    decision = eng.check_file_write(tmp_path / "src" / "main.py")
    assert decision.action == PolicyAction.ALLOW


def test_file_write_denied_by_pattern(tmp_path):
    eng = _engine({
        "files": {"write": {"allow": ["src/**"], "deny": [".env*"]}},
    }, tmp_path)
    decision = eng.check_file_write(tmp_path / ".env.local")
    assert decision.action == PolicyAction.BLOCK


def test_file_write_default_deny(tmp_path):
    eng = _engine({
        "files": {"write": {"allow": ["src/**"]}},
    }, tmp_path)
    decision = eng.check_file_write(tmp_path / "infrastructure" / "main.tf")
    assert decision.action == PolicyAction.BLOCK


def test_file_write_warn_mode(tmp_path):
    eng = _engine({
        "files": {"write": {"allow": ["src/**"]}, "mode": "warn"},
    }, tmp_path)
    decision = eng.check_file_write(tmp_path / "Dockerfile")
    assert decision.action == PolicyAction.WARN


# ─── File delete checks ───────────────────────────────────────────────────────


def test_file_delete_default_deny(tmp_path):
    eng = _engine({
        "files": {"delete": {"allow": ["src/**"]}},
    }, tmp_path)
    decision = eng.check_file_delete(tmp_path / "important.txt")
    assert decision.action == PolicyAction.BLOCK


def test_file_delete_allowed(tmp_path):
    eng = _engine({
        "files": {"delete": {"allow": ["src/**"], "deny": []}},
    }, tmp_path)
    decision = eng.check_file_delete(tmp_path / "src" / "old.py")
    assert decision.action == PolicyAction.ALLOW


# ─── Command checks ───────────────────────────────────────────────────────────


def test_command_allowed(tmp_path):
    eng = _engine({
        "commands": {"allow": ["npm *", "git *"], "deny": ["rm -rf *"]},
    }, tmp_path)
    decision = eng.check_command("npm install lodash")
    assert decision.action == PolicyAction.ALLOW


def test_command_denied(tmp_path):
    eng = _engine({
        "commands": {"allow": ["npm *"], "deny": ["rm -rf *"]},
    }, tmp_path)
    decision = eng.check_command("rm -rf /important")
    assert decision.action == PolicyAction.BLOCK


def test_command_default_deny(tmp_path):
    eng = _engine({
        "commands": {"allow": ["npm *"]},
    }, tmp_path)
    decision = eng.check_command("terraform apply")
    assert decision.action == PolicyAction.BLOCK


# ─── Env filtering ────────────────────────────────────────────────────────────


def test_env_filter_explicit_expose(tmp_path):
    eng = _engine({
        "env": {"expose": ["PATH", "HOME", "NODE_ENV"], "deny": ["AWS_*"]},
    }, tmp_path)
    env = {"PATH": "/usr/bin", "HOME": "/root", "NODE_ENV": "dev",
           "AWS_SECRET": "s3cr3t", "RANDOM_VAR": "x"}
    filtered, denied = eng.filter_env(env)
    assert "PATH" in filtered
    assert "HOME" in filtered
    assert "NODE_ENV" in filtered
    assert "AWS_SECRET" not in filtered
    assert "RANDOM_VAR" not in filtered
    assert "AWS_SECRET" in denied
    assert "RANDOM_VAR" in denied


def test_env_filter_deny_only(tmp_path):
    eng = _engine({
        "env": {"deny": ["*SECRET*", "*TOKEN*"]},
    }, tmp_path)
    env = {"PATH": "/usr/bin", "MY_SECRET": "x", "GITHUB_TOKEN": "y", "FOO": "bar"}
    filtered, denied = eng.filter_env(env)
    assert "PATH" in filtered
    assert "FOO" in filtered
    assert "MY_SECRET" not in filtered
    assert "GITHUB_TOKEN" not in filtered
    assert set(denied) == {"MY_SECRET", "GITHUB_TOKEN"}


# ─── Built-in template sanity ─────────────────────────────────────────────────


def test_frontend_only_blocks_terraform(tmp_path):
    pol = policy_from_template("frontend-only")
    eng = PolicyEngine(pol, tmp_path)
    d = eng.check_command("terraform apply")
    assert d.action == PolicyAction.BLOCK


def test_read_only_blocks_all_writes(tmp_path):
    pol = policy_from_template("read-only-exploration")
    eng = PolicyEngine(pol, tmp_path)
    d = eng.check_file_write(tmp_path / "src" / "main.py")
    assert d.action == PolicyAction.BLOCK


def test_no_infra_blocks_docker(tmp_path):
    pol = policy_from_template("no-infra-changes")
    eng = PolicyEngine(pol, tmp_path)
    d = eng.check_command("docker build .")
    assert d.action == PolicyAction.BLOCK
