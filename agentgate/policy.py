"""Policy model, parser, and evaluation engine."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import yaml


# ─── Enums ────────────────────────────────────────────────────────────────────


class PolicyMode(str, Enum):
    BLOCK = "block"
    WARN = "warn"
    DRY_RUN = "dry-run"


class PolicyAction(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    WARN = "warn"
    DRY_RUN = "dry_run"


# ─── Data classes ─────────────────────────────────────────────────────────────


@dataclass
class PolicyDecision:
    action: PolicyAction
    rule_matched: str
    reason: str


@dataclass
class FilePolicy:
    read: List[str] = field(default_factory=lambda: ["**"])
    write_allow: List[str] = field(default_factory=list)
    write_deny: List[str] = field(default_factory=list)
    delete_allow: List[str] = field(default_factory=list)
    delete_deny: List[str] = field(default_factory=lambda: ["**"])
    mode: PolicyMode = PolicyMode.BLOCK


@dataclass
class CommandPolicy:
    allow: List[str] = field(default_factory=list)
    deny: List[str] = field(default_factory=list)
    mode: PolicyMode = PolicyMode.BLOCK


@dataclass
class EnvPolicy:
    expose: List[str] = field(default_factory=list)
    deny: List[str] = field(default_factory=list)
    mode: PolicyMode = PolicyMode.BLOCK


@dataclass
class NetworkPolicy:
    allow: List[str] = field(default_factory=list)
    deny: List[str] = field(default_factory=list)
    mode: PolicyMode = PolicyMode.WARN


@dataclass
class AuditPolicy:
    path: str = ".agentgate/audit.jsonl"
    db_path: str = ".agentgate/agentgate.db"
    retention_days: int = 30


@dataclass
class Policy:
    version: str = "1"
    name: str = "default"
    description: str = ""
    extends: Optional[str] = None
    default_mode: PolicyMode = PolicyMode.BLOCK
    files: FilePolicy = field(default_factory=FilePolicy)
    commands: CommandPolicy = field(default_factory=CommandPolicy)
    env: EnvPolicy = field(default_factory=EnvPolicy)
    network: NetworkPolicy = field(default_factory=NetworkPolicy)
    audit: AuditPolicy = field(default_factory=AuditPolicy)


# ─── Built-in policy templates ────────────────────────────────────────────────


BUILTIN_TEMPLATES: Dict[str, dict] = {
    "frontend-only": {
        "version": "1",
        "name": "frontend-only",
        "description": "Safe policy for frontend-only AI agent work",
        "default_mode": "block",
        "files": {
            "write": {
                "allow": [
                    "src/**", "public/**", "assets/**",
                    "*.md", "*.json", "*.css", "*.html", "*.ts", "*.tsx",
                    "*.js", "*.jsx", "*.scss", "*.svg",
                ],
                "deny": [
                    ".env*", "*.pem", "*.key", "infrastructure/**",
                    ".github/**", "Dockerfile*",
                ],
            },
            "delete": {"allow": ["src/**", "public/**", "assets/**"]},
        },
        "commands": {
            "allow": [
                "npm *", "yarn *", "pnpm *", "npx *",
                "git status", "git diff *", "git add *", "git commit *",
                "git log *", "git show *",
                "ls *", "cat *", "echo *",
            ],
            "deny": ["rm -rf *", "sudo *", "curl *", "wget *", "ssh *", "scp *"],
            "mode": "block",
        },
        "env": {
            "expose": ["PATH", "HOME", "USER", "NODE_ENV", "npm_*", "SHELL", "TERM"],
            "deny": ["AWS_*", "AZURE_*", "GCP_*", "*SECRET*", "*TOKEN*", "*KEY*", "*PASSWORD*"],
        },
        "network": {
            "allow": ["registry.npmjs.org", "yarnpkg.com", "cdn.jsdelivr.net"],
            "deny": ["**"],
            "mode": "warn",
        },
    },
    "no-infra-changes": {
        "version": "1",
        "name": "no-infra-changes",
        "description": "Block all infrastructure, cloud, and deployment file modifications",
        "default_mode": "block",
        "files": {
            "write": {
                "allow": ["src/**", "tests/**", "docs/**", "*.md", "*.txt"],
                "deny": [
                    "infrastructure/**", "terraform/**", "k8s/**", "helm/**",
                    ".github/**", "Dockerfile*", "docker-compose*",
                    ".env*", "*.pem", "*.key",
                ],
            },
            "delete": {"allow": ["src/**", "tests/**"]},
        },
        "commands": {
            "allow": [
                "git *", "npm *", "yarn *", "pip *", "python3 *", "python *",
                "pytest *", "jest *", "make test", "make lint",
            ],
            "deny": [
                "terraform *", "kubectl *", "docker *", "docker-compose *",
                "aws *", "gcloud *", "az *", "helm *",
                "ansible *", "pulumi *", "cdk *",
            ],
        },
        "env": {
            "deny": [
                "AWS_*", "AZURE_*", "GCP_*", "TERRAFORM_*",
                "KUBECONFIG", "*SECRET*", "*CREDENTIAL*",
            ],
        },
        "network": {"allow": [], "deny": ["**"], "mode": "warn"},
    },
    "read-only-exploration": {
        "version": "1",
        "name": "read-only-exploration",
        "description": "Read-only — agent can explore but cannot modify anything",
        "default_mode": "block",
        "files": {
            "write": {"allow": [], "deny": ["**"]},
            "delete": {"allow": [], "deny": ["**"]},
        },
        "commands": {
            "allow": [
                "git status", "git log *", "git diff *", "git show *", "git branch *",
                "ls *", "cat *", "grep *", "find *", "wc *", "head *", "tail *",
                "echo *",
            ],
            "deny": ["*"],
            "mode": "block",
        },
        "env": {
            "expose": ["PATH", "HOME", "USER", "SHELL", "TERM"],
            "deny": ["*"],
        },
        "network": {"allow": [], "deny": ["**"], "mode": "block"},
    },
}


# ─── Loaders ──────────────────────────────────────────────────────────────────


def load_policy(path: Path) -> Policy:
    """Load and parse a .agentpolicy file, resolving extends chains."""
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return _parse(data, path.parent)


def policy_from_template(name: str) -> Policy:
    if name not in BUILTIN_TEMPLATES:
        raise ValueError(f"Unknown template '{name}'. Available: {list(BUILTIN_TEMPLATES)}")
    return _parse(BUILTIN_TEMPLATES[name], Path.cwd())


def _parse(data: dict, base_dir: Path) -> Policy:
    p = Policy()
    p.version = str(data.get("version", "1"))
    p.name = data.get("name", "default")
    p.description = data.get("description", "")
    p.extends = data.get("extends")
    p.default_mode = PolicyMode(data.get("default_mode", "block"))

    # Resolve base policy
    base: Optional[Policy] = None
    if p.extends:
        if p.extends in BUILTIN_TEMPLATES:
            base = _parse(BUILTIN_TEMPLATES[p.extends], base_dir)
        else:
            ext = base_dir / p.extends
            if ext.exists():
                base = load_policy(ext)

    if base:
        p.files = base.files
        p.commands = base.commands
        p.env = base.env
        p.network = base.network
        p.audit = base.audit

    if "files" in data:
        fd = data["files"]
        wr = fd.get("write", {})
        dl = fd.get("delete", {})
        p.files = FilePolicy(
            read=fd.get("read", p.files.read),
            write_allow=wr.get("allow", p.files.write_allow),
            write_deny=wr.get("deny", p.files.write_deny),
            delete_allow=dl.get("allow", p.files.delete_allow),
            delete_deny=dl.get("deny", p.files.delete_deny),
            mode=PolicyMode(fd.get("mode", p.files.mode.value)),
        )

    if "commands" in data:
        cd = data["commands"]
        p.commands = CommandPolicy(
            allow=cd.get("allow", p.commands.allow),
            deny=cd.get("deny", p.commands.deny),
            mode=PolicyMode(cd.get("mode", p.commands.mode.value)),
        )

    if "env" in data:
        ed = data["env"]
        p.env = EnvPolicy(
            expose=ed.get("expose", p.env.expose),
            deny=ed.get("deny", p.env.deny),
            mode=PolicyMode(ed.get("mode", p.env.mode.value)),
        )

    if "network" in data:
        nd = data["network"]
        p.network = NetworkPolicy(
            allow=nd.get("allow", p.network.allow),
            deny=nd.get("deny", p.network.deny),
            mode=PolicyMode(nd.get("mode", p.network.mode.value)),
        )

    if "audit" in data:
        ad = data["audit"]
        p.audit = AuditPolicy(
            path=ad.get("path", p.audit.path),
            db_path=ad.get("db_path", p.audit.db_path),
            retention_days=ad.get("retention_days", p.audit.retention_days),
        )

    return p


# ─── Glob matching ────────────────────────────────────────────────────────────


def _glob(pattern: str, value: str) -> bool:
    """Match a glob pattern including ** double-star against value."""
    if fnmatch.fnmatch(value, pattern):
        return True
    if "**" in pattern:
        regex = re.escape(pattern).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        return bool(re.fullmatch(regex, value))
    return False


# ─── Policy engine ────────────────────────────────────────────────────────────


class PolicyEngine:
    """Evaluates arbitrary agent actions against a loaded policy."""

    def __init__(self, policy: Policy, cwd: Path):
        self.policy = policy
        self.cwd = cwd.resolve()

    # ── Internal helpers ──────────────────────────────────────────────────────

    def _rel(self, path: Path) -> str:
        try:
            return str(path.resolve().relative_to(self.cwd))
        except ValueError:
            return str(path)

    def _decide(self, mode: PolicyMode, rule: str, reason: str) -> PolicyDecision:
        action = {
            PolicyMode.BLOCK: PolicyAction.BLOCK,
            PolicyMode.WARN: PolicyAction.WARN,
            PolicyMode.DRY_RUN: PolicyAction.DRY_RUN,
        }[mode]
        return PolicyDecision(action=action, rule_matched=rule, reason=reason)

    # ── Public checks ─────────────────────────────────────────────────────────

    def check_file_write(self, path: Path) -> PolicyDecision:
        rel = self._rel(path)
        for pat in self.policy.files.write_deny:
            if _glob(pat, rel):
                return self._decide(
                    self.policy.files.mode,
                    f"file.write.deny:{pat}",
                    f"'{rel}' matches deny pattern '{pat}'",
                )
        for pat in self.policy.files.write_allow:
            if _glob(pat, rel):
                return PolicyDecision(
                    PolicyAction.ALLOW, f"file.write.allow:{pat}", f"'{rel}' allowed by '{pat}'"
                )
        return self._decide(
            self.policy.files.mode,
            "file.write.default-deny",
            f"'{rel}' not matched by any write-allow pattern",
        )

    def check_file_delete(self, path: Path) -> PolicyDecision:
        rel = self._rel(path)
        for pat in self.policy.files.delete_deny:
            if _glob(pat, rel):
                return self._decide(
                    self.policy.files.mode,
                    f"file.delete.deny:{pat}",
                    f"'{rel}' matches delete-deny '{pat}'",
                )
        for pat in self.policy.files.delete_allow:
            if _glob(pat, rel):
                return PolicyDecision(
                    PolicyAction.ALLOW,
                    f"file.delete.allow:{pat}",
                    f"'{rel}' allowed by '{pat}'",
                )
        return self._decide(
            self.policy.files.mode,
            "file.delete.default-deny",
            f"'{rel}' not matched by any delete-allow pattern",
        )

    def check_command(self, cmd: str) -> PolicyDecision:
        cmd = cmd.strip()
        for pat in self.policy.commands.deny:
            if _glob(pat, cmd) or fnmatch.fnmatch(cmd, pat):
                return self._decide(
                    self.policy.commands.mode, f"cmd.deny:{pat}", f"Command matches deny '{pat}'"
                )
        for pat in self.policy.commands.allow:
            if _glob(pat, cmd) or fnmatch.fnmatch(cmd, pat):
                return PolicyDecision(
                    PolicyAction.ALLOW, f"cmd.allow:{pat}", f"Command matches allow '{pat}'"
                )
        return self._decide(
            self.policy.commands.mode, "cmd.default-deny", "Command not in allowlist"
        )

    def filter_env(self, env: Dict[str, str]) -> Tuple[Dict[str, str], List[str]]:
        """Return (filtered_env, list_of_denied_var_names)."""
        result: Dict[str, str] = {}
        denied: List[str] = []

        for key, val in env.items():
            if any(fnmatch.fnmatch(key, p) for p in self.policy.env.deny):
                denied.append(key)
                continue

            if self.policy.env.expose:
                if any(fnmatch.fnmatch(key, p) for p in self.policy.env.expose):
                    result[key] = val
                else:
                    denied.append(key)
            else:
                result[key] = val

        return result, denied
