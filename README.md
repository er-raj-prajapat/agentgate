# agentgate

> **Policy-as-code enforcement for AI coding agents.**

agentgate wraps any CLI-based AI coding agent (Claude Code, aider, Copilot CLI, etc.) and enforces file-level, command-level, and environment-level permission boundaries — **without modifying the agent itself**.

Developers define a declarative `.agentpolicy` file (similar in ergonomics to `.gitignore` or `.eslintrc`) that specifies exactly what an AI agent is allowed to touch. Every agent action is intercepted, evaluated against policy, and written to an append-only audit trail. Violations are blocked in real-time.

---

## Why agentgate?

AI agents are proliferating faster than trust infrastructure. The critical gap:

- **API changelogs lie or lag** — you don't know what the agent is really doing
- **Production incidents come too late** — the damage is done
- **Agents need broad file access** — but you don't want to grant it blindly

agentgate makes implicit trust explicit and auditable. It's the **seatbelt** for AI agents.

---

## Install

```bash
pip install agentgate
```

Or from source:

```bash
git clone https://github.com/er-raj-prajapat/agentgate
cd agentgate
pip install -e ".[dev]"
```

---

## Quick Start

### 1. Create a policy file

```bash
agentgate init --template no-infra-changes
# Creates .agentpolicy in current directory
```

### 2. Run your agent through agentgate

```bash
agentgate run -- claude-code
agentgate run -- aider
agentgate run -- copilot
agentgate run --dashboard -- claude-code   # live TUI dashboard
```

### 3. Audit what happened

```bash
agentgate audit                   # show recent events
agentgate audit --action block    # show only blocked events
agentgate audit --json            # output as JSONL for piping
```

---

## Commands

| Command | Description |
|---------|-------------|
| `agentgate run -- <agent>` | Wrap agent with policy enforcement |
| `agentgate init` | Create starter `.agentpolicy` from template |
| `agentgate validate` | Validate a policy file |
| `agentgate check <path\|cmd>` | Test whether a path or command would be allowed |
| `agentgate audit` | Query the audit log |
| `agentgate templates` | List available built-in templates |

### `run` options

```
--policy / -p      Path to .agentpolicy (default: .agentpolicy)
--dashboard / -d   Show live Rich TUI dashboard
--dry-run          Log only — never block or revert
--no-intercept     Disable shell command interceptor (filesystem watch only)
```

---

## Policy File Format

The `.agentpolicy` file is plain YAML, designed to be **version-controlled alongside your code**.

```yaml
version: "1"
name: "my-project"

# Inherit from a built-in base policy
extends: "no-infra-changes"

default_mode: block    # block | warn | dry-run

files:
  write:
    allow:
      - "src/**"
      - "tests/**"
      - "*.md"
    deny:
      - ".env*"
      - "*.pem"
      - "infrastructure/**"
  delete:
    allow:
      - "src/**"
  mode: block

commands:
  allow:
    - "git *"
    - "npm *"
    - "pytest *"
  deny:
    - "rm -rf *"
    - "terraform *"
    - "docker *"
  mode: block

# Env vars stripped BEFORE the agent starts (credentials never reach agent)
env:
  expose:
    - "PATH"
    - "HOME"
    - "NODE_ENV"
  deny:
    - "AWS_*"
    - "*SECRET*"
    - "*TOKEN*"

network:
  allow:
    - "registry.npmjs.org"
  deny:
    - "**"
  mode: warn   # logged but not blocked (requires network proxy for enforcement)

audit:
  path: ".agentgate/audit.jsonl"
  retention_days: 30
```

### Policy modes

| Mode | Behaviour |
|------|-----------|
| `block` | Deny and revert — hard stop with explanation |
| `warn` | Log violation but allow the action through |
| `dry-run` | Log only — no blocking or reverting |

### Extends / composability

Policies support single inheritance via `extends`:

```yaml
# team.agentpolicy (org-wide defaults)
name: "team-base"
...

# .agentpolicy (per-project override)
extends: "team.agentpolicy"
files:
  write:
    allow:
      - "src/**"
      # + inherits team-base allow/deny
```

---

## Built-in Templates

| Template | Use case |
|----------|---------|
| `frontend-only` | Agent restricted to UI/frontend files |
| `no-infra-changes` | Block all infra/cloud/deployment modifications |
| `read-only-exploration` | Agent can read but not write anything |

```bash
agentgate init --template frontend-only
agentgate templates   # list all
```

---

## How It Works

```
.agentpolicy
     │
     ▼
agentgate run -- claude-code
  │
  ├─ Filter env vars (strip secrets before agent starts)
  │
  ├─ Shell command interceptor
  │   └─ Prepend ~/.agentgate/interceptors/ to PATH
  │       └─ Wrapper scripts for: rm, git, curl, docker, terraform, ...
  │           └─ Each wrapper calls `agentgate _intercept <cmd>` before exec
  │
  ├─ Filesystem watcher (watchdog inotify/FSEvents)
  │   └─ Monitors working directory recursively
  │       └─ On write/delete: check policy → block (revert) | warn | dry-run
  │
  └─ Audit log → .agentgate/audit.jsonl + .agentgate/agentgate.db
```

### Enforcement depth

| Layer | Mechanism | Coverage |
|-------|-----------|---------|
| Filesystem | watchdog + revert-on-violation | All file writes/deletes |
| Commands | PATH wrapper scripts | Common sensitive commands |
| Env vars | Filtered before subprocess start | Complete |
| Network | Logged (warn mode) | Hostnames only (proxy needed for hard block) |

> **Note on filesystem blocking**: watchdog is post-hoc — the write occurs before the watcher fires. agentgate reverts the file to its pre-session content immediately after detection. This is effective against AI agents (which operate at human-like speed) but not against racing adversarial processes. For stronger guarantees, a FUSE filesystem overlay or seccomp-bpf (Linux) is planned for v2.

---

## Audit Log

Every intercepted action is written to an append-only JSONL file and SQLite database:

```jsonl
{"ts":"2025-04-08T12:00:00Z","session":"a3f9b1","type":"file_write","subject":"infrastructure/main.tf","action":"block","rule":"file.write.deny:infrastructure/**","reason":"'infrastructure/main.tf' matches deny pattern 'infrastructure/**'"}
{"ts":"2025-04-08T12:00:01Z","session":"a3f9b1","type":"command","subject":"npm install lodash","action":"allow","rule":"cmd.allow:npm *","reason":"Command matches allow 'npm *'"}
```

```bash
# Query
agentgate audit --action block --limit 20
agentgate audit --kind command --json | jq .

# Raw JSONL
cat .agentgate/audit.jsonl
```

---

## CI / CD Integration

```yaml
# .github/workflows/ai-agent.yml
- name: Run AI agent with policy enforcement
  run: |
    pip install agentgate
    agentgate run -- aider --model gpt-4o
  env:
    # Only expose non-sensitive vars — agentgate strips the rest
    OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}
```

---

## Roadmap

- [x] File-system enforcement (watchdog + revert)
- [x] Command allowlist/denylist (PATH interceptor)
- [x] Environment variable filtering
- [x] Append-only JSONL + SQLite audit log
- [x] Rich TUI live dashboard
- [x] Built-in policy templates
- [ ] GitHub Action: validate agent-generated PRs against policy
- [ ] seccomp-bpf / ptrace enforcement (Linux — V2)
- [ ] FUSE filesystem overlay (cross-platform — V2)
- [ ] Shared policy registry (like ESLint shared configs)
- [ ] Anomaly detection layer

---

## License

MIT
