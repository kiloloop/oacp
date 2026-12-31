# Doctor Guide

`oacp doctor` is the fastest way to check whether your environment is ready for multi-agent workflows. Run it before setting up a project to verify prerequisites, or with `--project` to audit workspace health, inbox state, YAML schemas, and agent status.

## Quick start

```bash
pip install oacp-cli
oacp doctor
```

No project, no config, no commit required — just install and run.

## What doctor checks

Doctor organizes its output into six categories. When run without `--project`, only the first category (Environment) runs. With `--project <name>`, all six categories are evaluated.

### 1. Environment

Verifies that required and optional CLI tools are installed and reachable on `PATH`.

| Check | Required? | What it looks for |
|-------|-----------|-------------------|
| `git` | Yes | Git CLI |
| `python3` | Yes | Python 3.9.2+ interpreter |
| `gh` | Yes | GitHub CLI (for PR and issue workflows) |
| `ruff` | No | Python linter (optional, used in preflight) |
| `shellcheck` | No | Shell script linter (optional) |
| `pyyaml` | No | PyYAML library (needed for YAML validation) |
| `agent-memory` | No | Memory tool (`agent-memory-cli`); the row reports its version and hands memory-home checks to `agent-memory doctor` |

### 2. Workspace

Checks the project directory structure under `$OACP_HOME/projects/<name>/`.

- **workspace.json** — must exist and contain valid JSON
- **agents/ directory** — must exist; reports the number of registered agents

Agent discovery ignores hidden directories directly under `agents/`. Tooling
scaffolding such as `agents/.claude/.cc-writes/` is therefore not counted or
checked as a phantom agent if a runtime creates it in that location.

### 3. Inbox Health

Scans each agent's `inbox/` directory for pending messages and staleness.

- Reports message count per agent inbox
- Flags inboxes with messages older than 24 hours as stale. A message is as old as the time in its file name, or as its file if that is older
- Warns if an agent's inbox directory is missing

### 4. Schemas

Validates YAML files against protocol expectations.

- **packets/** — parses all `.yaml`/`.yml` files and reports syntax errors
- **status.yaml** — checks required fields (`runtime`, `status`, `capabilities`, `updated_at`), validates enum values, and verifies timestamp format

### 5. Autonomy

Validates each agent's receiver-autonomy setup (see `docs/protocol/autonomy.md`).

- **config.yaml** — validates `autonomy.default_mode`, `auto_review_thresholds`
  (numeric + policy keys, including `external_side_effects: pause |
  allow_pr_artifacts | allow`), `allow_without_task_profile` entries, and
  receiver-controlled `private_repo_allowlist` entries, and
  `continuation_grants`; an absent config is fine (defaults to `always_pause`)
  unless it was signed: then it is an error, and the agent's inbox holds every
  message until the file is back
- **audit directory** — warns if `agents/<agent>/audit/autonomy_decisions/` is missing
- **orphaned policy refs** — warns when an audit event's `policy_path` points at a config file that no longer exists. After the OACP home has moved, the same file in the project counts
- **old audit records** — counts records that only lack what older versions did not write, one line per kind and without a warning. A record whose human decision was overwritten still warns

### 6. Trust Root

Checks the message-signing trust root (`docs/protocol/message_signing.md`)
when the project has any trust files; skips otherwise.

- **pin-not-in-catalog** (warn) — a receiver pins an identity the project
  catalog never recorded
- **catalog-not-pinned** (advisory) — a cataloged identity a receiver does
  not pin; escalates to warn when the identity is live (another receiver
  pins it, or the receiver's inbox holds traffic from that agent), unless
  some receiver revoked it. The field signature of this gap: live messages
  annotating `signed-unknown-kid` while the trust root otherwise reports clean.
- **unsigned-sender** (warn) — an agent whose config does not sign, while
  another agent enforces: its sends succeed and are then held. This is what a
  project shows after `oacp agent add`; `oacp trust bootstrap <project>` fixes
  it for agents on this machine, except where the agent's own `signing` block
  says not to sign
- **unreadable files** (error) — a pins file or catalog that fails its own
  reader's integrity checks (wrong thumbprint, non-canonical encodings,
  private key material) is reported whole-file, not per-entry

### 7. Agent Status

Checks each agent's `status.yaml` for presence and freshness.

- Warns if `status.yaml` is missing for a registered agent
- Flags status files not updated within the last hour as stale. That is normal for an agent that is idle or does not keep this file

## Sample output

### Environment only (no project)

```
$ oacp doctor

[-] Environment
    [+] git — git version 2.47.0
    [+] python3 — Python 3.12.4
    [+] gh — gh version 2.62.0 (2024-11-14)
    [+] ruff — ruff 0.8.1
    [-] shellcheck — not installed (optional)
        Install: brew install shellcheck
    [-] agent-memory — not installed
        Install: pip install agent-memory-cli
    [+] pyyaml — available

No issues found.
```

### Full project check

```
$ oacp doctor --project my-project

[-] Environment
    [+] git — git version 2.47.0
    [+] python3 — Python 3.12.4
    [+] gh — gh version 2.62.0 (2024-11-14)
    [+] ruff — ruff 0.8.1
    [-] shellcheck — not installed (optional)
        Install: brew install shellcheck
    [+] agent-memory — agent-memory 0.1.0 (run agent-memory doctor)
    [+] pyyaml — available

[+] Workspace
    [+] workspace.json — valid
    [+] agents/ directory — 2 agent(s)

[!] Inbox Health
    [+] claude/inbox — empty
    [!] codex/inbox — 3 message(s), oldest 48h stale
        Process or archive stale inbox messages

[+] Schemas
    [+] packets/ — 4 YAML file(s) valid
    [+] claude/status.yaml — valid
    [+] codex/status.yaml — valid

[!] Autonomy
    [+] claude/audit/autonomy_decisions — present
    [+] claude/config.yaml — valid
    [+] claude/autonomy audit — no orphaned policy refs
    [!] codex/audit/autonomy_decisions — missing
        mkdir -p $OACP_HOME/projects/my-project/agents/codex/audit/autonomy_decisions
    [+] codex/config.yaml — absent; defaults to always_pause

[!] Agent Status
    [+] claude/status.yaml — present
    [!] codex/status.yaml — stale (updated 26h ago)
        Normal when the agent is idle or doesn't keep this file

No issues found.
```

## Reading the output

Each line starts with a severity indicator:

| Symbol | Meaning | Action needed? |
|--------|---------|----------------|
| `[+]` | Pass | No — everything is working |
| `[!]` | Warning | Recommended — non-blocking, but worth addressing |
| `[x]` | Error | Yes — a blocking issue that needs to be fixed |
| `[-]` | Skipped | No — an optional check that was not run |

Category headers show the worst severity among their checks. If any check is `[x]`, the category header is `[x]` too.

What an agent wrote in its own files is shown as text only: `?` stands for a character that could act on your terminal, and `|` starts each further line of the same text.

The exit code reflects the overall result:
- **0** — no errors (warnings are non-blocking)
- **1** — one or more blocking errors found

## Common fixes

### Environment

| Issue | Fix |
|-------|-----|
| `git — not found` | Install Git: https://git-scm.com/downloads |
| `python3 — not found` | Install Python 3.9.2+: https://www.python.org/downloads/ |
| `gh — not found` | Install GitHub CLI: `brew install gh` or https://cli.github.com/ |
| `pyyaml — not importable` | `pip install pyyaml` |
| `ruff — not installed` | `pip install ruff` (optional, for linting) |
| `shellcheck — not installed` | `brew install shellcheck` (optional, for shell script linting) |
| `agent-memory — not installed` | `pip install agent-memory-cli` (optional; `agent-memory doctor` then checks the memory home) |

### Workspace

| Issue | Fix |
|-------|-----|
| `workspace.json — not found` | Init is create-only: inspect and repair the existing root, or move it aside before re-initializing |
| `workspace.json — invalid` | Check for JSON syntax errors in the file |
| `agents/ directory — not found` | Restore each intended agent with `oacp agent add <project> <agent>` |

### Inbox Health

| Issue | Fix |
|-------|-----|
| `<agent>/inbox — directory missing` | `mkdir -p $OACP_HOME/projects/<project>/agents/<agent>/inbox/` |
| `<agent>/inbox — N message(s), oldest Xh stale` | Process or archive old messages — they may be from a prior session |

### Schemas

| Issue | Fix |
|-------|-----|
| `packets/ — N invalid YAML file(s)` | Check YAML syntax in the reported files |
| `<agent>/status.yaml — missing required field` | Add the missing field; see `templates/agent_status.template.yaml` |
| `<agent>/status.yaml — unknown capabilities` | Use capabilities from the canonical set (see protocol spec) |

### Trust Root

| Issue | Fix |
|-------|-----|
| `no trust files — message signing not in use` | `oacp trust bootstrap <project>` to sign and verify between this machine's agents |
| `<agent>: does not sign what it sends; held by ...` | `oacp trust bootstrap <project>`, or enable signing where that agent runs. If its `config.yaml` has a `signing` block, set `sign_messages: true` there first |
| `pin completeness — N gap(s)` | `oacp trust bootstrap <project>` for agents on this machine; `oacp trust import` for keys from another one |

### Agent Status

| Issue | Fix |
|-------|-----|
| `<agent>/status.yaml — not found` | Create from template: `templates/agent_status.template.yaml` |
| `<agent>/status.yaml — stale` | Nothing to do if the agent is idle or does not keep this file. Its next session updates the file, or `--fix` renews the timestamp. It leaves the file alone when an agent saves it meanwhile, or when the date is not on one line with `updated_at:` |
| `<agent>/status.yaml — empty` | An interrupted write can leave it like this. `--fix` creates it again |

## CLI options

```
oacp doctor                          # environment checks only
oacp doctor --project <name>         # full workspace + agent checks
oacp doctor --json                   # machine-readable JSON output
oacp doctor --project <name> --json  # full checks in JSON format
oacp doctor --project <name> --fix   # auto-fix safe issues (missing inbox dirs, missing/empty/stale status.yaml)
oacp doctor -o report.txt            # save report to file
```

## JSON output

Use `--json` for CI pipelines or automated monitoring:

```json
{
  "has_errors": false,
  "categories": [
    {
      "name": "Environment",
      "worst_severity": "ok",
      "results": [
        {
          "name": "git",
          "severity": "ok",
          "message": "git — git version 2.47.0"
        }
      ]
    }
  ]
}
```
