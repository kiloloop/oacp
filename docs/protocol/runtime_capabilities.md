# Runtime Capabilities Protocol

## Purpose

Define a standard schema for declaring runtime capabilities and dynamic agent status, enabling:
- **Capability discovery** — agents and tools can query what a runtime supports before dispatching work
- **Dynamic status** — agents publish their current state so coordinators can route tasks to available agents
- **Health validation** — `oacp doctor` checks environment, workspace, and agent status consistency

## Static Capabilities

Each runtime declares a fixed set of capabilities. These do not change during a session.

### Canonical Capability Keys

| Key | Description |
|-----|-------------|
| `headless` | Can run without interactive prompts (CLI, API, background) |
| `mcp_tools` | Has MCP tool servers configured and usable |
| `shell_access` | Can execute shell commands |
| `git_ops` | Can run git operations (clone, commit, push, etc.) |
| `github_cli` | Has `gh` CLI authenticated and available |
| `subagents` | Can spawn typed sub-agents for parallel work |
| `parallel_teams` | Can orchestrate multi-agent teams with task lists |
| `web_search` | Can search the web for information |
| `browser` | Can interact with web pages (click, type, navigate) |
| `session_memory` | Has persistent memory across sessions |
| `notifications` | Can send/receive async notifications to other agents |
| `async_tasks` | Can run background tasks and check results later |
| `image_generation` | Can generate images from text prompts |

### Per-Runtime Defaults

These are reference defaults. Actual capabilities may vary by configuration.

| Capability | Claude | Codex | Cursor | Gemini |
|------------|--------|-------|--------|--------|
| `headless` | yes | yes | no | yes |
| `mcp_tools` | yes | partial | no | yes |
| `shell_access` | yes | yes | yes | yes |
| `git_ops` | yes | yes | yes | yes |
| `github_cli` | yes | yes | yes | yes |
| `subagents` | yes | no | no | partial |
| `parallel_teams` | yes | no | no | no |
| `web_search` | yes | yes | no | yes |
| `browser` | partial | partial | no | yes |
| `session_memory` | yes | partial | no | partial |
| `notifications` | yes | yes | no | yes |
| `async_tasks` | yes | yes | no | yes |
| `image_generation` | no | no | no | yes |

See the public [cross-runtime parity matrix](https://github.com/kiloloop/research/blob/main/runtime-comparison/runtime_capability_matrix.md) for full details.

## Dynamic Status Schema

Agents publish a `status.yaml` file that reflects their current state. This file is written at session boundaries and may be updated during long-running work.

### Location

```
projects/<project>/agents/<agent_name>/status.yaml
```

### Schema

```yaml
runtime: claude                         # Runtime identifier: claude | codex | cursor | gemini | human
model: claude-opus-4-6                  # Model version string
status: available                       # available | busy | offline
current_task: ""                        # Free-text description of current work (empty if idle)
capabilities:                           # List of canonical capability keys
  - headless
  - shell_access
  - git_ops
updated_at: "2026-02-16T20:00:00Z"     # ISO 8601 UTC timestamp of last update
```

### Field Definitions

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `runtime` | string | yes | One of: `claude`, `codex`, `cursor`, `gemini`, `human`, `unknown` |
| `model` | string | no | Model version identifier |
| `status` | string | yes | One of: `available`, `busy`, `offline` |
| `current_task` | string | no | What the agent is currently doing |
| `capabilities` | list[string] | yes | Canonical capability keys this agent supports |
| `updated_at` | string | yes | ISO 8601 UTC timestamp |

### Status Values

| Status | Meaning |
|--------|---------|
| `available` | Agent is idle and can accept new work |
| `busy` | Agent is actively working on a task |
| `offline` | Agent session has ended or is unreachable |

### Update Triggers

Agents should update `status.yaml` on:
1. **Session init** — set `status: available` (or `busy` if starting with a task)
2. **Task start** — set `status: busy`, populate `current_task`
3. **Task complete** — set `status: available`, clear `current_task`
4. **Session close** — set `status: offline`

### Staleness Threshold

A `status.yaml` file is considered **stale** if `updated_at` is more than **1 hour** old. It means that nobody has updated it since, which is normal for an idle agent and for one that does not keep this file. Health checks flag stale status as a warning.

## Mode Resolution

When dispatching work to an agent, use capability-based mode resolution:

```
if agent.has("headless") and agent.has("shell_access"):
    → headless execution (CLI / API)
elif agent.has("shell_access"):
    → tool-assisted execution (interactive with shell)
else:
    → manual execution (human-in-the-loop)
```

For review tasks, prefer agents with `github_cli` capability. For parallel work, require `subagents` or `parallel_teams`.

## Health Check Contract

The `oacp doctor` command validates environment and workspace health. Every check produces a result with one of four severities:

### Severity Levels

| Severity | Symbol | Meaning |
|----------|--------|---------|
| `ok` | `[+]` | Check passed |
| `warn` | `[!]` | Non-blocking issue detected |
| `error` | `[x]` | Blocking issue — must be fixed |
| `skip` | `[-]` | Check skipped (tool not available) |

### Exit Codes

- **0** — no `error` results (warnings alone do not fail)
- **1** — one or more `error` results

### Check Categories

1. **Environment** — required and optional CLI tools (git, gh, python3, ruff, shellcheck, pyyaml)
2. **Workspace** — `workspace.json` existence and validity, agent and packet directories
3. **Inbox Health** — per-agent inbox directories, stale messages (>24h)
4. **Schemas** — YAML file validity in `packets/`, `status.yaml` validation
5. **Autonomy** — receiver `config.yaml` validity, audit directory presence, orphaned audit `policy_path` refs
6. **Agent Status** — `status.yaml` presence per agent, staleness (<1h)

### Check Details

| Category | Check | Required | Severity if missing |
|----------|-------|----------|---------------------|
| Environment | git | yes | error |
| Environment | python3 | yes | error |
| Environment | gh | yes | error |
| Environment | ruff | no | warn |
| Environment | shellcheck | no | warn |
| Environment | pyyaml importable | no | warn |
| Workspace | workspace.json exists | yes | error |
| Workspace | workspace.json valid JSON | yes | error |
| Workspace | agents/ dir exists | yes | error |
| Inbox | per-agent inbox/ dir | yes | warn |
| Inbox | stale messages (>24h) | — | warn |
| Schemas | YAML files in packets/ valid | — | error |
| Schemas | status.yaml valid if present | — | error |
| Agent Status | status.yaml present per agent | — | warn |
| Agent Status | status.yaml not stale (<1h) | — | warn |

## Integration

### Runtime startup and session telemetry

Runtime-specific startup owns `status.yaml`. For Codex, `oacp setup codex`
registers a `SessionStart` handler that runs `oacp session-init` after the user
reviews and trusts it with `/hooks`; memory pull is the memory tool's own hook
(`agent-memory setup codex`). Registration regenerates the managed handler only —
an existing hooks file carrying no managed entry is never given one. The manual
fallback is `oacp session-init --project <project>`.

Memory pull synchronizes disk files. Init names the required protocol and
project-memory reads; org-memory retrieval is on demand. See
[memory context](../guides/memory-context.md).

Session telemetry beyond `status.yaml` is a runtime responsibility: the kernel
neither defines a schema for it nor ships a reference implementation. A runtime
that keeps its own session or packet telemetry stores it separately from
`status.yaml`, which remains the status surface `oacp doctor` validates.

### Hub Doctor

Run `oacp doctor` to validate the full stack:

```bash
make doctor                                        # environment checks only
make doctor ARGS="--project <name>"                # full checks including workspace
make doctor ARGS="--json"                          # machine-readable JSON output
```

## Agent Cards

Agent cards are static identity files that declare an agent's skills, capabilities, permissions, and protocol bindings. They complement `status.yaml` (dynamic state) with stable metadata for discovery and routing.

### Location

```
projects/<project>/agents/<agent_name>/agent_card.yaml
```

### Schema (v0.2.0)

```yaml
version: "0.2.0"                       # Card schema version (semver)
name: claude                           # Agent name (matches inbox/outbox directory)
runtime: claude                        # claude | codex | cursor | gemini | human
model: claude-opus-4-6                 # Model version string
description: "Primary implementer"     # One-line role summary

skills:                                # Structured skill declarations (A2A-compatible)
  - id: code_review                    # Unique within agent
    name: Code Review                  # Human-readable name
    description: "Reviews PRs..."      # What this skill does
    tags: [review, qa]                 # Discovery tags

capabilities:
  tools: [Bash, Read, Edit]            # Available tools
  languages: [python, bash]            # Programming languages
  domains: [backend, infra]            # Domain expertise

permissions:
  allowed_dirs: []                     # Filesystem access
  denied_dirs: []
  github_operations: [pr_comment]      # GitHub operations

availability:
  schedule: "always"                   # "always" | cron | "manual"
  max_concurrent_tasks: 1
  timezone: "UTC"

protocol:
  inbox_path: agents/claude/inbox/
  outbox_path: agents/claude/outbox/
  supported_message_types:             # Message types this agent handles
    - task_request
    - review_request
```

### Required Fields

| Field | Type | Description |
|-------|------|-------------|
| `version` | string | Card schema version (semver) |
| `name` | string | Agent identifier (1-64 chars, alphanumeric/dots/hyphens/underscores) |
| `runtime` | string | One of: `claude`, `codex`, `cursor`, `gemini`, `human`, `unknown` |
| `description` | string | One-line role summary |

### Agent Card vs status.yaml

| Concern | Agent Card | status.yaml |
|---------|-----------|-------------|
| **Content** | Static identity, skills, permissions | Dynamic state, current task |
| **Updates** | Rarely (when capabilities change) | Every session boundary |
| **Purpose** | Discovery, routing, authorization | Health checks, availability |
| **A2A mapping** | Maps to A2A AgentCard | Maps to A2A task state |

### Validation

```bash
make validate-card ARGS="path/to/agent_card.yaml"
make validate-card ARGS="--dir path/to/agents/"
```

`max_concurrent_tasks` and `quota.reset_day` take whole numbers, and
`quota.warn_threshold` a number from 0 to 1. A fraction such as `1.5` is refused
where a whole number is asked for, and `true`, `.nan` and `.inf` are refused
everywhere.

### A2A Compatibility

The card schema is inspired by Google's A2A Agent Card spec (v0.3.0). Key differences:
- **No HTTP endpoint** — Hub uses file-based inbox/outbox, not HTTP transport
- **Static/dynamic split** — A2A merges identity and state; Hub keeps them separate
- **Skills** — Hub's `skills[]` array matches A2A's `AgentSkill` shape (id, name, description, tags)
- **Permissions** — Hub adds filesystem and command permissions not present in A2A
- **Scheduling** — Hub adds availability and concurrency limits

## Cross-References

- **Agent Profiles**: `docs/protocol/agent_profiles.md` — two-tier global profile + project card system
- **Parity Matrix**: [Cross-runtime parity matrix](https://github.com/kiloloop/research/blob/main/runtime-comparison/runtime_capability_matrix.md) — detailed per-runtime capability comparison
- **Inbox Protocol**: `docs/protocol/inbox_outbox.md` — agent messaging format
- **Session telemetry**: runtime-owned, no kernel reference implementation —
  see [Runtime startup and session telemetry](#runtime-startup-and-session-telemetry)
- **Workspace Setup**: `scripts/init_project_workspace.py` (`oacp init`) — project initialization
- **Agent Card Template**: `templates/agent_card.template.yaml` — card template
- **Card Validator**: `scripts/validate_agent_card.py` — schema validation
