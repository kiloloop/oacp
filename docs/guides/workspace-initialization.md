# Plan and create a workspace

`oacp init` is create-only. An existing project root, including an empty directory
or dangling symlink, is refused with exit code **3** before workspace or global
agent-profile writes. `--fail-if-exists` makes this policy explicit; it is also
the default. There is no overwrite flag. Attach an existing workspace through
its `workspace.json`; use workspace-update or agent-add workflows for repairs.

Preview creation with:

```sh
oacp init demo --agents author,reviewer --dry-run --json
```

## The repo link

`--repo DIR` records the repo in `workspace.json` and creates `DIR/.oacp`, a
symlink to this project's `workspace.json`. Commands run inside the repo find the
project and the OACP home through it.

- Whatever is already at `.oacp` stays, even a dangling link. For another link,
  init prints the command that would replace it. A file or directory has to be
  moved aside first; init prints the command to run after that.
- In a git work tree where `.oacp` is not ignored yet, init adds it to
  `.git/info/exclude`. The link is an absolute path on your machine, so it does
  not belong in a commit, and your tracked `.gitignore` is not touched. Init warns
  if git still lists the link, for example because a tracked rule un-ignores it.
- A link that cannot be created is a warning; the workspace is still complete. On
  Windows, symlinks need Developer Mode or an elevated shell. Without the link,
  pass the project name to each command and set `OACP_HOME`.

## Signed messages from the start

`--sign` runs `oacp trust bootstrap` after
creating the workspace. It needs the `[crypto]` extra, and checks for it before
creating anything. For every agent of the project on this machine it:

1. creates a signing key, unless the agent has one;
2. adds the key to the accepted keys of every other agent;
3. adds `signing: {sign_messages: true, verify_mode: enforce}` to the agent's
   `config.yaml`;
4. checks that a message between each pair of agents verifies.

Run `oacp trust bootstrap PROJECT` on its own for an existing project, and again
after `oacp agent add`. It only adds: a `signing` block that exists, a revoked key
and your comments stay as they are. A policy-signed `config.yaml` is signed again;
if that is not possible, or a policy-signed file is gone, the command refuses before
writing anything. The same goes for a `signing` block or a key that could not be used.
A `config.yaml` that changes while the command runs is left as it is; run the command
again. It exits 1 when some pair does not verify, and names the pair. A key
that any agent of the project revoked is not given to an agent that lacks it; the
command names it and who revoked it. To trust it there anyway, import it with
`oacp trust import`.

An agent that the project records only by a key from another machine is left alone,
even if this machine has a key of that name for another project. The command names
the step that adds the local key, for an agent that did move here.

Under `enforce`, a receiver holds every message that does not verify, including
unsigned ones already in its inbox; the command counts those. Where some agents
of a project run on another machine, start with
`oacp trust bootstrap PROJECT --mode warn` until their keys are exchanged as in
[message signing](../protocol/message_signing.md).

## Plans, results and exit codes

The version-1 JSON plan contains `project_root`, `can_apply`, `reason`, and
`actions`. Operations describe files/directories to create, symlinks (or skipped
missing sources), and shared agent profiles whose project membership is ensured.
For the repo link they are `create_symlink`, or `keep_existing` when something is
there; `--sign` adds `ensure_signing_key`, `pin_project_agents` and
`add_signing_block` per agent.
Parent directories are created as needed at apply time. Profile operations may
leave already-complete profiles unchanged. Planning creates no files, directories,
locks or profiles. An existing root produces `can_apply: false`,
`reason: project_exists`, no actions, and exit code 3.

Apply with the same arguments without `--dry-run`. `--json` also supports apply
results. Successful apply JSON has `version: 1`, `project_root`,
`workspace_path`, `repo_dir` (string or null), `created_links` (destination/target
pairs), `repo_link` (null without `--repo`, else `path`, `target`, `status`
`created`/`linked`/`kept`/`skipped`/`failed`, `note` and `git_exclude`), and
`warnings` (strings). With `--sign` it also has `trust`, the report of
`oacp trust bootstrap --json`. Error JSON has exactly `version: 1`, `error`
(`already_exists` or `initialization_failed`), and `message`. `already_exists`
means only the project-root guard or exclusive root creation refused; another
filesystem collision reports `initialization_failed`, even after partial creation.

Exit 0 means successful planning/creation; 3 means an existing target;
2 is an argument syntax error; 1 is another validation or filesystem failure, or
a workspace that was created but whose signing setup failed. Init refuses the
existing project from then on, so finish that with `oacp trust bootstrap PROJECT`.
Apply rechecks by exclusively creating the project root, so a competing
initializer cannot overwrite the winner. A plan is a snapshot, not a reservation.

Initialization is not an all-or-nothing filesystem transaction. A later I/O
failure can leave a partial newly created root; preserve and inspect it before
repair. Subsequent init calls refuse that root. Existing shared profile updates
retain their lock and atomic-update semantics. Hostile same-user mutation of
parent directories is outside this create-only contract.

## Migrating repeated initialization

This is a breaking default change. Earlier releases rewrote workspace metadata on repeated initialization. Callers
must now handle exit 3 as an attach-or-inspect result rather than retrying init.
No changes are made to existing workspace metadata, timestamps, agent roster or
global profiles when the initial project-root guard refuses creation.
