#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Initialize an OACP project workspace."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple

from _oacp_constants import (
    AGENT_RE,
    AGENT_SUBDIRS as AGENT_SUBDIRS,
    WORKSPACE_LAYOUT,
    validate_project_name as _validate_project_name,
    workspace_layout,
    CREATABLE_RUNTIMES,
    SPEC_VERSION,
    _template_path,
    _write_if_missing,
)
from agent_profile import upsert_global_profile

DEFAULT_AGENTS = ("claude", "codex", "cursor")
REPO_MARKER = ".oacp"


class ProjectExistsError(FileExistsError):
    """The project root existed before this initializer reserved it."""


def _validate_agent_name(name: str) -> None:
    if not AGENT_RE.fullmatch(name):
        raise ValueError(
            f"Invalid agent name '{name}': must start with alphanumeric, "
            f"contain only [A-Za-z0-9._-], and be 1-64 chars"
        )


DEFAULT_PROJECT_FACTS = """# Project Facts

## Agent Roles
- Implementer (<domain>): <agent name>
- QA/Reviewer: <agent name>
- Deploy/Ops: <agent name>

## Protocol
- Shared handoff protocol version: v0.2.0
"""

KNOWN_DEBT_TEMPLATE = """# Known Debt

Use this file to track verified, unresolved project debt that future sessions
should not rediscover from scratch.

| Item | Severity | Date Found | Source | Status |
| --- | --- | --- | --- | --- |
| _None yet._ |  |  |  |  |
"""

# Compatibility views of the shared layout for direct script consumers.
STATIC_DIRECTORIES = tuple(path for scope, path, _ in WORKSPACE_LAYOUT if scope == "project")
STATIC_GITKEEP_PATHS = tuple(
    f"{path}/.gitkeep" for path, keep in workspace_layout(scope="project") if keep
)


def _agent_dirs(agents: Sequence[str]) -> List[str]:
    return [path for path, _ in workspace_layout(agents, scope="agent")]


def _agent_gitkeeps(agents: Sequence[str]) -> List[str]:
    return [f"{path}/.gitkeep" for path, keep in workspace_layout(agents, scope="agent") if keep]


def _parse_link(value: str) -> Tuple[str, str]:
    src, _, dst = value.partition(":")
    if not src or not dst:
        raise argparse.ArgumentTypeError("link must be SRC:DST")
    return src, dst


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create a new project workspace under $OACP_HOME/projects/.",
    )
    parser.add_argument("project_name", help="Project workspace name")
    parser.add_argument(
        "--repo",
        default=None,
        help=(
            "Repo root the agents work in: recorded in workspace.json, linked to the "
            "workspace with a .oacp symlink, and used for artifact symlinks"
        ),
    )
    parser.add_argument(
        "--sign",
        action="store_true",
        help=(
            "Also create a signing key per agent, pin the keys to each other and hold "
            "unverified messages (runs `oacp trust bootstrap`; needs oacp-cli[crypto])"
        ),
    )
    parser.add_argument(
        "--link",
        action="append",
        type=_parse_link,
        default=[],
        metavar="SRC:DST",
        help="Create artifacts/DST -> REPO/SRC symlink (repeatable; requires --repo)",
    )
    parser.add_argument(
        "--agents",
        default=",".join(DEFAULT_AGENTS),
        help=(
            "Comma-separated list of agents to create "
            f"(default: {','.join(DEFAULT_AGENTS)}). "
            'Pass "" for none.'
        ),
    )
    parser.add_argument(
        "--oacp-dir",
        default=None,
        help="Override OACP home directory (default: $OACP_HOME or ~/oacp)",
    )
    parser.add_argument("--fail-if-exists", action="store_true",
                        help="Refuse an existing project root (also the default)")
    parser.add_argument("--dry-run", action="store_true", help="Plan without any filesystem writes")
    parser.add_argument("--json", action="store_true", dest="json_output",
                        help="Emit the plan or apply result as JSON")
    return parser.parse_args(list(argv))


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _project_facts_template() -> str:
    # Installed wheels ship the default template but not repo examples.
    candidates = (
        Path(__file__).resolve().parent / "examples" / "project_facts.example.md",
        _repo_root() / "examples" / "project_facts.example.md",
    )
    for path in candidates:
        if path.is_file():
            return path.read_text(encoding="utf-8")
    return DEFAULT_PROJECT_FACTS


def _receiver_config_template() -> str:
    with _template_path("receiver_config.template.yaml") as path:
        return path.read_text(encoding="utf-8")


def _marker_state(repo_dir: Path, workspace_path: Path) -> Tuple[str, str]:
    """(status, note) for the repo's marker, without touching anything.

    ``absent`` is the only state init may write into; ``linked`` already names
    this workspace, and anything else at that path belongs to somebody.
    """
    marker = repo_dir / REPO_MARKER
    if not repo_dir.is_dir():
        return "skipped", f"{repo_dir} is not a directory"
    if not (marker.exists() or marker.is_symlink()):
        return "absent", ""
    try:
        if marker.is_symlink() and marker.resolve() == workspace_path.resolve():
            return "linked", ""
    except (OSError, RuntimeError):
        pass  # a link loop resolves to nothing, and is still not ours
    found = (
        f"a link to {os.readlink(marker)}" if marker.is_symlink()
        else "a directory" if marker.is_dir() else "a file"
    )
    return "kept", f"{marker} already exists ({found})"


def _hide_from_git(repo_dir: Path) -> Tuple[Optional[str], bool]:
    """Keep the marker out of `git status` through the clone's own exclude file.

    The link names a path on this machine, so it must not be committed, and a
    tracked .gitignore is the project's to edit. Returns the exclude file when
    it was changed, and whether git lists the marker all the same: a rule in the
    repo outranks that file, and a tracked marker is never ignored.
    """
    # A caller inside a git hook exports GIT_DIR and friends for its own repo.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}

    def git(*args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True, text=True, env=env, check=False,
        )

    def listed() -> bool:
        return git("check-ignore", "-q", REPO_MARKER).returncode == 1

    try:
        located = git("rev-parse", "--git-path", "info/exclude")
        if located.returncode != 0 or not listed():
            return None, False  # not a git work tree (128), or already ignored (0)
    except OSError:
        return None, False  # no git
    try:
        exclude = repo_dir / located.stdout.strip()  # absolute output wins the join
        before = exclude.read_text(encoding="utf-8") if exclude.is_file() else ""
        exclude.parent.mkdir(parents=True, exist_ok=True)
        with exclude.open("a", encoding="utf-8") as handle:
            handle.write(("\n" if before and not before.endswith("\n") else "") + REPO_MARKER + "\n")
    except (OSError, UnicodeDecodeError):
        return None, True  # an exclude file that is not ours to repair
    return str(exclude), listed()


def _link_repo(repo_dir: Path, workspace_path: Path) -> Dict[str, Optional[str]]:
    """Create ``<repo>/.oacp`` -> workspace.json unless something is there.

    Never an error: the workspace is complete without the link, which only
    saves commands run inside the repo from naming the project.
    """
    marker = repo_dir / REPO_MARKER
    workspace_path = workspace_path.absolute()  # a relative target would resolve in the repo
    status, note = _marker_state(repo_dir, workspace_path)
    if status == "kept":
        target, link = shlex.quote(str(workspace_path)), shlex.quote(str(marker))
        # `ln` makes the link inside a directory and, forced, deletes a file.
        note += "; left as it is. " + (
            f"To point it here: ln -sfn {target} {link}" if marker.is_symlink() else
            "To link this project, see what it holds and move it aside, then run: "
            f"test -e {link} || ln -s {target} {link}"
        )
    excluded = None
    if status == "absent":
        try:
            marker.symlink_to(workspace_path)
            status = "created"
            excluded, listed = _hide_from_git(repo_dir)
            if listed:
                note = (
                    f"git still lists {marker}: a rule in the repo un-ignores it, git tracks it, "
                    "or .git/info/exclude cannot be edited. The link names a path on this "
                    "machine, so do not commit it"
                )
        except FileExistsError:
            status, note = "kept", f"{marker} appeared while linking"
        except (OSError, NotImplementedError) as exc:
            status = "failed"
            note = f"could not create {marker}: {exc}"
            if os.name == "nt":
                note += (
                    ". Windows creates symlinks only in Developer Mode or an administrator "
                    "shell; without one, set OACP_HOME and pass --project"
                )
    return {
        "path": str(marker), "target": str(workspace_path), "status": status,
        "note": note or None, "git_exclude": excluded,
    }


def plan_workspace(
    project_name: str,
    *,
    oacp_root: Path,
    repo_dir: Optional[Path] = None,
    artifact_links: Sequence[Tuple[str, str]] = (),
    agents: Sequence[str] = DEFAULT_AGENTS,
    sign: bool = False,
) -> Dict[str, object]:
    """Describe creation and shared-profile effects without creating even locks."""
    _validate_project_name(project_name)
    for agent in agents:
        _validate_agent_name(agent)
    if artifact_links and repo_dir is None:
        raise ValueError("--link requires --repo")
    destinations = set()
    for _, dst in artifact_links:
        relative = Path(dst)
        if relative.is_absolute() or ".." in relative.parts or not relative.parts:
            raise ValueError("artifact destination must be a relative path inside artifacts/")
        normalized = str(relative)
        if normalized in destinations:
            raise ValueError("duplicate artifact destination")
        if relative.parts[0] == ".gitkeep":
            raise ValueError("artifact destination collides with workspace layout")
        if any(relative in Path(other).parents or Path(other) in relative.parents
               for other in destinations):
            raise ValueError("artifact destinations must not contain each other")
        destinations.add(normalized)
    root = oacp_root / "projects" / project_name
    exists = root.exists() or root.is_symlink()
    actions = []
    if not exists:
        directories = {root}
        files = {root / "workspace.json"}
        for relative, keep in workspace_layout(agents):
            directory = root / relative
            directories.add(directory)
            if keep:
                files.add(directory / ".gitkeep")
        files.update(root / "memory" / name for name in (
            "project_facts.md", "decision_log.md", "open_threads.md", "known_debt.md"))
        files.update(root / "agents" / agent / "config.yaml" for agent in agents)
        for path in sorted(directories | files):
            actions.append({"path": str(path), "operation": "create_directory" if path in directories else "create_file"})
        for agent in dict.fromkeys(agents):
            actions.append({"path": str(oacp_root / "agents" / agent / "profile.yaml"),
                            "operation": "ensure_project_membership"})
        for src, dst in artifact_links:
            source = repo_dir / src
            actions.append({"path": str(root / "artifacts" / dst),
                            "operation": "create_symlink" if source.exists() else "skip_missing_source",
                            "target": str(source)})
        if repo_dir is not None:
            status, note = _marker_state(repo_dir, root / "workspace.json")
            action = {"path": str(repo_dir / REPO_MARKER),
                      "operation": "create_symlink" if status == "absent" else "keep_existing",
                      "target": str(root / "workspace.json")}
            actions.append(dict(action, note=note) if note else action)
        if sign:
            for agent in dict.fromkeys(agents):
                actions += [
                    {"path": str(oacp_root / "keys"), "operation": "ensure_signing_key", "agent": agent},
                    {"path": str(root / "agents" / agent / "trust" / "allowed_signers.yaml"),
                     "operation": "pin_project_agents"},
                    {"path": str(root / "agents" / agent / "config.yaml"),
                     "operation": "add_signing_block"},
                ]
    return {"version": 1, "project_root": str(root), "can_apply": not exists,
            "reason": "project_exists" if exists else None, "actions": actions}


def initialize_workspace(
    project_name: str,
    *,
    oacp_root: Path,
    repo_dir: Optional[Path] = None,
    artifact_links: Sequence[Tuple[str, str]] = (),
    agents: Sequence[str] = DEFAULT_AGENTS,
) -> Dict[str, object]:
    plan = plan_workspace(project_name, oacp_root=oacp_root, repo_dir=repo_dir,
                          artifact_links=artifact_links, agents=agents)
    project_root = oacp_root / "projects" / project_name
    if not plan["can_apply"]:
        raise ProjectExistsError(f"project root already exists: {project_root}")
    project_root.parent.mkdir(parents=True, exist_ok=True)
    # Exclusive reservation is the apply-time no-clobber gate. A dry-run is a
    # snapshot, not a lock: another initializer may win before this mkdir.
    try:
        project_root.mkdir()
    except FileExistsError as exc:
        raise ProjectExistsError(f"project root already exists: {project_root}") from exc

    for relative_dir, keep in workspace_layout(agents):
        directory = project_root / relative_dir
        directory.mkdir(parents=True, exist_ok=True)
        if keep:
            (directory / ".gitkeep").touch()

    _write_if_missing(project_root / "memory" / "project_facts.md", _project_facts_template())
    _write_if_missing(
        project_root / "memory" / "decision_log.md",
        f"# Decision Log\n\n## {dt.date.today().isoformat()}\n- Project workspace initialized.\n",
    )
    _write_if_missing(
        project_root / "memory" / "open_threads.md",
        "# Open Threads\n\n- None yet.\n",
    )
    _write_if_missing(project_root / "memory" / "known_debt.md", KNOWN_DEBT_TEMPLATE)
    receiver_config = _receiver_config_template()
    for agent in agents:
        _write_if_missing(project_root / "agents" / agent / "config.yaml", receiver_config)
        runtime = agent if agent in CREATABLE_RUNTIMES else "unknown"
        upsert_global_profile(
            oacp_root,
            agent,
            runtime,
            projects=[project_name],
        )

    workspace_path = project_root / "workspace.json"
    now = dt.datetime.now(dt.timezone.utc).isoformat()
    # spec_version names the protocol contract the workspace was initialized
    # against. Workspaces created before this field carry an orphaned
    # standards_version (a retired VERSION-file stamp); readers should
    # prefer spec_version and tolerate either field's absence.
    workspace = {
        "project_name": project_name,
        "repo_path": str(repo_dir) if repo_dir else None,
        "created_at": now,
        "updated_at": now,
        "spec_version": SPEC_VERSION,
    }
    with workspace_path.open("x", encoding="utf-8") as handle:
        handle.write(json.dumps(workspace, indent=2) + "\n")

    warnings: List[str] = []
    created_links: List[Tuple[str, str]] = []
    if repo_dir is not None:
        for src, dst in artifact_links:
            source = repo_dir / src
            destination = project_root / "artifacts" / dst
            if not source.exists():
                warnings.append(f"Skipped artifacts/{dst} — {source} not found")
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.symlink_to(source)
            created_links.append((dst, str(source)))

    repo_link = _link_repo(repo_dir, workspace_path) if repo_dir is not None else None
    if repo_link is not None and repo_link["note"]:
        missing = "" if repo_link["status"] == "created" else f"No {REPO_MARKER} link: "
        warnings.append(f"{missing}{repo_link['note']}")

    return {
        "project_root": project_root,
        "workspace_path": workspace_path,
        "repo_dir": repo_dir,
        "created_links": created_links,
        "repo_link": repo_link,
        "warnings": warnings,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    from _oacp_env import resolve_oacp_home
    oacp_root = resolve_oacp_home(explicit=args.oacp_dir, missing_ok=True)
    repo_dir = Path(args.repo).expanduser().resolve() if args.repo else None

    agents_list: Sequence[str] = (
        [a.strip() for a in args.agents.split(",") if a.strip()]
        if args.agents
        else ()
    )

    try:
        if args.sign:
            # Init is create-only, so what --sign needs is checked first: a
            # refusal after creation could not be retried with the same command.
            from trust_bootstrap import bootstrap_project, require_crypto

            require_crypto()
            if not agents_list:
                raise ValueError("--sign needs at least one agent")
        if args.dry_run:
            plan = plan_workspace(args.project_name, oacp_root=oacp_root,
                                  repo_dir=repo_dir, artifact_links=args.link,
                                  agents=agents_list, sign=args.sign)
            if args.json_output:
                print(json.dumps(plan, indent=2))
            else:
                print(f"Plan: {plan['project_root']}")
                if plan["reason"]:
                    print(f"Refused: {plan['reason']}")
                for action in plan["actions"]:
                    print(f"  {action['operation']}: {action['path']}")
            return 0 if plan["can_apply"] else 3
        result = initialize_workspace(
            args.project_name,
            oacp_root=oacp_root,
            repo_dir=repo_dir,
            artifact_links=args.link,
            agents=agents_list,
        )
    except (ValueError, OSError) as exc:
        code = 3 if isinstance(exc, ProjectExistsError) else 1
        if args.json_output:
            print(json.dumps({"version": 1, "error": "already_exists" if code == 3 else "initialization_failed",
                              "message": str(exc)}))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return code

    trust: Optional[Dict[str, object]] = None
    trust_error: Optional[str] = None
    if args.sign:
        try:
            trust = bootstrap_project(args.project_name, oacp_root)
        except (ValueError, OSError) as exc:
            trust_error = (
                f"the workspace was created but signing was not set up: {exc}. "
                f"Fix that, then run: oacp trust bootstrap {args.project_name}"
            )
    exit_code = 1 if trust_error or (trust is not None and not trust["ok"]) else 0

    if args.json_output:
        payload = dict(result, version=1)
        if args.sign:
            payload["trust"] = trust if trust is not None else {"ok": False, "message": trust_error}
        print(json.dumps(payload, default=str, indent=2))
        return exit_code

    if result["created_links"]:
        print(f"Creating artifact symlinks from repo: {repo_dir}")
        for dst, source in result["created_links"]:
            print(f"  + artifacts/{dst} -> {source}")
    for warning in result["warnings"]:
        print(f"  ! {warning}")

    print(f"Initialized project workspace: {result['project_root']}")
    link = result["repo_link"]
    if link is not None and link["status"] in ("created", "linked"):
        hidden = (
            " (hidden from git through .git/info/exclude)"
            if link["git_exclude"] and not link["note"] else ""
        )
        print(f"  {link['path']} -> {link['target']}{hidden}")
    if trust is not None:
        from trust_bootstrap import render_report

        print(render_report(trust))
    if trust_error:
        print(f"Error: {trust_error}", file=sys.stderr)
    else:
        # A workspace alone connects nobody; say what does.
        print(f"Next, in the repo, once per runtime: oacp setup <runtime> --project {args.project_name}")
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
