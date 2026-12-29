#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""oacp_doctor.py — Check environment and workspace health.

Validates CLI tools, workspace structure, inbox health, YAML schemas,
and agent status files. Designed to run with or without a project context.

Usage:
    oacp_doctor.py                              # environment checks only
    oacp_doctor.py --project <name>             # full checks
    oacp_doctor.py --json                       # machine-readable output
    oacp_doctor.py --project <name> --json      # full + JSON
    oacp_doctor.py --project <name> -o report.txt  # save report to file
    oacp_doctor.py --project <name> --fix          # auto-fix safe issues

Exit codes:
    0 — no errors (warnings are non-blocking)
    1 — one or more blocking errors
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from _oacp_constants import (
    ALL_RUNTIMES,
    CANONICAL_CAPABILITIES,
    REPO_SLUG_RE,
    existing_agent_names,
    validate_project_name,
    _copy_file_access,
    _template_path,
    is_agent_dir,
    utc_now_iso,
)
from agent_profile import discover_project_memberships
from message_verify import read_status_bounded

DoctorRunner = Callable[[Sequence[str]], Tuple[int, str]]
WhichFn = Callable[[str], Optional[str]]

# The memory tool. Resolved on PATH and probed by subprocess only; the kernel
# never imports it, and its own doctor covers the memory home.
MEMORY_TOOL = "agent-memory"
MEMORY_TOOL_DISTRIBUTION = "agent-memory-cli"

VALID_RUNTIMES = set(ALL_RUNTIMES)
VALID_STATUSES = {"available", "busy", "offline"}
VALID_AUTONOMY_MODES = {"always_pause", "auto_review"}
AUTONOMY_THRESHOLD_NUMERIC_KEYS = {
    "max_estimated_minutes",
    "max_expected_files_touched",
}
AUTONOMY_THRESHOLD_POLICY_KEYS = {
    "destructive_ops",
    "external_side_effects",
    "auth_config_or_secrets",
    "dependency_changes",
    "public_visibility",
    "git_push_or_deploy",
}
AUTONOMY_POLICY_ACTIONS = {"pause"}
AUTONOMY_EXTERNAL_SIDE_EFFECT_ACTIONS = {"pause", "allow_pr_artifacts", "allow"}
# Findings that only say what an older version did not record or named
# differently: counted, not warned about. A lost human decision
# (admission_outcome_replaced_by_checkpoint_clear) is not one of them.
HARMLESS_AUDIT_ADVISORIES = {
    "legacy_born_done_unfinalized",
    "noncanonical_checkpoint_axis",
    "terminal_missing_actuals",
    "terminal_missing_work_started_at",
}
STALE_STATUS_HOURS = 1
STALE_INBOX_HOURS = 24
YAML_EXTENSIONS = {".yaml", ".yml"}
# <YYYYMMDDHHMMSS>_<from>_..., also as 20260102T0304Z_ or 20260102T030405Z_
MESSAGE_NAME_TIME_RE = re.compile(r"([0-9]{8})T?([0-9]{4})([0-9]{2})?Z?_")


class Severity(Enum):
    ok = "ok"
    warn = "warn"
    error = "error"
    skip = "skip"


SEVERITY_SYMBOL = {
    Severity.ok: "[+]",
    Severity.warn: "[!]",
    Severity.error: "[x]",
    Severity.skip: "[-]",
}

# ANSI colors for terminal output
SEVERITY_COLOR = {
    Severity.ok: "\033[32m",     # green
    Severity.warn: "\033[33m",   # yellow
    Severity.error: "\033[31m",  # red
    Severity.skip: "\033[90m",   # grey
}
COLOR_RESET = "\033[0m"


@dataclass
class DoctorResult:
    name: str
    severity: Severity
    message: str
    fix_hint: str = ""
    fixable: str = ""  # fix action key: "mkdir_inbox", "create_status", "update_status"


@dataclass
class DoctorCategory:
    name: str
    results: List[DoctorResult] = field(default_factory=list)

    @property
    def worst_severity(self) -> Severity:
        if not self.results:
            return Severity.ok
        priority = [Severity.error, Severity.warn, Severity.skip, Severity.ok]
        for sev in priority:
            if any(r.severity == sev for r in self.results):
                return sev
        return Severity.ok


def run_command(command: Sequence[str]) -> Tuple[int, str]:
    """Run a command and return (exit_code, combined_output)."""
    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError:
        return 127, f"Command not found: {command[0]}"
    combined = "\n".join(part for part in (completed.stdout, completed.stderr) if part)
    return completed.returncode, combined.strip()


def _get_version(tool: str, runner: DoctorRunner) -> Optional[str]:
    """Try to get a version string from a tool."""
    rc, output = runner([tool, "--version"])
    if rc != 0:
        return None
    # Take first line, strip common prefixes
    first_line = output.splitlines()[0] if output else ""
    return first_line.strip()


def _try_yaml_import() -> Optional[Any]:
    """Try to import PyYAML, return the module or None."""
    try:
        import yaml  # type: ignore
        return yaml
    except ImportError:
        return None


def _bounded_loader() -> Optional[Callable[[str], Any]]:
    """Reads YAML that other agents wrote, or None without PyYAML."""
    yaml_mod = _try_yaml_import()
    if yaml_mod is None:
        return None
    from _oacp_yaml import bounded

    return lambda text: yaml_mod.load(text, Loader=bounded(yaml_mod.SafeLoader))


def _parse_utc(value: Any) -> dt.datetime:
    """A protocol timestamp; YAML has already parsed one without quotes.

    Raises ValueError when it is not a UTC time in whole seconds.
    """
    if (
        isinstance(value, dt.datetime)
        and value.utcoffset() == dt.timedelta(0)
        and not value.microsecond
    ):
        return value
    return dt.datetime.strptime(str(value), "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc
    )


# ── Category 1: Environment ──────────────────────────────────────────────


def check_environment(
    runner: DoctorRunner = run_command,
    which_fn: WhichFn = shutil.which,
) -> DoctorCategory:
    """Check required and optional CLI tools."""
    cat = DoctorCategory(name="Environment")

    # Required tools
    for tool in ("git", "python3"):
        path = which_fn(tool)
        if path is None:
            cat.results.append(DoctorResult(
                name=tool,
                severity=Severity.error,
                message=f"{tool} — not found",
                fix_hint=f"Install {tool} and ensure it is on PATH",
            ))
        else:
            version = _get_version(tool, runner) or "installed"
            cat.results.append(DoctorResult(
                name=tool,
                severity=Severity.ok,
                message=f"{tool} — {version}",
            ))

    # Optional tools
    for tool, install_hint in [
        ("gh", "https://cli.github.com"),
        ("ruff", "pip install ruff"),
        ("shellcheck", "brew install shellcheck"),
    ]:
        path = which_fn(tool)
        if path is None:
            cat.results.append(DoctorResult(
                name=tool,
                severity=Severity.skip,
                message=f"{tool} — not installed (optional)",
                fix_hint=f"Install: {install_hint}",
            ))
        else:
            version = _get_version(tool, runner) or "installed"
            cat.results.append(DoctorResult(
                name=tool,
                severity=Severity.ok,
                message=f"{tool} — {version}",
            ))

    # The memory tool (one row; `agent-memory doctor` checks the home itself)
    path = which_fn(MEMORY_TOOL)
    if path is None:
        cat.results.append(DoctorResult(
            name=MEMORY_TOOL,
            severity=Severity.skip,
            message=f"{MEMORY_TOOL} — not installed",
            fix_hint=f"Install: pip install {MEMORY_TOOL_DISTRIBUTION}",
        ))
    else:
        version = _get_version(MEMORY_TOOL, runner) or "installed"
        cat.results.append(DoctorResult(
            name=MEMORY_TOOL,
            severity=Severity.ok,
            message=f"{MEMORY_TOOL} — {version} (run {MEMORY_TOOL} doctor)",
        ))

    # pyyaml
    yaml_mod = _try_yaml_import()
    if yaml_mod is None:
        cat.results.append(DoctorResult(
            name="pyyaml",
            severity=Severity.warn,
            message="pyyaml — not importable (optional; needed for YAML validation)",
            fix_hint="Install: pip install pyyaml",
        ))
    else:
        cat.results.append(DoctorResult(
            name="pyyaml",
            severity=Severity.ok,
            message="pyyaml — available",
        ))

    return cat


# ── Category 2: Workspace ────────────────────────────────────────────────


def check_workspace(project_dir: Path) -> DoctorCategory:
    """Check workspace.json and directory structure."""
    cat = DoctorCategory(name="Workspace")

    ws_file = project_dir / "workspace.json"
    if not ws_file.is_file():
        cat.results.append(DoctorResult(
            name="workspace.json",
            severity=Severity.error,
            message="workspace.json — not found",
            fix_hint="Init is create-only; inspect and repair this root, or move it aside before re-initializing.",
        ))
    else:
        try:
            data = json.loads(ws_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("root must be a JSON object")
            cat.results.append(DoctorResult(
                name="workspace.json",
                severity=Severity.ok,
                message="workspace.json — valid",
            ))
        except (json.JSONDecodeError, ValueError) as exc:
            cat.results.append(DoctorResult(
                name="workspace.json",
                severity=Severity.error,
                message=f"workspace.json — invalid: {exc}",
                fix_hint="Fix JSON syntax in workspace.json",
            ))

    agents_dir = project_dir / "agents"
    agents = existing_agent_names(project_dir)
    if not agents_dir.is_dir():
        cat.results.append(DoctorResult(
            name="agents/",
            severity=Severity.error,
            message="agents/ directory — not found",
            fix_hint=f"Restore each intended agent with: oacp agent add {project_dir.name} <agent>",
        ))
    else:
        agent_count = len(agents)
        cat.results.append(DoctorResult(
            name="agents/",
            severity=Severity.ok,
            message=f"agents/ directory — {agent_count} agent(s)",
        ))

    return cat


# ── Category 3: Inbox Health ─────────────────────────────────────────────


def _message_time(path: Path) -> dt.datetime:
    """When a message was sent, or when its file was written if that is earlier.

    A copied or synced file is younger than its message. The time comes from
    the file name: doctor doesn't verify messages, so it doesn't parse them.
    """
    written = dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.timezone.utc)
    named = MESSAGE_NAME_TIME_RE.match(path.name)
    if named:
        try:
            sent = dt.datetime.strptime(
                f"{named[1]}{named[2]}{named[3] or '00'}", "%Y%m%d%H%M%S"
            ).replace(tzinfo=dt.timezone.utc)
        except ValueError:
            return written
        return min(sent, written)
    return written


def _count_inbox_messages(inbox_dir: Path) -> Tuple[int, Optional[dt.datetime]]:
    """Count messages and find the oldest timestamp."""
    count = 0
    oldest: Optional[dt.datetime] = None
    if not inbox_dir.is_dir():
        return 0, None
    for f in inbox_dir.iterdir():
        if f.is_file() and f.suffix in YAML_EXTENSIONS:
            try:
                sent = _message_time(f)
            except FileNotFoundError:
                continue  # archived since the folder was listed
            count += 1
            if oldest is None or sent < oldest:
                oldest = sent
    return count, oldest


def check_inbox_health(
    project_dir: Path,
    now_fn: Optional[Callable[[], dt.datetime]] = None,
) -> DoctorCategory:
    """Check per-agent inbox directories and message staleness."""
    cat = DoctorCategory(name="Inbox Health")
    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return cat

    now = now_fn() if now_fn is not None else dt.datetime.now(dt.timezone.utc)
    for agent_dir in sorted(agents_dir.iterdir()):
        if not is_agent_dir(agent_dir):
            continue
        agent_name = agent_dir.name
        inbox_dir = agent_dir / "inbox"
        if not inbox_dir.is_dir():
            cat.results.append(DoctorResult(
                name=f"{agent_name}/inbox",
                severity=Severity.warn,
                message=f"{agent_name}/inbox — directory missing",
                fix_hint=f"mkdir -p {inbox_dir}",
                fixable="mkdir_inbox",
            ))
            continue

        count, oldest = _count_inbox_messages(inbox_dir)
        if count == 0:
            cat.results.append(DoctorResult(
                name=f"{agent_name}/inbox",
                severity=Severity.ok,
                message=f"{agent_name}/inbox — empty",
            ))
        elif oldest is not None:
            age_hours = (now - oldest).total_seconds() / 3600
            if age_hours > STALE_INBOX_HOURS:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/inbox",
                    severity=Severity.warn,
                    message=f"{agent_name}/inbox — {count} message(s), oldest {int(age_hours)}h stale",
                    fix_hint="Process or archive stale inbox messages",
                ))
            else:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/inbox",
                    severity=Severity.ok,
                    message=f"{agent_name}/inbox — {count} message(s)",
                ))
        else:
            cat.results.append(DoctorResult(
                name=f"{agent_name}/inbox",
                severity=Severity.ok,
                message=f"{agent_name}/inbox — {count} message(s)",
            ))

    return cat


# ── Category 4: Schemas ──────────────────────────────────────────────────


def check_schemas(
    project_dir: Path,
    yaml_loader: Optional[Any] = None,
) -> DoctorCategory:
    """Validate YAML files in packets/ and status.yaml files."""
    cat = DoctorCategory(name="Schemas")

    loader = yaml_loader
    if loader is None:
        loader = _bounded_loader()

    if loader is None:
        cat.results.append(DoctorResult(
            name="yaml-loader",
            severity=Severity.skip,
            message="YAML validation skipped — pyyaml not available",
            fix_hint="Install: pip install pyyaml",
        ))
        return cat

    # Validate packets/ YAML
    packets_dir = project_dir / "packets"
    if packets_dir.is_dir():
        yaml_files = [
            f for f in sorted(packets_dir.rglob("*"))
            if f.is_file() and f.suffix in YAML_EXTENSIONS
        ]
        errors: List[str] = []
        for yf in yaml_files:
            try:
                loader(yf.read_text(encoding="utf-8"))
            except Exception as exc:
                rel = yf.relative_to(project_dir)
                errors.append(f"{rel}: {exc}")

        if errors:
            cat.results.append(DoctorResult(
                name="packets-yaml",
                severity=Severity.error,
                message=f"packets/ — {len(errors)} invalid YAML file(s): {errors[0]}",
            ))
        elif yaml_files:
            cat.results.append(DoctorResult(
                name="packets-yaml",
                severity=Severity.ok,
                message=f"packets/ — {len(yaml_files)} YAML file(s) valid",
            ))

    # Validate status.yaml files
    agents_dir = project_dir / "agents"
    if agents_dir.is_dir():
        for agent_dir in sorted(agents_dir.iterdir()):
            if not is_agent_dir(agent_dir):
                continue
            status_file = agent_dir / "status.yaml"
            if not status_file.is_file():
                continue
            agent_name = agent_dir.name
            try:
                data = loader(read_status_bounded(status_file))
                errs = _validate_status_data(data, agent_name)
                if errs:
                    cat.results.append(DoctorResult(
                        name=f"{agent_name}/status.yaml",
                        severity=Severity.error,
                        message=f"{agent_name}/status.yaml — {'; '.join(errs)}",
                    ))
                else:
                    cat.results.append(DoctorResult(
                        name=f"{agent_name}/status.yaml",
                        severity=Severity.ok,
                        message=f"{agent_name}/status.yaml — valid",
                    ))
            except Exception as exc:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/status.yaml",
                    severity=Severity.error,
                    message=f"{agent_name}/status.yaml — parse error: {exc}",
                ))

    return cat


def _validate_status_data(data: Any, agent_name: str) -> List[str]:
    """Validate a parsed status.yaml against the protocol schema."""
    errors: List[str] = []
    if not isinstance(data, dict):
        return ["root must be a YAML mapping"]

    # Required fields
    required = ("runtime", "status", "capabilities", "updated_at")
    for key in required:
        if key not in data:
            errors.append(f"missing required field '{key}'")

    runtime = data.get("runtime")
    if runtime is not None and str(runtime) not in VALID_RUNTIMES:
        errors.append(f"runtime '{runtime}' not in {sorted(VALID_RUNTIMES)}")

    status = data.get("status")
    if status is not None and str(status) not in VALID_STATUSES:
        errors.append(f"status '{status}' not in {sorted(VALID_STATUSES)}")

    caps = data.get("capabilities")
    if caps is not None:
        if not isinstance(caps, list):
            errors.append("capabilities must be a list")
        else:
            unknown = [c for c in caps if str(c) not in CANONICAL_CAPABILITIES]
            if unknown:
                errors.append(f"unknown capabilities: {unknown}")

    updated_at = data.get("updated_at")
    if updated_at is not None:
        try:
            _parse_utc(updated_at)
        except ValueError:
            errors.append(f"updated_at '{updated_at}' is not valid ISO 8601 UTC")

    return errors


# ── Category 4b: Autonomy Config ─────────────────────────────────────────


def validate_autonomy_config_data(data: Any) -> List[str]:
    """Validate agents/<receiver>/config.yaml autonomy settings.

    A config with no ``autonomy`` block preserves the same conservative
    ``always_pause`` default as an absent config file. This lets independent
    settings such as message signing be enabled without changing receiver
    autonomy.
    """
    errors: List[str] = []
    if not isinstance(data, dict):
        return ["root must be a YAML mapping"]

    if "autonomy" not in data:
        return []

    autonomy = data["autonomy"]
    if not isinstance(autonomy, dict):
        return ["field 'autonomy' must be a mapping"]

    mode = autonomy.get("default_mode")
    if mode is None:
        errors.append("autonomy.default_mode is required")
    elif str(mode) not in VALID_AUTONOMY_MODES:
        errors.append(
            "autonomy.default_mode must be one of: "
            f"{', '.join(sorted(VALID_AUTONOMY_MODES))}"
        )

    thresholds = autonomy.get("auto_review_thresholds")
    if thresholds is None:
        if mode == "auto_review":
            errors.append(
                "autonomy.auto_review_thresholds is required when default_mode is auto_review"
            )
    elif not isinstance(thresholds, dict):
        errors.append("autonomy.auto_review_thresholds must be a mapping")
    else:
        for key in sorted(AUTONOMY_THRESHOLD_NUMERIC_KEYS):
            value = thresholds.get(key)
            if value is None:
                errors.append(f"autonomy.auto_review_thresholds.{key} is required")
                continue
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                errors.append(
                    f"autonomy.auto_review_thresholds.{key} must be a non-negative integer"
                )
        for key in sorted(AUTONOMY_THRESHOLD_POLICY_KEYS):
            value = thresholds.get(key)
            if value is None:
                errors.append(f"autonomy.auto_review_thresholds.{key} is required")
                continue
            allowed = (
                AUTONOMY_EXTERNAL_SIDE_EFFECT_ACTIONS
                if key == "external_side_effects"
                else AUTONOMY_POLICY_ACTIONS
            )
            if str(value) not in allowed:
                errors.append(
                    f"autonomy.auto_review_thresholds.{key} must be one of: "
                    f"{', '.join(sorted(allowed))}"
                )

    allow_without_profile = autonomy.get("allow_without_task_profile", [])
    if allow_without_profile is None:
        allow_without_profile = []
    if not isinstance(allow_without_profile, list):
        errors.append("autonomy.allow_without_task_profile must be a list")
    else:
        try:
            from validate_message import ALLOWED_TYPES
        except Exception:  # pragma: no cover - defensive for unusual installs
            ALLOWED_TYPES = set()  # type: ignore[assignment]
        for item in allow_without_profile:
            msg_type = str(item)
            if ALLOWED_TYPES and msg_type not in ALLOWED_TYPES:
                errors.append(
                    "autonomy.allow_without_task_profile contains unknown "
                    f"message type '{msg_type}'"
                )

    if "trusted_senders" in autonomy:
        errors.append(
            "autonomy.trusted_senders is not supported; sender trust is messenger-bound"
        )

    if not isinstance(autonomy.get("allow_private_reviews", False), bool):
        errors.append("autonomy.allow_private_reviews must be a boolean")

    private_repos = autonomy.get("private_repo_allowlist", [])
    if private_repos is None:
        private_repos = []
    if not isinstance(private_repos, list):
        errors.append("autonomy.private_repo_allowlist must be a list")
    else:
        for repo in private_repos:
            if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
                errors.append(
                    "autonomy.private_repo_allowlist entries must use owner/repo"
                )

    continuation_grants = autonomy.get("continuation_grants", {})
    if continuation_grants is None:
        continuation_grants = {}
    if not isinstance(continuation_grants, dict):
        errors.append("autonomy.continuation_grants must be a mapping")
    else:
        enabled = continuation_grants.get("enabled", False)
        if not isinstance(enabled, bool):
            errors.append("autonomy.continuation_grants.enabled must be a boolean")

    return errors


def _trusted_script_results(
    project: str, agent_name: str, data: Any
) -> List[DoctorResult]:
    """Diagnose the receiver's ``envelope.trusted_scripts`` block.

    A malformed entry is an error (the compiler fails the envelope closed on
    it); a pinned file that is missing, unreadable or no longer hashes to
    its pin is a warning (refresh the pin with ``oacp trust pin-script``).
    An absent block adds nothing. Doctor diagnoses; the compiler validates
    the block, and no runtime adapter consults a pin.
    """
    if not isinstance(data, dict) or data.get("envelope") is None:
        return []
    name = f"{agent_name}/envelope.trusted_scripts"
    try:
        import envelope_compiler
    except ImportError:  # pragma: no cover - packaging guard
        return [DoctorResult(
            name=name,
            severity=Severity.skip,
            message=f"{name} — check skipped; envelope_compiler unavailable",
        )]
    try:
        pins = envelope_compiler.trusted_scripts(data)
    except envelope_compiler.EnvelopeCompileError as exc:
        return [DoctorResult(
            name=name,
            severity=Severity.error,
            message=f"{name} — {exc}",
            fix_hint=(
                "Fix the entry, then re-sign: "
                + shlex.join([
                    "oacp", "trust", "sign-policy",
                    "--project", project, "--agent", agent_name,
                ])
            ),
        )]
    findings: List[DoctorResult] = []
    current = 0
    for pin in pins:
        label = f"{name}[{pin['path']}]"
        # A new pin replaces the list of names, so each one has to be given again.
        repin = shlex.join([
            "oacp", "trust", "pin-script", pin["path"],
            "--project", project, "--agent", agent_name,
            *(part for name in pin["env"] for part in ("--env", name)),
        ])
        path = Path(os.path.expanduser(pin["path"]))
        if not path.is_file():
            findings.append(DoctorResult(
                name=label,
                severity=Severity.warn,
                message=f"{name} — pinned script missing: {pin['path']}",
                fix_hint=f"Restore the file and re-pin ({repin}), or drop the entry",
            ))
            continue
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            findings.append(DoctorResult(
                name=label,
                severity=Severity.warn,
                message=f"{name} — pinned script unreadable: {pin['path']} ({exc})",
            ))
            continue
        if digest != pin["sha256"]:
            findings.append(DoctorResult(
                name=label,
                severity=Severity.warn,
                message=(
                    f"{name} — stale pin: {pin['path']} no longer matches its "
                    "sha256"
                ),
                fix_hint=f"Review the change, then re-pin: {repin}",
            ))
            continue
        current += 1
    summary = DoctorResult(
        name=name,
        severity=Severity.ok if not findings else Severity.warn,
        message=f"{name} — {current} of {len(pins)} pin(s) current",
    )
    return [summary, *findings]


def _policy_file_exists(project_dir: Path, policy_path: str) -> bool:
    """Whether a decision record's policy file is there, also after a move.

    The record names the file as it was called then. When the OACP home has
    moved, the same file is below this project.
    """
    if (project_dir / policy_path).is_file():
        return True
    parts = Path(policy_path).parts
    return any(
        parts[index:index + 2] == ("projects", project_dir.name)
        and project_dir.joinpath(*parts[index + 2:]).is_file()
        for index in range(len(parts) - 2)
    )


def check_autonomy(
    project_dir: Path,
    yaml_loader: Optional[Any] = None,
) -> DoctorCategory:
    """Validate receiver autonomy config and audit paths."""
    cat = DoctorCategory(name="Autonomy")
    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return cat

    loader = yaml_loader
    if loader is None:
        loader = _bounded_loader()

    for agent_dir in sorted(agents_dir.iterdir()):
        if not is_agent_dir(agent_dir):
            continue
        agent_name = agent_dir.name
        audit_dir = agent_dir / "audit" / "autonomy_decisions"
        if audit_dir.is_dir():
            cat.results.append(DoctorResult(
                name=f"{agent_name}/audit/autonomy_decisions",
                severity=Severity.ok,
                message=f"{agent_name}/audit/autonomy_decisions — present",
            ))
        else:
            cat.results.append(DoctorResult(
                name=f"{agent_name}/audit/autonomy_decisions",
                severity=Severity.warn,
                message=f"{agent_name}/audit/autonomy_decisions — missing",
                fix_hint=f"mkdir -p {audit_dir}",
            ))

        config_file = agent_dir / "config.yaml"
        if not config_file.is_file():
            cat.results.append(DoctorResult(
                name=f"{agent_name}/config.yaml",
                severity=Severity.ok,
                message=f"{agent_name}/config.yaml — absent; defaults to always_pause",
            ))
        elif loader is None:
            cat.results.append(DoctorResult(
                name=f"{agent_name}/config.yaml",
                severity=Severity.skip,
                message=f"{agent_name}/config.yaml — validation skipped; pyyaml not available",
                fix_hint="Install: pip install pyyaml",
            ))
        else:
            try:
                data = loader(config_file.read_text(encoding="utf-8"))
                errs = validate_autonomy_config_data(data)
            except Exception as exc:
                errs = [f"parse error: {exc}"]
            if errs:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/config.yaml",
                    severity=Severity.error,
                    message=f"{agent_name}/config.yaml — {'; '.join(errs)}",
                ))
            else:
                autonomy_suffix = (
                    "; autonomy absent, defaults to always_pause"
                    if isinstance(data, dict) and "autonomy" not in data
                    else ""
                )
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/config.yaml",
                    severity=Severity.ok,
                    message=(
                        f"{agent_name}/config.yaml — valid{autonomy_suffix}"
                    ),
                ))
                cat.results.extend(_trusted_script_results(project_dir.name, agent_name, data))

        # Policy-file authorization status: doctor diagnoses, the
        # authorized loaders are the enforcement. An invalid signature is
        # an error here because every consumer will fail closed on it.
        try:
            import policy_signing
        except ImportError:  # pragma: no cover - packaging guard
            policy_signing = None  # type: ignore[assignment]
        if policy_signing is not None:
            policy_targets = (
                (config_file, policy_signing.POLICY_KIND_RECEIVER_CONFIG),
                (
                    agent_dir / "trust" / "allowed_signers.yaml",
                    policy_signing.POLICY_KIND_ALLOWED_SIGNERS,
                ),
            )
            for target, kind in policy_targets:
                if not target.is_file():
                    continue
                rel = f"{agent_name}/{target.relative_to(agent_dir)}"
                try:
                    auth = policy_signing.verify_policy_file(
                        target,
                        project_dir.parent.parent,
                        receiver=agent_name,
                        kind=kind,
                    )
                except Exception as exc:
                    cat.results.append(DoctorResult(
                        name=f"{rel}:policy-auth",
                        severity=Severity.error,
                        message=f"{rel} — policy authorization check failed: {exc}",
                    ))
                    continue
                status = auth["status"]
                if status == policy_signing.POLICY_STATUS_VERIFIED:
                    cat.results.append(DoctorResult(
                        name=f"{rel}:policy-auth",
                        severity=Severity.ok,
                        message=(
                            f"{rel} — policy signature verified "
                            f"(signer {auth['signer_agent']})"
                        ),
                    ))
                elif status == policy_signing.POLICY_STATUS_INVALID:
                    cat.results.append(DoctorResult(
                        name=f"{rel}:policy-auth",
                        severity=Severity.error,
                        message=(
                            f"{rel} — policy signature INVALID "
                            f"({auth['reason']}); loaders fail closed"
                        ),
                        fix_hint=(
                            f"oacp trust sign-policy --project {project_dir.name} "
                            f"--agent {agent_name}"
                        ),
                    ))
                elif status == policy_signing.POLICY_STATUS_UNSUPPORTED:
                    cat.results.append(DoctorResult(
                        name=f"{rel}:policy-auth",
                        severity=Severity.warn,
                        message=(
                            f"{rel} — policy signature present but "
                            "unverifiable (cryptography unavailable)"
                        ),
                        fix_hint="Install: pip install 'oacp-cli[crypto]'",
                    ))
                else:
                    cat.results.append(DoctorResult(
                        name=f"{rel}:policy-auth",
                        severity=Severity.ok,
                        message=f"{rel} — unsigned (bootstrap state)",
                    ))

        orphaned: List[str] = []
        if audit_dir.is_dir() and loader is not None:
            for event_file in sorted(audit_dir.glob("*.yaml")):
                if not event_file.is_file():
                    continue  # reading a named pipe would not end; the sweep reports it
                try:
                    event = loader(event_file.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(event, dict):
                    continue
                policy_path = str(event.get("policy_path") or "").strip()
                if policy_path and not _policy_file_exists(project_dir, policy_path):
                    orphaned.append(str(event_file.relative_to(project_dir)))
        if orphaned:
            cat.results.append(DoctorResult(
                name=f"{agent_name}/autonomy-policy-refs",
                severity=Severity.warn,
                message=(
                    f"{agent_name}/autonomy audit — {len(orphaned)} orphaned "
                    f"policy_ref(s): {_summarize_paths(orphaned)}"
                ),
            ))
        elif audit_dir.is_dir():
            cat.results.append(DoctorResult(
                name=f"{agent_name}/autonomy-policy-refs",
                severity=Severity.ok,
                message=f"{agent_name}/autonomy audit — no orphaned policy refs",
            ))

        # Audit-record integrity sweep: off-enum vocabulary, duplicate live
        # evaluations, paused-terminal shapes, and malformed human-outcome
        # blocks. Doctor diagnoses; the finalizer is the enforcement.
        try:
            import finalize_autonomy_record
        except ImportError:  # pragma: no cover - packaging guard
            finalize_autonomy_record = None  # type: ignore[assignment]
        if finalize_autonomy_record is not None and audit_dir.is_dir():
            report = finalize_autonomy_record.sweep_audit_dir(audit_dir)
            record_count = len(report["records"])
            error_files: List[str] = []
            advisory_files: List[str] = []
            # Harmless history is reported once per code below; a record
            # carrying only that stays out of the per-record advisory row so
            # real defects are not buried.
            harmless: Dict[str, int] = {}
            for name, findings in sorted(report["records"].items()):
                for code in {f["code"] for f in findings} & HARMLESS_AUDIT_ADVISORIES:
                    harmless[code] = harmless.get(code, 0) + 1
                severities = {
                    finding["severity"]
                    for finding in findings
                    if finding["code"] not in HARMLESS_AUDIT_ADVISORIES
                }
                if "error" in severities:
                    error_files.append(name)
                elif "advisory" in severities:
                    advisory_files.append(name)
            if error_files:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/autonomy-audit-integrity",
                    severity=Severity.error,
                    message=(
                        f"{agent_name}/autonomy audit — "
                        f"{len(error_files)}/{record_count} record(s) with "
                        f"integrity errors: {_summarize_paths(error_files)}"
                    ),
                    fix_hint=(
                        "oacp autonomy finalize <record> --validate "
                        "[--sweep] to list findings; close stale or "
                        "off-vocabulary records via supersession"
                    ),
                ))
            else:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/autonomy-audit-integrity",
                    severity=Severity.ok,
                    message=(
                        f"{agent_name}/autonomy audit — {record_count} "
                        "record(s) validated, no integrity errors"
                    ),
                ))
            duplicates = report["duplicate_groups"]
            if duplicates:
                grouped = [
                    f"{group['message_id']} ({len(group['files'])} live)"
                    for group in duplicates
                ]
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/autonomy-audit-duplicates",
                    severity=Severity.error,
                    message=(
                        f"{agent_name}/autonomy audit — duplicate live "
                        f"evaluation(s): {_summarize_paths(grouped)}"
                    ),
                    fix_hint=(
                        "oacp autonomy finalize <stale record> "
                        "--final-state superseded --superseded-by <live "
                        "evaluation_id>"
                    ),
                ))
            elif record_count:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/autonomy-audit-duplicates",
                    severity=Severity.ok,
                    message=(
                        f"{agent_name}/autonomy audit — one live evaluation "
                        "per message"
                    ),
                ))
            if advisory_files:
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/autonomy-audit-advisories",
                    severity=Severity.warn,
                    message=(
                        f"{agent_name}/autonomy audit — "
                        f"{len(advisory_files)} record(s) with advisory "
                        f"findings: {_summarize_paths(advisory_files)}"
                    ),
                ))
            for code, record_total in sorted(harmless.items()):
                cat.results.append(DoctorResult(
                    name=f"{agent_name}/autonomy-audit-legacy-advisories",
                    severity=Severity.ok,
                    message=(
                        f"{agent_name}/autonomy audit — {record_total} legacy "
                        f"record(s) with {code} (harmless history, never rewritten)"
                    ),
                ))

    return cat


# ── Category 5: Agent Registry ───────────────────────────────────────────


def check_agent_registry(
    oacp_dir: Path,
    yaml_loader: Optional[Any] = None,
) -> DoctorCategory:
    """Check that every project agent is present in the instance registry."""
    cat = DoctorCategory(name="Agent Registry")
    memberships = discover_project_memberships(oacp_dir)
    if not memberships:
        cat.results.append(DoctorResult(
            name="registry",
            severity=Severity.ok,
            message="No project agents found — registry is empty",
        ))
        return cat

    loader = yaml_loader
    if loader is None:
        loader = _bounded_loader()
    if loader is None:
        cat.results.append(DoctorResult(
            name="registry",
            severity=Severity.skip,
            message="Agent registry validation skipped — PyYAML unavailable",
            fix_hint="Install PyYAML to validate global agent profiles",
        ))
        return cat

    missing_count = 0
    for agent_name, expected_projects in memberships.items():
        profile_path = oacp_dir / "agents" / agent_name / "profile.yaml"
        if not profile_path.is_file():
            missing_count += 1
            cat.results.append(DoctorResult(
                name=f"{agent_name}/profile.yaml",
                severity=Severity.warn,
                message=(
                    f"{agent_name}/profile.yaml — missing from instance registry "
                    f"({len(expected_projects)} project membership(s))"
                ),
                fix_hint="Run: oacp agent sync",
            ))
            continue

        try:
            data = loader(profile_path.read_text(encoding="utf-8"))
        except Exception as exc:
            cat.results.append(DoctorResult(
                name=f"{agent_name}/profile.yaml",
                severity=Severity.error,
                message=f"{agent_name}/profile.yaml — invalid YAML: {exc}",
                fix_hint="Repair the profile; doctor will not overwrite identity fields",
            ))
            continue
        if not isinstance(data, dict):
            cat.results.append(DoctorResult(
                name=f"{agent_name}/profile.yaml",
                severity=Severity.error,
                message=f"{agent_name}/profile.yaml — top level must be a mapping",
                fix_hint="Repair the profile; doctor will not overwrite identity fields",
            ))
            continue

        registered = data.get("projects")
        if not isinstance(registered, list) or not all(
            isinstance(project, str) for project in registered
        ):
            cat.results.append(DoctorResult(
                name=f"{agent_name}/projects",
                severity=Severity.error,
                message=f"{agent_name}/profile.yaml — projects must be a list of strings",
                fix_hint="Repair projects, then run: oacp agent sync",
            ))
            continue

        missing_projects = [
            project for project in expected_projects if project not in registered
        ]
        if missing_projects:
            missing_count += 1
            cat.results.append(DoctorResult(
                name=f"{agent_name}/projects",
                severity=Severity.warn,
                message=(
                    f"{agent_name}/profile.yaml — missing memberships: "
                    f"{', '.join(missing_projects)}"
                ),
                fix_hint="Run: oacp agent sync",
            ))

    if missing_count == 0 and not any(
        result.severity == Severity.error for result in cat.results
    ):
        cat.results.append(DoctorResult(
            name="registry",
            severity=Severity.ok,
            message=(
                f"{len(memberships)} agent(s), "
                f"{sum(len(projects) for projects in memberships.values())} "
                "project membership(s) — registered"
            ),
        ))
    return cat


# ── Category 6: Agent Status ─────────────────────────────────────────────


def _is_empty_file(path: Path) -> bool:
    """True for a file cut off to nothing, not for one with anybody's content."""
    try:
        return not read_status_bounded(path).strip()
    except (OSError, ValueError):
        return False


def check_agent_status(
    project_dir: Path,
    yaml_loader: Optional[Any] = None,
    now_fn: Optional[Callable[[], dt.datetime]] = None,
) -> DoctorCategory:
    """Check status.yaml presence and staleness per agent."""
    cat = DoctorCategory(name="Agent Status")
    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return cat

    now = now_fn() if now_fn is not None else dt.datetime.now(dt.timezone.utc)

    loader = yaml_loader
    if loader is None:
        loader = _bounded_loader()

    for agent_dir in sorted(agents_dir.iterdir()):
        if not is_agent_dir(agent_dir):
            continue
        agent_name = agent_dir.name
        status_file = agent_dir / "status.yaml"

        if not status_file.is_file():
            cat.results.append(DoctorResult(
                name=f"{agent_name}/status.yaml",
                severity=Severity.warn,
                message=f"{agent_name}/status.yaml — not found",
                fix_hint="Create status.yaml from templates/agent_status.template.yaml",
                fixable="create_status",
            ))
            continue

        if _is_empty_file(status_file):
            cat.results.append(DoctorResult(
                name=f"{agent_name}/status.yaml",
                severity=Severity.warn,
                message=f"{agent_name}/status.yaml — empty",
                fix_hint=(
                    "An interrupted write can leave it like this. Recreate it: "
                    + shlex.join(["oacp", "doctor", "--project", project_dir.name, "--fix"])
                ),
                fixable="create_status",
            ))
            continue

        # Check staleness via updated_at field
        if loader is not None:
            try:
                data = loader(read_status_bounded(status_file))
                if isinstance(data, dict):
                    updated_at = data.get("updated_at")
                    if updated_at:
                        ts = _parse_utc(updated_at)
                        age_hours = (now - ts).total_seconds() / 3600
                        if age_hours > STALE_STATUS_HOURS:
                            cat.results.append(DoctorResult(
                                name=f"{agent_name}/status.yaml",
                                severity=Severity.warn,
                                message=(
                                    f"{agent_name}/status.yaml — stale "
                                    f"(updated {int(age_hours)}h ago)"
                                ),
                                fix_hint=(
                                    "Normal when the agent is idle or doesn't "
                                    "keep this file"
                                ),
                                fixable="update_status",
                            ))
                            continue
            except Exception:
                pass  # Schema errors caught in check_schemas

        cat.results.append(DoctorResult(
            name=f"{agent_name}/status.yaml",
            severity=Severity.ok,
            message=f"{agent_name}/status.yaml — present",
        ))

    return cat


# ── Category 6: Trust Root ───────────────────────────────────────────────


def _configured_enforce_receivers(
    project_dir: Path,
    *,
    yaml_loader: Optional[Any] = None,
) -> List[str]:
    """Return receivers that explicitly configure signing enforcement."""
    loader = yaml_loader
    if loader is None:
        loader = _bounded_loader()
    if loader is None:
        return []

    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return []

    receivers: List[str] = []
    for agent_dir in sorted(agents_dir.iterdir()):
        config_path = agent_dir / "config.yaml"
        if not is_agent_dir(agent_dir) or not config_path.is_file():
            continue
        try:
            import policy_signing

            config, _policy_auth, _raw = policy_signing.load_authorized_policy(
                config_path,
                project_dir.parent.parent,
                receiver=agent_dir.name,
                kind=policy_signing.POLICY_KIND_RECEIVER_CONFIG,
                project=project_dir.name,
            )
        except ImportError:  # pragma: no cover - packaging guard
            try:
                config = loader(config_path.read_text(encoding="utf-8"))
            except Exception:
                continue  # Schema checks report malformed configs separately.
        except policy_signing.PolicyAuthError:
            # Unauthorized bytes must not drive readiness — and an
            # unauthorized config cannot prove it does NOT enforce, so
            # readiness escalates conservatively (the per-receiver
            # policy-auth check reports the failure itself).
            receivers.append(agent_dir.name)
            continue
        except Exception:
            continue  # Schema checks report malformed configs separately.
        if not isinstance(config, dict):
            continue
        signing = config.get("signing")
        if not isinstance(signing, dict):
            continue
        mode = signing.get("verify_mode")
        if isinstance(mode, str) and mode.strip().lower() == "enforce":
            receivers.append(agent_dir.name)
    return receivers


def _trust_completeness(project_dir: Path) -> Optional[Dict[str, Any]]:
    """Count both gap directions for every locally profiled receiver."""
    try:
        from message_verify import ALLOWED_SIGNERS_RELPATH
        from trust_root import (
            CATALOG_RELPATH,
            TrustRootError,
            _load_pins_authorized,
            load_catalog,
            receiver_pin_gaps,
        )
    except ImportError:  # pragma: no cover - packaging guard
        return None

    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return None

    try:
        catalog = load_catalog(project_dir / CATALOG_RELPATH)
    except TrustRootError:
        return None  # The canonical drift report emits the blocking detail.

    receiver_count = 0
    catalog_to_pin = 0
    pin_to_catalog = 0
    receiver_gaps: Dict[str, Dict[str, int]] = {}
    for agent_dir in sorted(agents_dir.iterdir()):
        if not is_agent_dir(agent_dir):
            continue
        pins_path = agent_dir / ALLOWED_SIGNERS_RELPATH
        # Legacy workspaces may retain bare agent directories that were never
        # configured as receivers. A receiver config or trust pins is the
        # local profile signal; do not turn dormant directory stubs into
        # enforce-readiness requirements.
        if not (agent_dir / "config.yaml").is_file() and not pins_path.is_file():
            continue
        try:
            # Authorized read: completeness severity is a readiness input,
            # so unauthorized pin bytes must not feed it.
            pins = _load_pins_authorized(
                pins_path, project_dir=project_dir, receiver=agent_dir.name
            )
        except TrustRootError:
            continue  # The canonical drift report emits the blocking detail.

        receiver_count += 1
        catalog_gap_kids, pin_gap_kids = receiver_pin_gaps(
            catalog,
            pins,
            agent_dir.name,
        )
        receiver_catalog_to_pin = len(catalog_gap_kids)
        receiver_pin_to_catalog = len(pin_gap_kids)
        catalog_to_pin += receiver_catalog_to_pin
        pin_to_catalog += receiver_pin_to_catalog
        receiver_gaps[agent_dir.name] = {
            "catalog_to_pin": receiver_catalog_to_pin,
            "pin_to_catalog": receiver_pin_to_catalog,
        }

    return {
        "receiver_count": receiver_count,
        "catalog_to_pin": catalog_to_pin,
        "pin_to_catalog": pin_to_catalog,
        "receiver_gaps": receiver_gaps,
    }


def check_trust(
    project_dir: Path,
    yaml_loader: Optional[Any] = None,
) -> DoctorCategory:
    """Check catalog-vs-pins drift for the project's signing trust root.

    Zero-authority semantics: an unpinned catalog
    identity is the normal resting state; a *pinned* identity missing from
    the catalog, or an entry whose kid is not the thumbprint of its jwk,
    is the drift this check reports.
    """
    cat = DoctorCategory(name="Trust Root")
    try:
        from trust_root import DRIFT_ERROR, DRIFT_WARN, drift_report, has_trust_root
    except ImportError as exc:  # pragma: no cover - packaging guard
        cat.results.append(DoctorResult(
            name="trust-root",
            severity=Severity.skip,
            message=f"trust_root module unavailable: {exc}",
        ))
        return cat

    if not has_trust_root(project_dir):
        cat.results.append(DoctorResult(
            name="trust-root",
            severity=Severity.skip,
            message="no trust files — message signing not in use for this project",
            fix_hint="Opt in with `oacp trust keygen` + `oacp trust import`",
        ))
        return cat

    severity_map = {DRIFT_ERROR: Severity.error, DRIFT_WARN: Severity.warn}
    for finding in drift_report(project_dir):
        severity = severity_map.get(finding["severity"], Severity.ok)
        fix_hint = None
        if finding["code"] == "pin-not-in-catalog":
            fix_hint = (
                "Re-import the stub with `oacp trust import` to record the "
                "identity, or remove the pin"
            )
        elif finding["code"] == "catalog-not-pinned":
            fix_hint = (
                "Pin with `oacp trust import <stub> --project <name> "
                "--agent <receiver>`, or leave unpinned if this receiver "
                "should not trust that identity"
            )
        elif severity is Severity.error:
            fix_hint = "Inspect with `oacp trust list --project <name>`"
        cat.results.append(DoctorResult(
            name=f"trust-{finding['code']}",
            severity=severity,
            message=finding["message"],
            fix_hint=fix_hint,
        ))

    completeness = _trust_completeness(project_dir)
    if completeness is not None:
        catalog_to_pin = completeness["catalog_to_pin"]
        pin_to_catalog = completeness["pin_to_catalog"]
        gap_count = catalog_to_pin + pin_to_catalog
        enforce_receivers = _configured_enforce_receivers(
            project_dir,
            yaml_loader=yaml_loader,
        )
        severity = Severity.ok
        if gap_count:
            severity = Severity.error if enforce_receivers else Severity.warn
        enforcement_note = ""
        if gap_count and enforce_receivers:
            enforcement_note = (
                "; blocking because verify_mode=enforce is configured for "
                + ", ".join(enforce_receivers)
            )
        receiver_note = ""
        receiver_gaps = completeness["receiver_gaps"]
        if receiver_gaps:
            receiver_note = "; per receiver: " + "; ".join(
                f"{receiver}={counts['catalog_to_pin'] + counts['pin_to_catalog']} "
                f"gap(s) ({counts['catalog_to_pin']} catalog-to-pin, "
                f"{counts['pin_to_catalog']} pin-to-catalog)"
                for receiver, counts in receiver_gaps.items()
            )
        cat.results.append(DoctorResult(
            name="trust-pin-completeness",
            severity=severity,
            message=(
                f"pin completeness — {gap_count} gap(s) across "
                f"{completeness['receiver_count']} receiver(s): "
                f"{catalog_to_pin} catalog-to-pin, "
                f"{pin_to_catalog} pin-to-catalog{enforcement_note}"
                f"{receiver_note}"
            ),
            fix_hint=(
                "Run the pre-enforce re-pin sweep for peer catalog identities; "
                "re-import or revoke active pins absent from the catalog"
                if gap_count
                else ""
            ),
        ))
    return cat


def _summarize_paths(paths: List[str], *, limit: int = 3) -> str:
    if not paths:
        return ""
    shown = ", ".join(paths[:limit])
    if len(paths) > limit:
        shown += f", +{len(paths) - limit} more"
    return shown


def run_doctor(
    *,
    project: Optional[str] = None,
    oacp_dir: Path,
    runner: DoctorRunner = run_command,
    yaml_loader: Optional[Any] = None,
    which_fn: WhichFn = shutil.which,
    now_fn: Optional[Callable[[], dt.datetime]] = None,
) -> List[DoctorCategory]:
    """Run all doctor checks and return categorized results."""
    categories: List[DoctorCategory] = []

    # Always run environment checks
    categories.append(check_environment(runner=runner, which_fn=which_fn))

    if (oacp_dir / "projects").is_dir():
        categories.append(check_agent_registry(oacp_dir, yaml_loader=yaml_loader))

    # Workspace checks require a project
    if project:
        try:
            validate_project_name(project)
        except ValueError as exc:
            categories.append(DoctorCategory(name="Workspace", results=[DoctorResult(
                name="project-name", severity=Severity.error, message=str(exc),
            )]))
            return categories
        project_dir = oacp_dir / "projects" / project
        if not project_dir.is_dir():
            ws_cat = DoctorCategory(name="Workspace")
            ws_cat.results.append(DoctorResult(
                name="project-dir",
                severity=Severity.error,
                message=f"Project directory not found: {project_dir}",
                fix_hint=f"Run: oacp init {project}",
            ))
            categories.append(ws_cat)
        else:
            categories.append(check_workspace(project_dir))
            categories.append(check_inbox_health(project_dir, now_fn=now_fn))
            categories.append(check_schemas(project_dir, yaml_loader=yaml_loader))
            categories.append(check_autonomy(project_dir, yaml_loader=yaml_loader))
            categories.append(check_agent_status(project_dir, yaml_loader=yaml_loader, now_fn=now_fn))
            categories.append(check_trust(project_dir, yaml_loader=yaml_loader))

    return categories


def has_errors(categories: List[DoctorCategory]) -> bool:
    """Return True if any result has error severity."""
    return any(
        r.severity == Severity.error
        for cat in categories
        for r in cat.results
    )


# ── Output ────────────────────────────────────────────────────────────────


def _use_color() -> bool:
    """Check if stdout supports color."""
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _plain(text: str) -> str:
    """*text* without what another agent's file could do to a terminal or to this report."""
    lines = text.split("\n")
    shown = [
        "".join(
            "?" if unicodedata.category(char) in {"Cc", "Cf", "Cs", "Zl", "Zp"} else char
            for char in line[:1000]
        ) + ("..." if len(line) > 1000 else "")
        for line in lines[:20]
    ]
    if len(lines) > 20:
        shown.append("...")
    return "\n        | ".join(shown)  # no line of our own starts like this, not even a hint


def _write_report(
    categories: List[DoctorCategory],
    fh: Any,
    *,
    color: bool = False,
    fixed: Optional[List[str]] = None,
) -> None:
    """Write flutter-doctor-style report to a file handle."""
    if fixed:
        fh.write("Auto-fixed:\n")
        for desc in fixed:
            fh.write(f"  - {_plain(desc)}\n")
        fh.write("\n")
    for i, cat in enumerate(categories):
        if i > 0:
            fh.write("\n")
        cat_sev = cat.worst_severity
        sym = SEVERITY_SYMBOL[cat_sev]
        if color:
            c = SEVERITY_COLOR[cat_sev]
            fh.write(f"{c}{sym}{COLOR_RESET} {cat.name}\n")
        else:
            fh.write(f"{sym} {cat.name}\n")

        for result in cat.results:
            sym = SEVERITY_SYMBOL[result.severity]
            if color:
                c = SEVERITY_COLOR[result.severity]
                fh.write(f"    {c}{sym}{COLOR_RESET} {_plain(result.message)}\n")
            else:
                fh.write(f"    {sym} {_plain(result.message)}\n")
            if result.fix_hint and result.severity in (Severity.error, Severity.warn, Severity.skip):
                hint_prefix = "        "
                if color:
                    fh.write(f"{hint_prefix}\033[2m{_plain(result.fix_hint)}{COLOR_RESET}\n")
                else:
                    fh.write(f"{hint_prefix}{_plain(result.fix_hint)}\n")

    errs = has_errors(categories)
    fh.write("\n")
    if errs:
        msg = "Doctor found issues that need attention."
        fh.write(f"\033[31m{msg}{COLOR_RESET}\n" if color else f"{msg}\n")
    else:
        msg = "No issues found."
        fh.write(f"\033[32m{msg}{COLOR_RESET}\n" if color else f"{msg}\n")


def print_report(categories: List[DoctorCategory], *, fixed: Optional[List[str]] = None) -> None:
    """Print flutter-doctor-style report to stdout."""
    _write_report(categories, sys.stdout, color=_use_color(), fixed=fixed)


def _build_json(categories: List[DoctorCategory], *, fixed: Optional[List[str]] = None) -> Dict[str, Any]:
    """Build JSON-serializable dict from categories."""
    output: Dict[str, Any] = {
        "has_errors": has_errors(categories),
        "fixed": fixed or [],
        "categories": [],
    }
    for cat in categories:
        cat_dict: Dict[str, Any] = {
            "name": cat.name,
            "worst_severity": cat.worst_severity.value,
            "results": [],
        }
        for r in cat.results:
            result_dict: Dict[str, Any] = {
                "name": r.name,
                "severity": r.severity.value,
                "message": r.message,
            }
            if r.fix_hint:
                result_dict["fix_hint"] = r.fix_hint
            cat_dict["results"].append(result_dict)
        output["categories"].append(cat_dict)
    return output


def print_json(categories: List[DoctorCategory], *, fixed: Optional[List[str]] = None) -> None:
    """Print machine-readable JSON output to stdout."""
    print(json.dumps(_build_json(categories, fixed=fixed), indent=2))


# ── Fix ───────────────────────────────────────────────────────────────────


def _bundled_status_template() -> Optional[str]:
    """Text of the bundled ``agent_status.template.yaml``: the repo copy on a
    checkout, the packaged ``oacp/_templates/`` copy on a wheel install, or
    ``None`` when neither exists (the fix is skipped with a hint, never a
    crash)."""
    try:
        with _template_path("agent_status.template.yaml") as path:
            if path.is_file():
                return path.read_text(encoding="utf-8")
    except Exception:
        return None
    return None


def _status_from_template(content: str, runtime: str, *, bundled: bool) -> str:
    """The template's text as the first status of an agent with this *runtime*."""
    def put(key: str, value: str, text: str) -> str:
        return re.sub(rf"^{key}:.*$", f"{key}: {value}", text, flags=re.MULTILINE)

    # The model and capabilities in our own template are a Claude example. A
    # home's own template keeps all but the runtime and the date.
    if bundled:
        content = put("model", "unknown", content)
        capabilities = _runtime_capabilities(runtime)
        if capabilities is not None:
            content = re.sub(
                r"^capabilities:.*\n(?:[ ]*- .*\n)*",
                "capabilities:"
                + ("".join(f"\n  - {name}" for name in capabilities) or " []")
                + "\n",
                content,
                flags=re.MULTILINE,
            )
    content = put("runtime", runtime, content)
    return content.replace(
        'updated_at: "2026-02-16T20:00:00Z"', f'updated_at: "{utc_now_iso()}"'
    )


def _runtime_capabilities(runtime: str) -> Optional[List[str]]:
    """The default capabilities of a runtime, or None when they can't be read."""
    yaml_mod = _try_yaml_import()
    if yaml_mod is None:
        return None
    try:
        with _template_path("runtime_capabilities.yaml") as path:
            defaults = yaml_mod.safe_load(path.read_text(encoding="utf-8"))
    except OSError:
        return None
    return list(defaults.get(runtime, {}).get("capabilities", []))


def _declared_runtime(oacp_dir: Path, project_dir: Path, agent_name: str) -> str:
    """The runtime an agent's card or global profile names, else its own name."""
    loader = _bounded_loader()
    for path in (
        project_dir / "agents" / agent_name / "agent_card.yaml",
        oacp_dir / "agents" / agent_name / "profile.yaml",
    ):
        if loader is None:
            break
        try:
            runtime = loader(read_status_bounded(path)).get("runtime")
        except Exception:
            continue  # missing or damaged, which other checks report
        if isinstance(runtime, str) and runtime in VALID_RUNTIMES - {"unknown"}:
            return runtime
    return agent_name if agent_name in VALID_RUNTIMES else "unknown"


class _StatusChanged(Exception):
    """The agent saved its status file while doctor worked on it."""


def _read_status(status_file: Path) -> Optional[bytes]:
    """The file's bytes, or None when there is none; OSError when it is no file."""
    try:
        if not stat.S_ISREG(status_file.stat().st_mode):
            raise OSError("it is not a regular file")
        return status_file.read_bytes()
    except FileNotFoundError:
        return None


def _save_status(status_file: Path, content: str, *, expected: Optional[bytes]) -> None:
    """Put *content* in place of the *expected* bytes, or of no file for None.

    All or nothing: unlike a plain write this never truncates the file, so it
    raises OSError where the file can't be replaced in one step.
    """
    path = status_file.resolve()
    if expected is not None:
        old = path.stat()
        if old.st_nlink > 1:
            raise OSError("it has a second name (hard link), so it can't be replaced safely")
        if not os.access(path, os.W_OK):
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))
    temp_path = path.with_name(f".{path.name}.{os.urandom(4).hex()}.tmp")
    mode = 0o666 if expected is None else 0o600
    try:
        with open(
            temp_path, "x", encoding="utf-8", newline="",
            opener=lambda name, flags: os.open(name, flags, mode),
        ) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if expected is not None:
            new = temp_path.stat()
            if (new.st_uid, new.st_gid) != (old.st_uid, old.st_gid):
                os.chown(temp_path, old.st_uid, old.st_gid)
            _copy_file_access(path, temp_path)
            os.utime(temp_path)
        if _read_status(path) != expected:
            raise _StatusChanged
        if expected is None:
            try:
                os.link(temp_path, path)  # fails if there is a file by now
                return
            except FileExistsError:
                raise _StatusChanged from None
            except OSError:
                pass  # no hard links on this file system
        os.replace(temp_path, path)
    finally:
        temp_path.unlink(missing_ok=True)


def _write_status(
    result: DoctorResult,
    status_file: Path,
    make: Callable[[Optional[bytes]], Optional[str]],
) -> bool:
    """Replace the file by what *make* makes of its bytes; None leaves it alone."""
    try:
        expected = _read_status(status_file)
        content = make(expected)
        if content is None:
            return False
        _save_status(status_file, content, expected=expected)
    except _StatusChanged:
        result.fix_hint = "It changed while doctor ran, so --fix left it alone"
        return False
    except OSError as exc:
        result.severity = Severity.error  # else a failed --fix ends like a good one
        result.fix_hint = f"--fix could not write it: {exc.strerror or exc}"
        return False
    return True


def _status_errors(content: str, agent_name: str) -> List[str]:
    loader = _bounded_loader()
    if loader is None:
        return []
    try:
        return _validate_status_data(loader(content), agent_name)
    except Exception as exc:
        return [f"parse error: {exc}"]


def _renewed_status(raw: bytes) -> Optional[str]:
    """The file's text with updated_at set to now, or None when only a person can do it.

    Only a value on the same line as its key can be replaced as text.
    """
    loader = _bounded_loader()
    now_str = utc_now_iso()
    try:
        content = raw.decode("utf-8")
        renewed = re.sub(
            r"^updated_at:[^\r\n]*", f'updated_at: "{now_str}"', content, flags=re.MULTILINE
        )
        if loader is not None and loader(renewed) == {
            **loader(content), "updated_at": now_str
        }:
            return renewed
    except Exception:
        pass
    return None


def apply_fixes(
    categories: List[DoctorCategory],
    oacp_dir: Path,
    project: str,
) -> List[str]:
    """Apply auto-fixes for fixable results. Returns list of fix descriptions."""
    fixed: List[str] = []
    project_dir = oacp_dir / "projects" / project
    template_path = oacp_dir / "templates" / "agent_status.template.yaml"

    for cat in categories:
        for result in cat.results:
            if not result.fixable:
                continue

            # Extract agent name from result.name (e.g. "claude/inbox" → "claude")
            agent_name = result.name.split("/")[0]
            agent_dir = project_dir / "agents" / agent_name

            if result.fixable == "mkdir_inbox":
                inbox_dir = agent_dir / "inbox"
                inbox_dir.mkdir(parents=True, exist_ok=True)
                result.severity = Severity.ok
                result.message = f"{agent_name}/inbox — created"
                result.fix_hint = ""
                result.fixable = ""
                fixed.append(f"Created {agent_name}/inbox/")

            elif result.fixable == "create_status":
                status_file = agent_dir / "status.yaml"
                # Find template: workspace copy first, then the bundled copy
                # (repo checkout or installed wheel).
                bundled = not template_path.is_file()
                if not bundled:
                    content = template_path.read_text(encoding="utf-8")
                else:
                    content = _bundled_status_template()
                if content is not None:
                    content = _status_from_template(
                        content,
                        _declared_runtime(oacp_dir, project_dir, agent_name),
                        bundled=bundled,
                    )
                if content is None:
                    result.fix_hint = (
                        "agent_status.template.yaml not found in the workspace "
                        "templates/ or the installed package"
                    )
                    continue

                def first_status(raw: Optional[bytes], content: str = content) -> str:
                    if raw is not None and raw.strip():
                        raise _StatusChanged
                    return content

                if _write_status(result, status_file, first_status):
                    # An earlier schema check saw the file this one replaces.
                    errs = "; ".join(_status_errors(content, agent_name))
                    for other in (r for c in categories for r in c.results):
                        if other is not result and other.name == result.name:
                            other.severity = Severity.error if errs else Severity.ok
                            other.message = f"{agent_name}/status.yaml — {errs or 'valid'}"
                    result.severity = Severity.error if errs else Severity.ok
                    result.message = f"{agent_name}/status.yaml — created from template"
                    result.fix_hint = ""
                    if errs:
                        result.message += f", but {errs}"
                        result.fix_hint = f"Repair the template and the file: {template_path}"
                    result.fixable = ""
                    fixed.append(f"Created {agent_name}/status.yaml")

            elif result.fixable == "update_status":
                status_file = agent_dir / "status.yaml"

                def renewed(raw: Optional[bytes], result: DoctorResult = result) -> Optional[str]:
                    if raw is None:
                        raise _StatusChanged
                    text = _renewed_status(raw)
                    if text is None:
                        result.fix_hint = (
                            "--fix can't edit this file: set updated_at by hand, "
                            "on one line with its value"
                        )
                    return text

                if _write_status(result, status_file, renewed):
                    result.severity = Severity.ok
                    result.message = f"{agent_name}/status.yaml — timestamp updated"
                    result.fix_hint = ""
                    result.fixable = ""
                    fixed.append(f"Updated {agent_name}/status.yaml timestamp")

    return fixed


# ── CLI ───────────────────────────────────────────────────────────────────


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check environment and workspace health.",
    )
    parser.add_argument(
        "--project",
        default=None,
        help="Project name under <oacp-dir>/projects/ (enables workspace checks)",
    )
    parser.add_argument(
        "--oacp-dir",
        default=None,
        help="OACP home directory (default: $OACP_HOME or ~/oacp)",
    )
    parser.add_argument(
        "--audit-dir", type=Path, default=None,
        help="Diagnose the basename of a custom evaluator audit directory (does not change workspace scans)",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Output machine-readable JSON",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Auto-fix safe issues (missing inbox dirs, missing/empty/stale status.yaml)",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Save report to file (in addition to stdout)",
    )
    return parser.parse_args(list(argv))


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    from _oacp_env import resolve_oacp_home
    oacp_dir = resolve_oacp_home(args.oacp_dir, missing_ok=True).resolve()

    categories = run_doctor(
        project=args.project,
        oacp_dir=oacp_dir,
    )

    if args.audit_dir is not None:
        from _oacp_constants import audit_directory_warning

        warning = audit_directory_warning(args.audit_dir)
        if warning:
            print(f"WARNING: {warning}", file=sys.stderr)
        categories.append(DoctorCategory(name="Audit", results=[DoctorResult(
            name="audit-directory-basename",
            severity=Severity.warn if warning else Severity.ok,
            message=warning or "audit directory basename is canonical",
        )]))

    fixed: List[str] = []
    if args.fix and args.project:
        fixed = apply_fixes(categories, oacp_dir, args.project)

    if args.json_output:
        print_json(categories, fixed=fixed)
    else:
        print_report(categories, fixed=fixed)

    if args.output:
        out_path = Path(args.output).expanduser().resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            if args.json_output:
                json.dump(_build_json(categories, fixed=fixed), fh, indent=2)
                fh.write("\n")
            else:
                _write_report(categories, fh, fixed=fixed)
        print(f"\nReport saved to {out_path}", file=sys.stderr)

    return 1 if has_errors(categories) else 0


if __name__ == "__main__":
    raise SystemExit(main())
