# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Shared constants and helpers for OACP scripts."""

from __future__ import annotations

import datetime as dt
import re
import unicodedata
from contextlib import contextmanager, nullcontext
from importlib import resources
from pathlib import Path

from _oacp_lock import exclusive_lock

AGENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
# The protocol contract version the tooling implements. Stamped into audit
# records, compiled envelopes, and workspace.json at init so every artifact
# names the contract it was produced under. Moves only under the
# contract-version rule (docs/protocol/autonomy.md, "Contract version");
# the spec's own literals must agree (tests/test_spec_version.py).
SPEC_VERSION = "0.5.5"
CREATABLE_RUNTIMES = ("claude", "codex", "cursor", "gemini")
ALL_RUNTIMES = ("claude", "codex", "cursor", "gemini", "human", "unknown")
CODEX_SESSION_START_CONTEXT_LIMIT = 2_500
# Order matters when appending missing types to an existing agent card.
MESSAGE_TYPES = (
    "task_request",
    "question",
    "notification",
    "handoff",
    "handoff_complete",
    "review_request",
    "review_feedback",
    "review_addressed",
    "review_lgtm",
    "follow_up",
    "brainstorm_request",
    "brainstorm_followup",
)
CANONICAL_CAPABILITIES = {
    "headless",
    "mcp_tools",
    "shell_access",
    "git_ops",
    "github_cli",
    "subagents",
    "parallel_teams",
    "web_search",
    "browser",
    "session_memory",
    "notifications",
    "async_tasks",
    "image_generation",
}


# Receiver policy vocabulary. The gate reports thresholds in declaration
# order, while doctor presents them alphabetically.
VALID_AUTONOMY_MODES = {"always_pause", "auto_review"}
AUTONOMY_EXTERNAL_SIDE_EFFECT_ACTIONS = {"pause", "allow_pr_artifacts", "allow"}
NUMERIC_THRESHOLD_KEYS = ("max_estimated_minutes", "max_expected_files_touched")
POLICY_THRESHOLD_KEYS = (
    "destructive_ops",
    "external_side_effects",
    "auth_config_or_secrets",
    "dependency_changes",
    "public_visibility",
    "git_push_or_deploy",
)


# Immutable directory policy: (scope, relative directory, placeholder marker).
# Agent paths expand only over the caller's explicit or existing roster.
WORKSPACE_LAYOUT = (
    ("agent", "inbox", True),
    ("agent", "inbox/archive", True),
    ("agent", "outbox", True),
    ("agent", "dead_letter", True),
    ("agent", "audit/autonomy_decisions", True),
    ("project", "packets/review", True),
    ("project", "packets/findings", True),
    ("project", "packets/test", True),
    ("project", "packets/deploy", True),
    ("project", "checkpoints", True),
    ("project", "merges", True),
    ("project", "memory", False),
    ("project", "memory/archive", False),
    ("project", "artifacts", True),
    ("project", "state", False),
    ("project", "logs", False),
)
AGENT_SUBDIRS = tuple(path for scope, path, _ in WORKSPACE_LAYOUT if scope == "agent")


def private_review_config_errors(autonomy: dict) -> list[str]:
    errors = []
    if not isinstance(autonomy.get("allow_private_reviews", False), bool):
        errors.append("autonomy.allow_private_reviews must be a boolean")

    repos = autonomy.get("private_repo_allowlist")
    if repos is None:
        return errors
    if not isinstance(repos, list):
        errors.append("autonomy.private_repo_allowlist must be a list")
        return errors
    for repo in repos:
        if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
            errors.append("autonomy.private_repo_allowlist entries must use owner/repo")
    return errors


def continuation_grant_config_errors(autonomy: dict) -> list[str]:
    grants = autonomy.get("continuation_grants")
    if grants is None:
        return []
    if not isinstance(grants, dict):
        return ["autonomy.continuation_grants must be a mapping"]
    if not isinstance(grants.get("enabled", False), bool):
        return ["autonomy.continuation_grants.enabled must be a boolean"]
    return []


def validate_project_name(name: str) -> None:
    """Preserve the project-name boundary used by init and agent addition."""
    if not name:
        raise ValueError("project name must not be empty")
    if name.startswith(".") or "/" in name or "\\" in name:
        raise ValueError("project name must not contain path separators or start with '.'")


def is_project_folder_name(name: str) -> bool:
    """Whether *name*, exactly as it is, can name one folder in ``projects/``."""
    import os

    try:
        validate_project_name(name)
        size = len(os.fsencode(name))
    except ValueError:
        return False
    return size <= 255 and one_line(name) == name


def project_name_from_marker(data: object) -> str | None:
    """The project that the content of a ``.oacp`` or ``workspace.json`` names."""
    name = data.get("project_name") if isinstance(data, dict) else None
    if isinstance(name, bool) or not isinstance(name, (str, int, float)):
        return None
    name = str(name).rstrip("/")
    return name if is_project_folder_name(name) else None


def one_line(text: str) -> str:
    """*text* with every control character and line break written as an escape."""
    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char) in {"Cc", "Zl", "Zp"}
        else char
        for char in text
    )


def workspace_layout(agents=(), *, scope: str | None = None) -> tuple:
    """Expand immutable (relative directory, gitkeep) entries for a roster.

    The caller owns agent-name validation. Migration/diagnostic callers supply
    existing visible directory names instead of inventing a default roster.
    """
    if scope not in {None, "agent", "project"}:
        raise ValueError(f"unknown workspace layout scope: {scope}")
    entries = []
    if scope in {None, "agent"}:
        entries.extend(
            (f"agents/{agent}/{path}", keep)
            for agent in agents
            for row_scope, path, keep in WORKSPACE_LAYOUT
            if row_scope == "agent"
        )
    if scope in {None, "project"}:
        entries.extend(
            (path, keep) for row_scope, path, keep in WORKSPACE_LAYOUT
            if row_scope == "project"
        )
    return tuple(entries)


def existing_agent_names(project_dir: Path) -> tuple:
    """Snapshot the existing visible roster in deterministic name order."""
    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return ()
    return tuple(sorted(path.name for path in agents_dir.iterdir() if is_agent_dir(path)))


def is_agent_dir(path: Path) -> bool:
    """Return whether *path* is a visible agent directory."""
    return path.is_dir() and not path.name.startswith(".")


def utc_now_iso(now: dt.datetime | None = None) -> str:
    """Return a UTC RFC3339 timestamp with seconds precision."""
    base = now or dt.datetime.now(dt.timezone.utc)
    if base.tzinfo is None:
        base = base.replace(tzinfo=dt.timezone.utc)
    else:
        base = base.astimezone(dt.timezone.utc)
    return base.strftime("%Y-%m-%dT%H:%M:%SZ")


def audit_directory_warning(path: Path) -> str | None:
    """Diagnose a custom audit location without changing its semantics."""
    if Path(path).name != "autonomy_decisions":
        return (
            f"audit directory {str(path)!r}: expected basename 'autonomy_decisions'; "
            "records outside the canonical layout may be invisible to workspace tooling"
        )
    return None


@contextmanager
def locked_audit(audit_path: Path):
    """Serialize read-modify-write access to an autonomy audit record.

    EVERY audit writer (human-outcome recording, message_auth attachment,
    and any future result-block writer) must hold this lock from before
    reading the record until after the atomic replace. The lock lives on a
    stable sibling ``<name>.lock`` file that is never replaced — locking
    the audit file's own inode is unsound because atomic-replace updates
    swap the inode under waiters, so stale-lock holders would each
    "win" and silently drop each other's blocks. The empty ``.lock``
    sibling persists; it carries no data.
    """
    audit_path = Path(audit_path)
    with exclusive_lock(audit_path.with_name(audit_path.name + ".lock")):
        yield


def atomic_replace_yaml(path: Path, data: dict, *, suffix: str = ".tmp") -> None:
    """Atomically replace a YAML file in place, preserving its mode.

    The shared write half of every audit read-modify-write: dump, fsync a
    sibling temp file, then rename over the original so readers never see
    a partial record. Callers must already hold ``locked_audit`` on the
    target. YAML import stays local so this module keeps loading in
    environments without pyyaml (doctor degrades gracefully there).
    """
    import yaml

    path = Path(path)
    content = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    _atomic_replace_file(path, content, mode=path.stat().st_mode, suffix=suffix)


def atomic_replace_bytes(path: Path, data: bytes) -> None:
    """Atomically replace a file with exact bytes, preserving its mode.

    The restore half of a rolled-back multi-file audit transaction: the
    original bytes go back verbatim (not a re-serialization, which would
    normalize formatting and collapse duplicate-key evidence). Same
    fsync + rename discipline as ``atomic_replace_yaml``; callers must
    already hold ``locked_audit`` on the target.
    """
    path = Path(path)
    _atomic_replace_file(path, data, mode=path.stat().st_mode, encoding=None)


def _atomic_replace_file(
    path: Path, content: str | bytes, *, mode: int,
    suffix: str = ".tmp", encoding: str | None = "utf-8",
) -> None:
    """Publish a locked file with the caller's mode. No encoding means binary rollback."""
    import os
    import tempfile

    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb" if encoding is None else "w",
            encoding=encoding,
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=suffix,
            delete=False,
        ) as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
            temp_path = Path(handle.name)
        os.chmod(temp_path, mode)
        os.replace(temp_path, path)
        temp_path = None
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()


def _access_list(path: Path) -> bytes | None:
    """A file's access list beyond its mode, to compare with another; or None."""
    import errno
    import os
    import sys

    if sys.platform == "darwin":
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        libc.acl_get_file.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.acl_get_file.restype = ctypes.c_void_p
        libc.acl_to_text.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        libc.acl_to_text.restype = ctypes.c_void_p
        libc.acl_free.argtypes = [ctypes.c_void_p]
        acl = libc.acl_get_file(os.fsencode(path), 0x100)  # ACL_TYPE_EXTENDED
        code = ctypes.get_errno()
        text = libc.acl_to_text(acl, None) if acl else None
        try:
            if text:
                return ctypes.string_at(text)
        finally:
            for pointer in (text, acl):
                if pointer:
                    libc.acl_free(pointer)
        if acl or code not in (errno.ENOENT, errno.ENOTSUP, errno.EOPNOTSUPP):
            raise OSError(code, "cannot read the access list", str(path))
        return None
    if not hasattr(os, "getxattr"):
        return None
    try:
        return os.getxattr(path, "system.posix_acl_access")
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise


def _copy_file_access(source: Path, target: Path) -> None:
    """Give *target* the mode, access list and extended attributes of *source*.

    Raises OSError when they cannot be copied, or when the access list comes
    out different, as it may where the folder passes one on.
    """
    import errno
    import os
    import shutil
    import sys

    if sys.platform == "darwin":
        import ctypes

        # Python copies neither access lists nor extended attributes there.
        libc = ctypes.CDLL(None, use_errno=True)
        libc.copyfile.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_uint32
        ]
        flags = 1 | 2 | 4  # COPYFILE_ACL, COPYFILE_STAT, COPYFILE_XATTR
        if libc.copyfile(os.fsencode(source), os.fsencode(target), None, flags) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code), str(source))
    else:
        shutil.copystat(source, target)
    if _access_list(source) != _access_list(target):
        raise OSError(errno.EPERM, "cannot keep the access list", str(source))


def atomic_write_text(path: Path, content: str) -> None:
    """Create or replace a text file; a failed write leaves the old one whole.

    Otherwise it acts like a plain write: it follows symlinks, refuses a
    read-only file, keeps an existing file's mode, owner, access list and
    extended attributes, and creates a new file under the caller's umask.
    The new content of an existing file is private until those are in place.

    An existing file is written in place, without that protection, when it is
    not a regular file (/dev/null, a pipe), has other hard links or cannot be
    replaced: its folder takes no new file, it cannot be moved over, or its
    owner or access list cannot be kept. A full disk is never a reason to write
    in place.
    """
    import errno
    import os
    import stat

    path = Path(path).resolve()
    old = path.stat() if path.exists() else None
    if old is not None and not os.access(path, os.W_OK):
        raise PermissionError(errno.EACCES, "Permission denied", str(path))
    if old is None or (stat.S_ISREG(old.st_mode) and old.st_nlink == 1):
        temp_path = path.with_name(f".{path.name}.{os.urandom(4).hex()}.tmp")
        mode = 0o666 if old is None else 0o600
        writing = False
        try:
            with open(
                temp_path,
                "x",
                encoding="utf-8",
                opener=lambda name, flags: os.open(name, flags, mode),
            ) as handle:
                writing = True
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            writing = False
            if old is not None:
                new = temp_path.stat()
                if (new.st_uid, new.st_gid) != (old.st_uid, old.st_gid):
                    os.chown(temp_path, old.st_uid, old.st_gid)
                _copy_file_access(path, temp_path)  # after chown, which may clear bits
                os.utime(temp_path)
            os.replace(temp_path, path)
            return
        except OSError as exc:
            if old is None or writing or exc.errno in (errno.ENOSPC, errno.EDQUOT):
                raise
        finally:
            temp_path.unlink(missing_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_if_missing(path: Path, content: str) -> bool:
    """Write content to *path* only if it does not already exist."""
    if path.exists():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def _template_path(relative: str):
    """Resolve a template file from the repo tree or installed package."""
    repo_template = Path(__file__).resolve().parent.parent / "templates" / relative
    if repo_template.is_file():
        return nullcontext(repo_template)
    resource = resources.files("oacp").joinpath("_templates", relative)
    return resources.as_file(resource)
