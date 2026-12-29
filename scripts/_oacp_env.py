# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Shared helper for resolving $OACP_HOME.

Provides a single ``resolve_oacp_home()`` function used by all Python
scripts that need the OACP root directory. Resolution order:

1. Explicit *path* argument (from ``--oacp-dir`` CLI flag)
2. ``$OACP_HOME`` environment variable
3. Repo/workspace marker discovery from ``.oacp`` or ``workspace.json``
4. ``~/oacp`` default

A marker whose home is gone is an error. Going on to the default would write
to a home that the caller did not mean.
"""

from __future__ import annotations

import os
import shlex
import stat
from pathlib import Path
from typing import List, Optional


class OacpHomeError(ValueError):
    """Raised when a repo is linked to an OACP home that is not there."""


def _is_missing(folder: Path) -> bool:
    """True when *folder* is not there, False when that cannot be told."""
    try:
        return not stat.S_ISDIR(folder.stat().st_mode)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False


def _home_from_workspace_marker(
    path: Path, *, missing_ok: bool = False
) -> Optional[Path]:
    """Resolve ``<oacp_home>`` from a workspace marker path when possible.

    Raises `OacpHomeError` when the home is gone, unless *missing_ok*. A home
    that only lacks this workspace.json is still the linked one.
    """
    if not os.path.lexists(path):
        return None

    try:
        resolved = path.resolve()
    except (OSError, RuntimeError):  # RuntimeError: a link loop, Python < 3.13
        return None

    if resolved.name != "workspace.json":
        return None

    project_dir = resolved.parent
    projects_dir = project_dir.parent
    if projects_dir.name != "projects":
        return None

    home = projects_dir.parent
    if not missing_ok and _is_missing(home):
        source = shlex.quote(f"/projects/{project_dir.name}/workspace.json")
        raise OacpHomeError(
            f"{path} leads to the OACP home {home}, which is not there. If it was "
            "moved, set OACP_HOME to its new place and link the repo again: "
            f'ln -sf "$OACP_HOME"{source} {shlex.quote(str(path))}'
        )
    return home


def repo_folders(cwd: Path) -> List[Path]:
    """*cwd* and the folders above it up to the root of its git repo, if any."""
    folders: List[Path] = []
    for folder in (cwd, *cwd.parents):
        folders.append(folder)
        if os.path.lexists(folder / ".git"):
            return folders
    return []


def _discover_oacp_home(
    cwd: Path, *, missing_ok: bool = False, within_repo: bool = False
) -> Optional[Path]:
    """Try to infer the OACP home from repo-local workspace markers.

    Both ``.oacp`` (symlink) and bare ``workspace.json`` are checked.
    False positives from non-OACP ``workspace.json`` files (e.g. VS Code)
    are prevented by ``_home_from_workspace_marker``'s structural guard:
    the resolved path must be named ``workspace.json`` inside a
    ``projects/<name>/`` subtree, which is OACP-specific.
    """
    for root in (within_repo and repo_folders(cwd)) or (cwd, *cwd.parents):
        for name in (".oacp", "workspace.json"):
            home = _home_from_workspace_marker(root / name, missing_ok=missing_ok)
            if home is not None:
                return home
    return None


def resolve_oacp_home(
    explicit: Optional[str] = None,
    cwd: Optional[Path] = None,
    *,
    missing_ok: bool = False,
    within_repo: bool = False,
) -> Path:
    """Return the OACP home directory.

    Parameters
    ----------
    explicit:
        Value passed via ``--oacp-dir`` (or programmatic override).
        Takes highest precedence when non-``None``.
    cwd:
        Starting directory for marker discovery when ``OACP_HOME`` is unset.
    missing_ok:
        Return a linked home that is gone too: for a command that creates the
        home, or that reports what is wrong with it.
    within_repo:
        When *cwd* is in a git repo, look for markers up to its root only.

    Raises `OacpHomeError` when the nearest marker leads to a missing home.
    """
    if explicit is not None:
        return Path(explicit).expanduser()

    oacp_home = os.environ.get("OACP_HOME")
    if oacp_home:
        return Path(oacp_home).expanduser()

    detected = _discover_oacp_home(
        (cwd or Path.cwd()).expanduser(),
        missing_ok=missing_ok,
        within_repo=within_repo,
    )
    if detected is not None:
        return detected

    return Path(os.path.expanduser("~/oacp"))
