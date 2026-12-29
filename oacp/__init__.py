# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""OACP package metadata."""

from __future__ import annotations

import re
from importlib import metadata
from pathlib import Path
from typing import Optional


def _checkout_version(pyproject: Path) -> Optional[str]:
    """The version in a checkout's pyproject.toml, or None outside of one.

    Read by pattern: tomllib is missing before Python 3.11.
    """
    try:
        text = pyproject.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    table = re.search(r"^\[project\]$(.*?)(?=^\[|\Z)", text, re.M | re.S)
    if table is None or not re.search(r'^name = "oacp-cli"$', table[1], re.M):
        return None
    version = re.search(r'^version = "([^"]+)"$', table[1], re.M)
    return version[1] if version else None


def _detect_version() -> str:
    # The checkout first: another version may be installed beside it.
    version = _checkout_version(Path(__file__).resolve().parent.parent / "pyproject.toml")
    if version is not None:
        return version
    try:
        return metadata.version("oacp-cli")
    except metadata.PackageNotFoundError:
        return "0.0.0+unknown"


__version__ = _detect_version()

