# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Run the CLI on POSIX with the primitives Windows lacks taken away.

``python windows_sim.py <oacp args...>``: no ``fcntl``, no ``os.O_NONBLOCK``,
directories that refuse ``os.open``, and an ``msvcrt`` stand-in that excludes
other processes the way the real one does. It is a simulation: no real Windows
machine is involved, and ``os.name`` stays ``posix`` because pathlib binds to it.
"""

from __future__ import annotations

import os
import subprocess  # noqa: F401 - picks its platform by importing msvcrt, so load it first
import sys
import types
from pathlib import Path


def fake_msvcrt() -> types.ModuleType:
    """``msvcrt.locking`` over POSIX record locks (per process, per byte)."""
    import errno
    import fcntl

    module = types.ModuleType("msvcrt")
    module.LK_UNLCK, module.LK_LOCK, module.LK_NBLCK = 0, 1, 2

    def locking(fd: int, mode: int, nbytes: int) -> None:
        if mode == module.LK_UNLCK:
            fcntl.lockf(fd, fcntl.LOCK_UN, nbytes, 0, os.SEEK_CUR)
            return
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, nbytes, 0, os.SEEK_CUR)
        except OSError:
            raise OSError(errno.EACCES, "Permission denied") from None

    module.locking = locking
    return module


def install() -> None:
    sys.modules["msvcrt"] = fake_msvcrt()
    sys.modules["fcntl"] = None  # type: ignore[assignment]  # import raises ImportError
    del os.O_NONBLOCK
    real_open = os.open

    def windows_open(path, flags, *args, **kwargs):
        if os.path.isdir(path):
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, flags, *args, **kwargs)

    os.open = windows_open


if __name__ == "__main__":
    install()
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from oacp.cli import main

    raise SystemExit(main(sys.argv[1:]))
