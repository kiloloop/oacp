#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Exclusive advisory locks that also work where ``fcntl`` does not exist.

POSIX keeps ``flock`` on the same file (or directory) earlier releases locked,
so an old and a new process still exclude each other. Windows has no ``fcntl``
and locks one byte of the same lock file through ``msvcrt`` instead. Both wait
until the lock is free. Neither is reentrant: a second lock on one path inside
one process waits forever.
"""

from __future__ import annotations

import errno
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

# Imported as modules, never as names: a platform without one of them must
# still load every script that only might lock something.
try:
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]
try:
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None  # type: ignore[assignment]

_POLL_SECONDS = 0.02
# What flock and msvcrt.locking report for a lock another handle holds.
_BUSY_ERRNOS = (
    errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK,
    getattr(errno, "EDEADLOCK", errno.EDEADLK),
)
_WINDOWS_DIRECTORY_LOCK = ".directory.lock"


def _acquire(fd: int, timeout: Optional[float] = None) -> None:
    deadline = None if timeout is None else time.monotonic() + timeout
    if fcntl is not None:
        while deadline is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except OSError as exc:
                if exc.errno not in _BUSY_ERRNOS:
                    raise
            _pause(deadline)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return
    if msvcrt is None:
        raise OSError("no file-lock primitive on this platform (neither fcntl nor msvcrt)")
    # LK_LOCK gives up after ten tries; flock waits. Poll the non-blocking
    # form so a writer behind a slow one waits instead of failing.
    while True:
        os.lseek(fd, 0, os.SEEK_SET)  # the locked range starts at the position
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return
        except OSError as exc:
            if exc.errno not in _BUSY_ERRNOS:
                raise
        _pause(deadline)


def _pause(deadline: Optional[float]) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise TimeoutError("the lock is still held")
    time.sleep(_POLL_SECONDS)


def _release(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return
    os.lseek(fd, 0, os.SEEK_SET)
    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


@contextmanager
def exclusive_lock(lock_path: Path, *, timeout: Optional[float] = None) -> Iterator[None]:
    """Hold an exclusive lock on *lock_path*, creating the empty file.

    Waits until it is free, or raises ``TimeoutError`` after *timeout* seconds.

    Give it a stable sibling of the guarded file, never the file itself: an
    atomic replace swaps the inode under whoever waits on it.
    """
    with open(lock_path, "a", encoding="utf-8") as handle:
        fd = handle.fileno()
        _acquire(fd, timeout)
        try:
            yield
        finally:
            _release(fd)


@contextmanager
def exclusive_directory_lock(directory: Path) -> Iterator[None]:
    """Hold an exclusive lock on *directory* itself.

    Windows cannot open a directory as a file, so there the lock is a small
    file inside it.
    """
    directory = Path(directory)
    if fcntl is None:
        with exclusive_lock(directory / _WINDOWS_DIRECTORY_LOCK):
            yield
        return
    fd = os.open(directory, os.O_RDONLY)
    try:
        _acquire(fd)
        try:
            yield
        finally:
            _release(fd)
    finally:
        os.close(fd)
