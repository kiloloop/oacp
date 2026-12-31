#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Event-driven wait for inbox changes (inotify, kqueue, polling fallback).

    with InboxWatcher([inbox]) as watcher:   # armed from here on
        scan(inbox)                          # so nothing after this line is lost
        while not watcher.wait(timeout):
            ...

The kernel only says "look now". Whether something relevant changed is always
decided by comparing directory listings, so one code path serves every backend
and an event that is dropped, coalesced or never sent (a network filesystem)
costs latency instead of a message.

Nothing here runs in the background: a wait lives and dies with its caller, and
``OwnerGuard`` lets a long wait notice that the runtime that started it is gone.
"""

from __future__ import annotations

import errno
import os
import select
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Tuple, Union

# Cadence when no kernel events are available for a directory.
POLL_INTERVAL = 0.2
# An armed directory is still listed this often. It bounds an event the kernel
# or the filesystem never sent, and it is how often OwnerGuard is consulted.
BACKSTOP_INTERVAL = 5.0
# A listing that just changed is read again until it holds still, so a writer
# that does not rename into place (`cp`, an editor) is not reported half-written.
_SETTLE_INTERVAL = 0.02
_SETTLE_LIMIT = 0.2

# Filesystems that accept a watch but do not report changes made by another
# host (or by the machine that hosts this VM or container).
_REMOTE_FILESYSTEMS = frozenset(
    {
        "9p", "afs", "ceph", "cifs", "fakeowner", "glusterfs", "lustre", "ncpfs",
        "nfs", "nfs4", "smb3", "smbfs", "vboxsf", "virtiofs", "vmhgfs",
    }
)

PathLike = Union[str, Path]
# One inbox entry: (name, inode, size, mtime_ns).
Entry = Tuple[str, int, int, int]


def _listing(directory: str) -> FrozenSet[Entry]:
    """The message files in *directory*; empty when it is missing."""
    entries = []
    try:
        with os.scandir(directory) as found:
            for item in found:
                # Dotfiles are the sender's temp files before os.replace.
                if item.name.startswith(".") or not item.name.endswith(".yaml"):
                    continue
                try:
                    info = item.stat()
                except OSError:
                    continue
                entries.append((item.name, info.st_ino, info.st_size, info.st_mtime_ns))
    except OSError:
        pass
    return frozenset(entries)


def _is_remote(directory: str) -> bool:
    """True when kernel events for *directory* cannot be trusted (Linux only)."""
    try:
        device = os.stat(directory).st_dev
        wanted = f"{os.major(device)}:{os.minor(device)}"
        with open("/proc/self/mountinfo", encoding="utf-8", errors="replace") as mounts:
            for line in mounts:
                mount, _, source = line.partition(" - ")
                if mount.split()[2] == wanted:
                    kind = source.split()[0]
                    return kind in _REMOTE_FILESYSTEMS or kind.startswith("fuse")
    except (OSError, IndexError):
        pass
    return False


class _Inotify:
    """The three inotify calls, through the C library already in the process."""

    name = "inotify"

    _CREATE, _CLOSE_WRITE, _MOVED_TO = 0x100, 0x8, 0x80
    _MOVED_FROM, _DELETE = 0x40, 0x200
    _DELETE_SELF, _MOVE_SELF = 0x400, 0x800
    _IGNORED, _ONLYDIR = 0x8000, 0x1000000
    _HEADER = struct.Struct("iIII")

    def __init__(self, removals: bool) -> None:
        import ctypes  # Not every Python build has it; the caller falls back.

        self._ctypes = ctypes
        self._libc = ctypes.CDLL(None, use_errno=True)
        # IN_CLOEXEC and IN_NONBLOCK share their values with the open(2) flags.
        self._fd = self._call(self._libc.inotify_init1, os.O_CLOEXEC | os.O_NONBLOCK)
        self._mask = (
            self._CREATE | self._CLOSE_WRITE | self._MOVED_TO
            | self._DELETE_SELF | self._MOVE_SELF | self._ONLYDIR
        )
        if removals:
            self._mask |= self._MOVED_FROM | self._DELETE
        self._directories: Dict[int, str] = {}
        self._poll = select.poll()
        self._poll.register(self._fd, select.POLLIN)

    def _call(self, function: Any, *args: Any) -> int:
        result = function(*args)
        if result < 0:
            code = self._ctypes.get_errno()
            raise OSError(code, os.strerror(code))
        return int(result)

    def arm(self, directory: str) -> None:
        if _is_remote(directory):
            raise OSError(errno.ENOTSUP, "no change events on a network filesystem")
        watch = self._call(
            self._libc.inotify_add_watch,
            self._fd,
            self._ctypes.c_char_p(os.fsencode(directory)),
            self._ctypes.c_uint32(self._mask),
        )
        self._directories[watch] = directory

    def wait(self, timeout: float) -> List[str]:
        """Block for an event; return the directories whose watch has died."""
        self._poll.poll(max(0, int(timeout * 1000 + 0.999)))
        lost = []
        while True:
            try:
                data = os.read(self._fd, 65536)
            except BlockingIOError:
                return lost
            offset = 0
            while offset < len(data):
                watch, mask, _, length = self._HEADER.unpack_from(data, offset)
                offset += self._HEADER.size + length
                if mask & (self._DELETE_SELF | self._MOVE_SELF | self._IGNORED):
                    directory = self._directories.pop(watch, None)
                    if directory is not None:
                        lost.append(directory)
                        if mask & self._MOVE_SELF:
                            # The watch follows the inode to its new name.
                            self._libc.inotify_rm_watch(self._fd, watch)

    def close(self) -> None:
        os.close(self._fd)


class _Kqueue:
    """Directory vnode events on macOS and the BSDs."""

    name = "kqueue"

    def __init__(self, removals: bool) -> None:
        # Any change of a directory's entries is one NOTE_WRITE, so *removals*
        # needs no extra flag; the listing comparison tells them apart.
        self._queue = select.kqueue()
        self._directories: Dict[int, str] = {}

    def arm(self, directory: str) -> None:
        # O_EVTONLY keeps the volume unmountable; the BSDs lack it.
        flags = getattr(os, "O_EVTONLY", os.O_RDONLY) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(directory, flags | getattr(os, "O_DIRECTORY", 0))
        try:
            self._queue.control(
                [
                    select.kevent(
                        fd,
                        filter=select.KQ_FILTER_VNODE,
                        flags=select.KQ_EV_ADD | select.KQ_EV_CLEAR,
                        fflags=(
                            select.KQ_NOTE_WRITE | select.KQ_NOTE_EXTEND
                            | select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME
                            | select.KQ_NOTE_REVOKE
                        ),
                    )
                ],
                0,
                0,
            )
        except OSError:
            os.close(fd)
            raise
        self._directories[fd] = directory

    def wait(self, timeout: float) -> List[str]:
        gone = select.KQ_NOTE_DELETE | select.KQ_NOTE_RENAME | select.KQ_NOTE_REVOKE
        lost = []
        for event in self._queue.control(None, 64, max(0.0, timeout)):
            if event.fflags & gone:
                directory = self._directories.pop(event.ident, None)
                if directory is not None:
                    os.close(event.ident)  # Also drops the event registration.
                    lost.append(directory)
        return lost

    def close(self) -> None:
        for fd in self._directories:
            os.close(fd)
        self._directories.clear()
        self._queue.close()


def _open_backend(name: Optional[str], removals: bool) -> Any:
    """The event source for this platform, or None to poll."""
    if name == "poll":
        return None
    try:
        if name == "inotify" or (name is None and sys.platform.startswith("linux")):
            return _Inotify(removals)
        if name == "kqueue" or (name is None and hasattr(select, "kqueue")):
            return _Kqueue(removals)
    except (ImportError, AttributeError, OSError, TypeError):
        # No ctypes, no such symbol, no descriptors left: polling still works.
        pass
    return None


class OwnerGuard:
    """Tells a blocked command whether the runtime that started it still lives.

    A runtime usually starts a command through ``sh -c``, and that shell outlives
    it. So the chain is recorded from this process up through any shells to the
    first other program, and it is intact only while every link still holds.
    ``pid`` is that program: the runtime itself, not the shell in between.

    Stdin is deliberately not a signal: some callers close it right after start,
    and background commands get /dev/null.
    """

    _WRAPPERS = frozenset(
        {
            "ash", "bash", "busybox", "bwrap", "dash", "direnv", "doas", "env",
            "firejail", "fish", "ksh", "mise", "nice", "nohup", "sandbox-exec",
            "setsid", "sh", "stdbuf", "strace", "sudo", "time", "timeout", "uv",
            "uvx", "xargs", "zsh",
        }
    )

    #: Process 1 when it is no runtime. A shell whose parent this is has either
    #: lost its runtime or was started by it directly.
    _INITS = frozenset(
        {
            "catatonit", "docker-init", "dumb-init", "init", "launchd", "runit",
            "s6-svscan", "supervisord", "systemd", "tini",
        }
    )

    def __init__(self) -> None:
        # Links above the direct parent, as (child pid, its parent pid).
        self._parent = os.getppid() if hasattr(os, "getppid") else 0
        self._links: List[Tuple[int, int]] = []
        pid = self._parent
        while pid > 1 and len(self._links) < 8:
            parent, command = _process(pid)
            if command.lstrip("-") not in self._WRAPPERS and not _launcher(pid):
                break
            if parent < 1 or (parent == 1 and _process(1)[1] in self._INITS | {""}):
                break
            self._links.append((pid, parent))
            pid = parent
        self.pid = pid

    def alive(self) -> bool:
        if self._parent and os.getppid() != self._parent:
            return False
        return all(_still_child(pid, parent) for pid, parent in self._links)


def _launcher(pid: int) -> bool:
    """True for a program started together with us: it wraps this one command."""
    mine, its = _started(os.getpid()), _started(pid)
    if not mine or not its:
        return False
    if mine.isdigit() and its.isdigit():
        return int(mine) - int(its) < os.sysconf("SC_CLK_TCK") / 2
    try:
        # ps tells whole seconds, and a moment later can be the next one.
        ours, theirs = (
            time.mktime(time.strptime(text, "%a %b %d %H:%M:%S %Y")) for text in (mine, its)
        )
    except ValueError:
        return mine == its
    return ours - theirs <= 1


def _process(pid: int) -> Tuple[int, str]:
    """(parent pid, command name) of *pid*; (0, "") when it cannot be read."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
            # The name is in parentheses and may itself contain them.
            head, _, tail = handle.read().rpartition(")")
            return int(tail.split()[1]), head.partition("(")[2]
    except (OSError, ValueError, IndexError):
        pass
    if sys.platform.startswith("linux") or os.name != "posix":
        return 0, ""
    try:
        output = subprocess.run(
            ["ps", "-o", "ppid=,comm=", "-p", str(pid)],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        ).stdout.decode("utf-8", "replace")
        parent, _, command = output.strip().partition(" ")
        return int(parent), os.path.basename(command.strip())
    except (OSError, ValueError, subprocess.SubprocessError):
        return 0, ""


def _still_child(pid: int, parent: int) -> bool:
    if sys.platform.startswith("linux"):
        return _process(pid)[0] == parent
    # Without /proc, reading a parent pid costs a fork, so ask only whether the
    # recorded parent still exists.
    try:
        os.kill(parent, 0)
    except ProcessLookupError:
        return False
    except OSError:
        pass
    return True


def _started(pid: int) -> Optional[str]:
    """When *pid* started, "" when it is not running, None when unknown."""
    if sys.platform.startswith("linux"):
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as handle:
                fields = handle.read().rpartition(")")[2].split()
            # A killed process keeps its entry until its parent collects it.
            return "" if fields[0] in {"Z", "X"} else fields[19]
        except (FileNotFoundError, ProcessLookupError):
            return ""
        except (OSError, IndexError):
            return None
    if os.name != "posix":
        return None
    try:
        return subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(pid)],
            env={**os.environ, "LC_ALL": "C"},
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        ).stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return None


class InboxWatcher:
    """Waits for message files to land in one or more inbox directories.

    Watching starts in the constructor. Each ``wait`` compares against what was
    there when it was constructed or last returned True, so a message that lands
    while the caller scans or works makes the next ``wait`` return at once.
    A directory that is missing, or that is removed and created again, is picked
    up when it appears.
    """

    def __init__(
        self,
        dirs: Iterable[PathLike],
        *,
        removals: bool = False,
        backend: Optional[str] = None,
    ) -> None:
        self._removals = removals
        self._directories = list(
            dict.fromkeys(os.path.abspath(str(path)) for path in dirs)
        )
        self._missing = list(self._directories)  # To arm once they exist.
        self._polled: List[str] = []  # Exist, but give no events.
        self._source = _open_backend(backend, removals)
        # Arm before the baseline: a message between the two is in the baseline,
        # and the caller's scan, which comes after this constructor, sees it.
        self._arm()
        self._seen = self._list()

    @property
    def backend(self) -> str:
        """``inotify``, ``kqueue``, or ``poll`` when any directory is polled."""
        return "poll" if self._must_poll() else self._source.name

    def __enter__(self) -> "InboxWatcher":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        source, self._source = self._source, None
        if source is not None:
            source.close()

    def wait(
        self, timeout: Optional[float] = None, *, owner: Optional[OwnerGuard] = None
    ) -> bool:
        """True once a message landed, False after *timeout* seconds.

        ``None`` waits without limit. With *owner*, also returns False as soon as
        the owner is found gone; ask ``owner.alive()`` to tell the two apart.
        """
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            if self._changed():
                return True
            pause = POLL_INTERVAL if self._must_poll() else BACKSTOP_INTERVAL
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                pause = min(pause, remaining)
            if owner is not None and not owner.alive():
                return False
            if self._source is None:
                time.sleep(pause)
                continue
            self._missing.extend(self._source.wait(pause))
            self._arm()

    def _must_poll(self) -> bool:
        return self._source is None or bool(self._missing or self._polled)

    def _arm(self) -> None:
        if self._source is None:
            return
        missing = []
        for directory in self._missing:
            try:
                self._source.arm(directory)
            except (FileNotFoundError, NotADirectoryError):
                missing.append(directory)
            except OSError:
                # Watch limit reached, or a network filesystem: not worth asking
                # again on every tick.
                self._polled.append(directory)
        self._missing = missing

    def _list(self) -> Dict[str, FrozenSet[Entry]]:
        return {directory: _listing(directory) for directory in self._directories}

    def _is_news(self, current: Dict[str, FrozenSet[Entry]]) -> bool:
        for directory, entries in current.items():
            if entries - self._seen[directory]:
                return True
            if self._removals and self._seen[directory] - entries:
                return True
        return False

    def _changed(self) -> bool:
        current = self._list()
        news = self._is_news(current)
        if news:
            limit = time.monotonic() + _SETTLE_LIMIT
            while time.monotonic() < limit:
                time.sleep(_SETTLE_INTERVAL)
                again = self._list()
                settled = again == current and all(
                    size
                    for directory, entries in again.items()
                    for _, _, size, _ in entries - self._seen[directory]
                )
                current = again
                if settled:
                    break
        self._seen = current
        return news
