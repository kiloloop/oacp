# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/_oacp_notify.py."""

from __future__ import annotations

import errno
import os
import select
import shutil
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import _oacp_notify  # noqa: E402
from _oacp_notify import InboxWatcher, OwnerGuard  # noqa: E402

# None is whatever this platform uses by default.
BACKENDS = [None, "poll"]


def _land(directory: Path, name: str, text: str = "id: 1\n") -> None:
    """Deliver a file the way `oacp send` does: temp dotfile, then replace."""
    temp = directory / f".{name}.tmp"
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, directory / name)


def _later(seconds: float, action, *args) -> None:
    timer = threading.Timer(seconds, action, args)
    timer.daemon = True
    timer.start()


@pytest.mark.parametrize("backend", BACKENDS)
def test_wait_returns_soon_after_a_message_lands(tmp_path, backend):
    with InboxWatcher([tmp_path], backend=backend) as watcher:
        for number in range(3):
            _later(0.1, _land, tmp_path, f"{number}.yaml")
            started = time.monotonic()
            assert watcher.wait(10) is True
            assert 0.05 < time.monotonic() - started < 2


@pytest.mark.parametrize("backend", BACKENDS)
def test_message_between_arming_and_waiting_is_not_lost(tmp_path, backend):
    with InboxWatcher([tmp_path], backend=backend) as watcher:
        _land(tmp_path, "early.yaml")
        assert watcher.wait(5) is True
        assert watcher.wait(0) is False  # reported once


@pytest.mark.parametrize("backend", BACKENDS)
def test_temp_files_and_other_names_do_not_wake(tmp_path, backend):
    (tmp_path / "old.yaml").write_text("id: 0\n", encoding="utf-8")
    with InboxWatcher([tmp_path], backend=backend) as watcher:
        (tmp_path / ".hidden.yaml").write_text("x", encoding="utf-8")
        (tmp_path / ".DS_Store").write_text("x", encoding="utf-8")
        (tmp_path / "notes.txt").write_text("x", encoding="utf-8")
        assert watcher.wait(0.5) is False


@pytest.mark.parametrize("backend", BACKENDS)
def test_removals_wake_only_when_asked_for(tmp_path, backend):
    (tmp_path / "a.yaml").write_text("id: 0\n", encoding="utf-8")
    (tmp_path / "b.yaml").write_text("id: 0\n", encoding="utf-8")
    with InboxWatcher([tmp_path], backend=backend) as plain:
        with InboxWatcher([tmp_path], backend=backend, removals=True) as watcher:
            _later(0.1, (tmp_path / "a.yaml").unlink)
            assert watcher.wait(5) is True
        assert plain.wait(0) is False


@pytest.mark.parametrize("backend", BACKENDS)
def test_inbox_removed_and_created_again(tmp_path, backend):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    with InboxWatcher([inbox], backend=backend) as watcher:
        shutil.rmtree(inbox)
        assert watcher.wait(0.3) is False
        inbox.mkdir()
        _later(0.5, _land, inbox, "back.yaml")
        started = time.monotonic()
        assert watcher.wait(10) is True
        assert time.monotonic() - started < 3


def test_inbox_created_after_the_watcher(tmp_path):
    inbox = tmp_path / "later" / "inbox"
    with InboxWatcher([inbox]) as watcher:
        assert watcher.backend == "poll"
        inbox.mkdir(parents=True)
        _later(0.3, _land, inbox, "first.yaml")
        assert watcher.wait(10) is True


def test_any_of_several_directories_wakes(tmp_path):
    inboxes = [tmp_path / name for name in ("one", "two", "three")]
    for inbox in inboxes:
        inbox.mkdir()
    with InboxWatcher(inboxes) as watcher:
        _later(0.1, _land, inboxes[2], "m.yaml")
        assert watcher.wait(10) is True


def test_slow_writer_is_reported_with_content(tmp_path):
    """A writer without a rename must not be reported while the file is empty."""

    def write_slowly() -> None:
        with open(tmp_path / "slow.yaml", "w", encoding="utf-8") as handle:
            handle.flush()
            time.sleep(0.08)
            handle.write("id: 1\n")

    with InboxWatcher([tmp_path]) as watcher:
        _later(0.05, write_slowly)
        assert watcher.wait(10) is True
        assert (tmp_path / "slow.yaml").read_text(encoding="utf-8") == "id: 1\n"


# --- choice of backend -------------------------------------------------------

linux_only = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="inotify is Linux only"
)


@linux_only
def test_linux_uses_inotify(tmp_path):
    with InboxWatcher([tmp_path]) as watcher:
        assert watcher.backend == "inotify"


@linux_only
def test_polls_when_inotify_cannot_be_opened(tmp_path, monkeypatch):
    def refuse(self, removals):
        raise OSError(errno.EMFILE, "too many open files")

    monkeypatch.setattr(_oacp_notify._Inotify, "__init__", refuse)
    with InboxWatcher([tmp_path]) as watcher:
        assert watcher.backend == "poll"
        _later(0.1, _land, tmp_path, "m.yaml")
        assert watcher.wait(5) is True


@linux_only
def test_polls_a_directory_that_cannot_be_watched(tmp_path, monkeypatch):
    calls = []

    def refuse(self, directory):
        calls.append(directory)
        raise OSError(errno.ENOSPC, "watch limit reached")

    monkeypatch.setattr(_oacp_notify._Inotify, "arm", refuse)
    with InboxWatcher([tmp_path]) as watcher:
        assert watcher.backend == "poll"
        _later(0.5, _land, tmp_path, "m.yaml")
        assert watcher.wait(5) is True
    assert len(calls) == 1  # refused for good, so not asked again every tick


@linux_only
def test_network_filesystem_is_polled(tmp_path, monkeypatch):
    monkeypatch.setattr(_oacp_notify, "_is_remote", lambda directory: True)
    with InboxWatcher([tmp_path]) as watcher:
        assert watcher.backend == "poll"


def test_an_event_that_never_comes_is_bounded_by_the_backstop(tmp_path, monkeypatch):
    class Silent:
        name = "silent"

        def arm(self, directory):
            pass

        def wait(self, timeout):
            time.sleep(timeout)
            return []

        def close(self):
            pass

    monkeypatch.setattr(_oacp_notify, "_open_backend", lambda name, removals: Silent())
    monkeypatch.setattr(_oacp_notify, "BACKSTOP_INTERVAL", 0.2)
    with InboxWatcher([tmp_path]) as watcher:
        _later(0.05, _land, tmp_path, "m.yaml")
        assert watcher.wait(5) is True


@pytest.mark.skipif(not hasattr(select, "kqueue"), reason="kqueue is BSD and macOS")
def test_kqueue_is_used_where_it_exists(tmp_path):
    with InboxWatcher([tmp_path]) as watcher:
        assert watcher.backend == "kqueue"


def test_kqueue_backend_against_a_stand_in(tmp_path, monkeypatch):
    """The kqueue calls, with the kernel replaced, so Linux CI covers them too."""
    queued = []
    registered = []

    class Queue:
        def control(self, changes, count, timeout):
            if changes:
                registered.extend(changes)
                return []
            deadline = time.monotonic() + timeout
            while not queued and time.monotonic() < deadline:
                time.sleep(0.005)
            events = list(queued)
            queued.clear()
            return events

        def close(self):
            pass

    fake = types.SimpleNamespace(
        kqueue=Queue,
        kevent=lambda ident, **fields: types.SimpleNamespace(ident=ident, **fields),
        KQ_FILTER_VNODE=-4, KQ_EV_ADD=1, KQ_EV_CLEAR=0x20,
        KQ_NOTE_DELETE=1, KQ_NOTE_WRITE=2, KQ_NOTE_EXTEND=4,
        KQ_NOTE_RENAME=0x20, KQ_NOTE_REVOKE=0x40,
    )
    monkeypatch.setattr(_oacp_notify, "select", fake)
    inbox = tmp_path / "inbox"
    inbox.mkdir()

    def land() -> None:
        _land(inbox, "m.yaml")
        queued.append(types.SimpleNamespace(ident=registered[-1].ident, fflags=2))

    with InboxWatcher([inbox], backend="kqueue") as watcher:
        assert watcher.backend == "kqueue"
        _later(0.05, land)
        started = time.monotonic()
        assert watcher.wait(4) is True
        assert time.monotonic() - started < 2

        shutil.rmtree(inbox)
        gone = registered[-1].ident
        queued.append(types.SimpleNamespace(ident=gone, fflags=1))
        assert watcher.wait(0.3) is False
        assert watcher.backend == "poll"
        with pytest.raises(OSError):
            os.fstat(gone)  # the descriptor of the dead directory is released
        inbox.mkdir()
        assert watcher.wait(0.5) is False
        assert watcher.backend == "kqueue"
        assert len(registered) == 2


# --- owner -------------------------------------------------------------------

@pytest.mark.skipif(os.name != "posix", reason="needs a shell and kill(2)")
@pytest.mark.parametrize("launcher", ["", "{python} -c 'import subprocess, sys; "
                                      "subprocess.run(sys.argv[1:])' "])
def test_owner_guard_sees_the_runtime_die_behind_its_shell(tmp_path, launcher):
    """The usual shape is runtime -> sh -c -> command, and sh outlives the runtime.

    A launcher in between starts with the command, unlike the runtime, which is
    up for longer here than the whole seconds of ps can hide.
    """
    report = tmp_path / "report"
    child = (
        "import sys, time; sys.path.insert(0, sys.argv[1])\n"
        "from _oacp_notify import OwnerGuard\n"
        "guard = OwnerGuard(); end = time.monotonic() + 20\n"
        "open(sys.argv[2], 'w').write(f'{guard.pid}')\n"
        "while guard.alive() and time.monotonic() < end: time.sleep(0.02)\n"
        "open(sys.argv[2] + '.end', 'w').write(str(guard.alive()))\n"
    )
    script = tmp_path / "child.py"
    script.write_text(child, encoding="utf-8")
    # `; :` keeps the shell from replacing itself with the command.
    command = (
        launcher.format(python=f'"{sys.executable}"')
        + f'"{sys.executable}" "{script}" "{SCRIPTS}" "{report}"; :'
    )
    runtime = subprocess.Popen(
        [
            sys.executable, "-c",
            "import subprocess, sys, time; time.sleep(2.1)\n"
            "subprocess.run(['sh', '-c', sys.argv[1]])",
            command,
        ]
    )
    try:
        deadline = time.monotonic() + 10
        while not (report.exists() and report.read_text()) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert report.read_text() == str(runtime.pid)
        assert not Path(f"{report}.end").exists()
    finally:
        runtime.kill()
        runtime.wait()
    deadline = time.monotonic() + 10
    end = Path(f"{report}.end")
    while not (end.exists() and end.read_text()) and time.monotonic() < deadline:
        time.sleep(0.02)
    assert end.read_text() == "False"


@pytest.mark.parametrize("its, together", [
    ("Thu Dec 31 23:59:59 2026", True), ("Fri Jan  1 00:00:00 2027", True),
    ("Thu Dec 31 23:59:58 2026", False),
])
def test_a_launcher_can_start_in_the_second_before(monkeypatch, its, together):
    """Where only ps knows when a process started, it says so in whole seconds."""
    started = {os.getpid(): "Fri Jan  1 00:00:00 2027", 50: its}
    monkeypatch.setattr(_oacp_notify, "_started", started.get)
    assert _oacp_notify._launcher(50) is together


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
@pytest.mark.parametrize("first,owner", [("tini", 50), ("claude", 1)])
def test_a_shell_under_process_one(monkeypatch, first, owner):
    """Either the runtime is process 1, or it has died and init took its shell."""
    tree = {1: (0, first), 50: (1, "sh")}
    monkeypatch.setattr(_oacp_notify, "_process", lambda pid: tree.get(pid, (0, "")))
    monkeypatch.setattr(_oacp_notify.os, "getppid", lambda: 50)
    assert OwnerGuard().pid == owner


def test_wait_stops_when_the_owner_is_gone(tmp_path, monkeypatch):
    guard = OwnerGuard()
    assert guard.alive() is True
    monkeypatch.setattr(guard, "alive", lambda: False)
    with InboxWatcher([tmp_path]) as watcher:
        started = time.monotonic()
        assert watcher.wait(None, owner=guard) is False
        assert time.monotonic() - started < 1
