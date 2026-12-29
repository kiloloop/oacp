# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Locks and the send/receive path on a platform without fcntl.

The Windows branch runs against a simulation (tests/windows_sim.py). These
tests prove the code no longer needs the POSIX primitives; they do not prove
behaviour on a real Windows machine.
"""

from __future__ import annotations

import ast
import errno
import json
import os
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS = REPO_ROOT / "scripts"
SIM = Path(__file__).resolve().parent / "windows_sim.py"
sys.path.insert(0, str(SCRIPTS))

import _oacp_lock  # noqa: E402
from message_signing import CRYPTO_AVAILABLE  # noqa: E402

POSIX_ONLY_MODULES = {"fcntl", "termios", "pwd", "grp", "resource", "pty", "tty", "syslog"}
WINDOWS_FORBIDDEN = set('<>:"|?*\\')


def _unguarded_imports(path: Path):
    """POSIX-only modules imported outside a try/except, at any depth."""
    tree = ast.parse(path.read_text(encoding="utf-8"))
    guarded = {
        id(node)
        for block in ast.walk(tree) if isinstance(block, ast.Try)
        for statement in block.body for node in ast.walk(statement)
    }
    for node in ast.walk(tree):
        if id(node) in guarded:
            continue
        names = (
            [alias.name for alias in node.names] if isinstance(node, ast.Import)
            else [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        )
        yield from (name for name in names if name.split(".")[0] in POSIX_ONLY_MODULES)


def test_no_script_imports_a_posix_only_module_unguarded() -> None:
    found = {
        str(path.relative_to(REPO_ROOT)): sorted(set(_unguarded_imports(path)))
        for path in [*SCRIPTS.glob("*.py"), *(REPO_ROOT / "oacp").glob("*.py")]
    }
    assert {name: modules for name, modules in found.items() if modules} == {}


def _recording_msvcrt(busy: int, error: int = errno.EACCES):
    calls = []
    module = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0)

    def locking(fd, mode, nbytes):
        calls.append((mode, os.lseek(fd, 0, os.SEEK_CUR), nbytes))
        if mode == module.LK_NBLCK and len(calls) <= busy:
            raise OSError(error, "busy")

    module.locking = locking
    return module, calls


def test_windows_lock_waits_for_a_busy_byte_then_releases_the_same_one(
    tmp_path, monkeypatch
) -> None:
    module, calls = _recording_msvcrt(busy=3)
    monkeypatch.setattr(_oacp_lock, "fcntl", None)
    monkeypatch.setattr(_oacp_lock, "msvcrt", module)
    monkeypatch.setattr(_oacp_lock, "_POLL_SECONDS", 0)
    lock = tmp_path / "x.lock"
    lock.write_text("longer than one byte")
    with _oacp_lock.exclusive_lock(lock):
        assert calls == [(2, 0, 1)] * 4
    assert calls[-1] == (0, 0, 1)


def test_windows_lock_reports_an_error_that_is_not_contention(tmp_path, monkeypatch) -> None:
    module, _calls = _recording_msvcrt(busy=1, error=errno.EINVAL)
    monkeypatch.setattr(_oacp_lock, "fcntl", None)
    monkeypatch.setattr(_oacp_lock, "msvcrt", module)
    with pytest.raises(OSError) as caught:
        with _oacp_lock.exclusive_lock(tmp_path / "x.lock"):
            pytest.fail("entered without the lock")
    assert caught.value.errno == errno.EINVAL


def test_a_platform_without_any_lock_refuses_instead_of_running_unlocked(
    tmp_path, monkeypatch
) -> None:
    monkeypatch.setattr(_oacp_lock, "fcntl", None)
    monkeypatch.setattr(_oacp_lock, "msvcrt", None)
    with pytest.raises(OSError, match="no file-lock primitive"):
        with _oacp_lock.exclusive_lock(tmp_path / "x.lock"):
            pytest.fail("entered without the lock")


def test_a_lock_with_a_timeout_gives_up_and_leaves_the_holder_alone(tmp_path) -> None:
    lock = tmp_path / "x.lock"
    with _oacp_lock.exclusive_lock(lock):
        with pytest.raises(TimeoutError):
            with _oacp_lock.exclusive_lock(lock, timeout=0.05):
                pytest.fail("entered while somebody else held the lock")
        with pytest.raises(TimeoutError):
            with _oacp_lock.exclusive_lock(lock, timeout=0):
                pytest.fail("the first refusal released the holder's lock")
    with _oacp_lock.exclusive_lock(lock, timeout=0):
        pass


_INCREMENT = """
import sys
sys.path[:0] = [{tests!r}, {scripts!r}]
if {simulate}:
    import windows_sim; windows_sim.install()
from pathlib import Path
from _oacp_constants import locked_audit
counter = Path(sys.argv[1])
for _ in range(40):
    with locked_audit(counter):
        counter.write_text(str(int(counter.read_text()) + 1))
"""


@pytest.mark.parametrize("simulate", [False, True], ids=["posix", "simulated-windows"])
def test_the_lock_excludes_other_processes(tmp_path, simulate) -> None:
    counter = tmp_path / "counter"
    counter.write_text("0")
    code = _INCREMENT.format(tests=str(SIM.parent), scripts=str(SCRIPTS), simulate=simulate)
    workers = [subprocess.Popen([sys.executable, "-c", code, str(counter)]) for _ in range(4)]
    assert [worker.wait(timeout=60) for worker in workers] == [0] * 4
    assert counter.read_text() == "160"


def test_batch_read_opens_in_binary_mode_where_text_is_the_default(
    tmp_path, monkeypatch
) -> None:
    """Windows' os.open is text mode: CRLF would be read back as LF."""
    import message_verify

    seen = []
    real_open = os.open
    monkeypatch.setattr(os, "O_BINARY", 1 << 30, raising=False)

    def recording_open(path, flags, *args):
        seen.append(flags)
        return real_open(path, flags & ~(1 << 30), *args)

    monkeypatch.setattr(os, "open", recording_open)
    message = tmp_path / "m.yaml"
    message.write_bytes(b"id: x\r\n")
    assert message_verify._read_batch_message(str(message)) == b"id: x\r\n"
    message_verify.quarantine_write_aside(b"a\nb\n", message, tmp_path / "dead_letter")
    assert len(seen) == 2 and all(flags & (1 << 30) for flags in seen)


def _sim(home: Path, *args: str, stdin: str = "") -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if not key.startswith("OACP_")}
    env["OACP_HOME"] = str(home)
    done = subprocess.run(
        [sys.executable, str(SIM), *args],
        capture_output=True, text=True, env=env, input=stdin, timeout=60,
    )
    assert done.returncode == 0, (args, done.stdout, done.stderr)
    return done


@pytest.mark.skipif(not CRYPTO_AVAILABLE, reason="cryptography not installed")
def test_send_and_receive_path_runs_without_posix_primitives(tmp_path) -> None:
    home = tmp_path / "home"
    _sim(home, "init", "demo", "--agents", "alice,bob")
    for agent in ("alice", "bob"):
        _sim(home, "trust", "keygen", "--agent", agent)
    (home / "projects/demo/agents/bob/config.yaml").write_text(
        "signing:\n  verify_mode: enforce\n", encoding="utf-8")
    (key,) = (path for path in home.glob("keys/**/*.pub.json") if "alice" in path.parts)
    _sim(home, "trust", "import", str(key), "--project", "demo", "--agent", "bob")
    sent = json.loads(_sim(
        home, "send", "demo", "--from", "alice", "--to", "bob", "--type", "question",
        "--subject", "hi", "--body", "ping", "--sign", "--json").stdout)
    inbox_path = sent["inbox_path"]
    verdict = _sim(home, "verify", inbox_path, "--project", "demo", "--receiver", "bob")
    assert "signed-verified" in verdict.stdout
    batch = _sim(home, "verify", "--batch", "--project", "demo", "--receiver", "bob",
                 stdin=inbox_path + "\n")
    assert json.loads(batch.stdout)["status"] == "verified"
    listed = json.loads(_sim(home, "inbox", "demo", "--agent", "bob", "--json").stdout)
    assert [row["auth"] for row in listed["agents"][0]["messages"]] == ["verified"]
    _sim(home, "trust", "sign-policy", "--project", "demo", "--agent", "bob")
    _sim(home, "agent", "add", "demo", "carol")
    bad = [
        str(path.relative_to(home)) for path in home.rglob("*")
        if set(path.name) & WINDOWS_FORBIDDEN or path.name.endswith((".", " "))
    ]
    assert bad == []
