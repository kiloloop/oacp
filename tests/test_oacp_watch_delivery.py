# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""oacp watch: every message is announced, and once while nothing is interrupted."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS))

import oacp_watch  # noqa: E402

NAME = "20260102T030405Z_alice_notification.yaml"


@pytest.fixture
def home(tmp_path: Path) -> Path:
    (tmp_path / "projects/demo/agents/bob/inbox").mkdir(parents=True)
    return tmp_path


def _args(home: Path, *extra: str) -> list[str]:
    return ["--agent", "bob", "--project", "demo", "--oacp-dir", str(home), "--json", *extra]


def _watch(home: Path, capsys, *extra: str) -> tuple[int, list[dict]]:
    code = oacp_watch.main(_args(home, *extra))
    return code, [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def _send(home: Path, name: str = NAME, subject: str = "one") -> Path:
    path = home / "projects/demo/agents/bob/inbox" / name
    path.write_text(
        f'id: "msg-{name}"\nfrom: "alice"\nto: "bob"\ntype: "notification"\n'
        'priority: "P2"\ncreated_at_utc: "2026-01-02T03:04:05Z"\n'
        f'subject: "{subject}"\nbody: "one"\n',
        encoding="utf-8",
    )
    return path


def _state(home: Path, name: str = "bob.json") -> Path:
    return home / "projects/demo/state/watch" / name


def _kinds(events: list[dict]) -> list[str]:
    return [event["event"] for event in events]


def test_a_watcher_stopped_while_it_prints_announces_again(home, capsys, monkeypatch) -> None:
    _watch(home, capsys)
    _send(home)

    def stop(*args, **kwargs):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(oacp_watch, "_emit_event", stop)
        with pytest.raises(KeyboardInterrupt):
            oacp_watch.main(_args(home))

    assert _kinds(_watch(home, capsys)[1]) == ["new_message"]
    assert _watch(home, capsys) == (0, [])


def test_a_reader_that_went_away_does_not_use_up_the_message(home, capsys) -> None:
    _watch(home, capsys)
    _send(home)
    reader, writer = os.pipe()
    os.close(reader)
    try:
        gone = subprocess.run(
            [sys.executable, str(SCRIPTS / "oacp_watch.py"), *_args(home)],
            stdout=writer, stderr=subprocess.PIPE, text=True, timeout=60,
        )
    finally:
        os.close(writer)

    assert gone.returncode == 1
    assert "cannot write events" in gone.stderr
    assert "Traceback" not in gone.stderr and "Exception ignored" not in gone.stderr
    assert _kinds(_watch(home, capsys)[1]) == ["new_message"]


def test_nothing_is_announced_while_the_position_cannot_be_saved(home, capsys, monkeypatch) -> None:
    _watch(home, capsys)
    _send(home)
    write_text = Path.write_text

    def full_disk(self, *args, **kwargs):
        if self.suffix == ".tmp":
            raise OSError(28, "No space left on device")
        return write_text(self, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Path, "write_text", full_disk)
        for _ in range(2):  # Not once per scan either
            code, events = _watch(home, capsys)
            assert (code, _kinds(events)) == (1, ["error"])

    assert _kinds(_watch(home, capsys)[1]) == ["new_message"]


def test_a_subject_the_terminal_cannot_show_does_not_block_the_inbox(home, capsys) -> None:
    _watch(home, capsys)
    _send(home, subject="Grüße")
    command = [sys.executable, str(SCRIPTS / "oacp_watch.py")]
    command += [arg for arg in _args(home) if arg != "--json"]
    env = dict(os.environ, PYTHONIOENCODING="ascii")
    runs = [
        subprocess.run(command, env=env, capture_output=True, text=True, timeout=60)
        for _ in range(2)
    ]
    assert [run.returncode for run in runs] == [0, 0], runs[0].stderr
    assert "Gr\\xfc\\xdfe" in runs[0].stdout
    assert runs[1].stdout == ""


@pytest.mark.parametrize("fails", ["read", "stat"])
def test_a_message_that_cannot_be_read_for_a_moment_is_still_there(
    home, capsys, monkeypatch, fails
) -> None:
    _watch(home, capsys)
    message = _send(home)
    assert _kinds(_watch(home, capsys)[1]) == ["new_message"]

    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied", str(message))

    with monkeypatch.context() as patch:
        if fails == "read":
            patch.setattr(oacp_watch, "_message_metadata", refuse)
        else:
            stat = Path.stat
            patch.setattr(
                Path, "stat",
                lambda self, **kw: refuse() if self.name == NAME else stat(self, **kw),
            )
        code, events = _watch(home, capsys, "--show-archived")
    assert (code, _kinds(events)) == (1, ["error"])

    assert _watch(home, capsys, "--show-archived") == (0, [])
    message.unlink()
    assert _kinds(_watch(home, capsys, "--show-archived")[1]) == ["message_archived"]


def test_a_message_archived_during_the_scan_is_not_an_error(home, capsys, monkeypatch) -> None:
    _watch(home, capsys)
    message = _send(home)
    _send(home, "20260102T030406Z_alice_notification.yaml")
    read = oacp_watch._message_metadata

    def archive_first(path, verification):
        if path == message:
            path.unlink()
        return read(path, verification)

    monkeypatch.setattr(oacp_watch, "_message_metadata", archive_first)
    code, events = _watch(home, capsys)
    assert (code, _kinds(events)) == (0, ["new_message"])


def test_an_inbox_that_goes_away_during_the_scan_keeps_the_position(
    home, capsys, monkeypatch
) -> None:
    _watch(home, capsys)
    _send(home)
    _watch(home, capsys)
    before = _state(home).read_text(encoding="utf-8")

    def gone(self):
        raise FileNotFoundError(2, "No such file or directory", str(self))

    with monkeypatch.context() as patch:
        patch.setattr(Path, "iterdir", gone)
        code, events = _watch(home, capsys)
    assert (code, _kinds(events)) == (1, ["error"])
    assert _state(home).read_text(encoding="utf-8") == before


def test_watchers_on_one_position_file_announce_a_message_once(home, capsys) -> None:
    _watch(home, capsys)
    names = [f"20260102T0304{second:02d}Z_alice_notification.yaml" for second in range(40)]
    for name in names:
        _send(home, name)
    watchers = [
        subprocess.Popen(
            [sys.executable, str(SCRIPTS / "oacp_watch.py"), *_args(home)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for _ in range(4)
    ]
    printed = [watcher.communicate(timeout=60) for watcher in watchers]
    assert [err for _, err in printed] == [""] * 4
    events = [json.loads(line) for out, _ in printed for line in out.splitlines()]
    assert sorted(event["file"] for event in events) == names


def test_a_position_file_that_stays_in_use_is_an_error_not_a_wait(
    home, capsys, monkeypatch
) -> None:
    _watch(home, capsys)
    _send(home)
    monkeypatch.setattr(oacp_watch, "LOCK_TIMEOUT", 0.1)
    with oacp_watch._locked_state(_state(home), timeout=1):
        code, events = _watch(home, capsys)
        assert (code, _kinds(events)) == (1, ["error"])
        assert "--state-id" in events[0]["error"]
        # Another position file is not held up.
        assert _watch(home, capsys, "--state-id", "own")[0] == 0
    assert _kinds(_watch(home, capsys)[1]) == ["new_message"]


def test_watch_works_where_no_lock_can_be_taken(home, capsys, monkeypatch) -> None:
    import fcntl

    def unsupported(*args):
        raise OSError(95, "Operation not supported")

    monkeypatch.setattr(fcntl, "flock", unsupported)
    _watch(home, capsys)
    _send(home)
    code, events = _watch(home, capsys)
    assert (code, _kinds(events)) == (0, ["new_message"])


def test_drop_unused_state_deletes_only_unused_positions_of_this_agent(home, capsys) -> None:
    (home / "projects/demo/agents/bob.x/inbox").mkdir(parents=True)
    _watch(home, capsys)
    for state_id in ("old", "fresh", "mine", "busy"):
        _watch(home, capsys, "--state-id", state_id)
    oacp_watch.main(["--agent", "bob.x", "--project", "demo", "--oacp-dir", str(home)])
    _state(home, "bob.notes.json").write_text("not a position file", encoding="utf-8")
    long_ago = time.time() - 40 * 86400
    for path in _state(home).parent.glob("*.json"):
        if path.name != "bob.fresh.json":
            os.utime(path, (long_ago, long_ago))

    with oacp_watch._locked_state(_state(home, "bob.busy.json"), timeout=1):
        code, events = _watch(home, capsys, "--state-id", "mine", "--drop-unused-state", "30d")

    assert (code, events) == (0, [])
    left = {path.name for path in _state(home).parent.iterdir()}
    assert {name for name in left if name.endswith(".json")} == {
        "bob.json", "bob.fresh.json", "bob.mine.json", "bob.busy.json", "bob.x.json",
        "bob.notes.json",
    }
    assert "bob.old.json.lock" not in left


@pytest.mark.parametrize("age", ["now", "0d", "30", "-1d", "2026-01-01"])
def test_drop_unused_state_takes_only_an_age(home, capsys, age) -> None:
    with pytest.raises(SystemExit) as stop:
        oacp_watch.main(_args(home, f"--drop-unused-state={age}"))
    assert stop.value.code == 2
    assert "--drop-unused-state must be a duration" in capsys.readouterr().err


def _lose_reader(home: Path, *args: str) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        subprocess.run(
            [sys.executable, str(SCRIPTS / "oacp_watch.py"), *args, "--oacp-dir", str(home)],
            stdout=writer, stderr=subprocess.DEVNULL, timeout=60,
        )
    finally:
        os.close(writer)


def test_a_failed_first_run_still_sets_the_baseline(home, capsys) -> None:
    """Else the next run would take what came in between for old mail."""
    old = _send(home)
    os.utime(old, (time.time() - 3600,) * 2)
    first = _send(home, "20260102T030406Z_alice_notification.yaml")
    _lose_reader(home, "--agent", "bob", "--project", "demo", "--since", "5m")
    second = _send(home, "20260102T030407Z_alice_notification.yaml")
    for path in (first, second):
        os.utime(path, (time.time() - 600,) * 2)
    code, events = _watch(home, capsys, "--since", "5m")
    assert (code, [event["file"] for event in events]) == (0, [first.name, second.name])


def test_a_reader_that_goes_away_midway_leaves_the_rest_for_the_next_run(home, capsys) -> None:
    for project in ("demo", "p2"):
        (home / f"projects/{project}/agents/bob/inbox").mkdir(parents=True, exist_ok=True)
    everywhere = ["--agent", "bob", "--all-projects", "--json"]
    oacp_watch.main([*everywhere, "--oacp-dir", str(home)])
    source = _send(home).read_bytes()
    (home / "projects/p2/agents/bob/inbox" / NAME).write_bytes(source)
    _lose_reader(home, *everywhere)
    capsys.readouterr()
    assert oacp_watch.main([*everywhere, "--oacp-dir", str(home)]) == 0
    printed = [json.loads(line)["project"] for line in capsys.readouterr().out.splitlines()]
    assert printed == ["demo", "p2"]


def test_projects_that_share_one_position_folder_do_not_block_themselves(home, capsys) -> None:
    (home / "projects/p2/agents/bob/inbox").mkdir(parents=True)
    (home / "projects/demo/state").mkdir()
    (home / "projects/p2/state").symlink_to(home / "projects/demo/state")
    both = ["--agent", "bob", "--project", "demo", "--project", "p2"]
    started = time.monotonic()
    assert oacp_watch.main([*both, "--oacp-dir", str(home)]) == 0
    assert time.monotonic() - started < 5


def test_a_position_folder_that_is_a_link_loop_stops_only_its_project(home, capsys) -> None:
    (home / "projects/p2/agents/bob/inbox").mkdir(parents=True)
    (home / "projects/p2/state").symlink_to("state")
    _send(home)
    code = oacp_watch.main(
        ["--agent", "bob", "--project", "p2", "--project", "demo", "--since", "epoch",
         "--oacp-dir", str(home), "--json"]
    )
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert (code, _kinds(events)) == (1, ["error", "new_message"])


def test_the_short_form_of_project_still_works(home, capsys) -> None:
    assert oacp_watch.main(["--agent", "bob", "--p", "demo", "--oacp-dir", str(home)]) == 0


def test_a_project_that_links_to_another_one_is_scanned_once(home, capsys) -> None:
    (home / "projects/alias").symlink_to("demo", target_is_directory=True)
    both = ["--agent", "bob", "--project", "alias", "--project", "demo"]
    both += ["--oacp-dir", str(home), "--json"]
    assert oacp_watch.main(both) == 0
    _send(home)
    capsys.readouterr()
    assert oacp_watch.main(both) == 0
    assert [json.loads(line)["project"] for line in capsys.readouterr().out.splitlines()] == [
        "alias"
    ]


def test_dropping_unused_positions_spares_one_whose_delivery_just_failed(home, capsys) -> None:
    _watch(home, capsys, "--state-id", "team")
    long_ago = time.time() - 41 * 86400
    os.utime(_state(home, "bob.team.json"), (long_ago, long_ago))
    _send(home)
    _lose_reader(home, "--agent", "bob", "--project", "demo", "--state-id", "team")
    assert _watch(home, capsys, "--state-id", "own", "--drop-unused-state", "30d")[0] == 0
    assert _kinds(_watch(home, capsys, "--state-id", "team")[1]) == ["new_message"]
    assert _watch(home, capsys, "--state-id", "team") == (0, [])


def test_a_position_is_deleted_only_under_its_lock(home, capsys, monkeypatch) -> None:
    _watch(home, capsys, "--state-id", "old")
    old = _state(home, "bob.old.json")
    long_ago = time.time() - 41 * 86400
    os.utime(old, (long_ago, long_ago))
    real_open = os.open

    def read_only_lock(path, *args, **kwargs):
        if str(path) == f"{old}.lock":
            raise PermissionError(13, "Permission denied", str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(os, "open", read_only_lock)
    code, events = _watch(home, capsys, "--drop-unused-state", "30d")
    assert (code, _kinds(events)) == (1, ["error"])
    assert "no lock on it" in events[0]["error"]
    assert old.exists() and old.with_name(old.name + ".lock").exists()


@pytest.mark.parametrize("text", [False, True])
def test_a_watcher_started_without_stdout_leaves_the_message(home, capsys, text) -> None:
    _watch(home, capsys)
    args = [arg for arg in _args(home) if not (text and arg == "--json")]
    command = ["sh", "-c", 'exec "$@" >&-', "sh", sys.executable, str(SCRIPTS / "oacp_watch.py")]

    def run():
        return subprocess.run([*command, *args], stderr=subprocess.PIPE, text=True, timeout=60)

    assert (run().returncode, run().stderr) == (0, "")  # nothing to say
    _send(home)
    silent = run()
    assert silent.returncode == 1
    assert "cannot write events" in silent.stderr and "Traceback" not in silent.stderr
    assert _kinds(_watch(home, capsys)[1]) == ["new_message"]


@pytest.mark.parametrize("known", [False, True], ids=["first-run", "known-cursor"])
@pytest.mark.parametrize("follow", [[], ["--follow"]], ids=["scan", "follow"])
def test_a_lost_reader_does_not_keep_later_projects_from_their_baseline(
    home, capsys, follow, known
) -> None:
    inbox = home / "projects/p2/agents/bob/inbox"
    inbox.mkdir(parents=True)
    both = ["--agent", "bob", "--project", "demo", "--project", "p2", "--json"]
    if known:
        assert oacp_watch.main([*both, "--oacp-dir", str(home)]) == 0
    later = (time.time() - 60,) * 2
    for path in (_send(home), inbox / NAME):
        path.write_bytes((home / f"projects/demo/agents/bob/inbox/{NAME}").read_bytes())
        os.utime(path, later)
    _lose_reader(home, *both, *follow, "--since", "5m")
    for path in (inbox / NAME, home / f"projects/demo/agents/bob/inbox/{NAME}"):
        os.utime(path, (time.time() - 600,) * 2)
    capsys.readouterr()
    assert oacp_watch.main([*both, "--since", "5m", "--oacp-dir", str(home)]) == 0
    printed = [json.loads(line)["project"] for line in capsys.readouterr().out.splitlines()]
    assert printed == ["demo", "p2"]


def test_an_error_line_nobody_reads_ends_without_noise(home) -> None:
    reader, writer = os.pipe()
    os.close(reader)
    try:
        run = subprocess.run(
            [sys.executable, str(SCRIPTS / "oacp_watch.py"), "--agent", "bob", "--project",
             "gone", "--oacp-dir", str(home), "--json"],
            stdout=writer, stderr=subprocess.PIPE, text=True, timeout=60,
        )
    finally:
        os.close(writer)
    assert run.returncode == 1
    assert "Exception ignored" not in run.stderr and "Traceback" not in run.stderr
