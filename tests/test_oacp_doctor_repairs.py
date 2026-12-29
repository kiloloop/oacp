# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""oacp doctor: no false alarms, and a --fix that never leaves less than it found."""

from __future__ import annotations

import datetime as dt
import errno
import os
import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import oacp_doctor  # noqa: E402
import trust_cli  # noqa: E402
from oacp_doctor import Severity  # noqa: E402

NOW = dt.datetime(2026, 3, 10, 12, tzinfo=dt.timezone.utc)
STATUS = "runtime: {0}\nstatus: available\ncapabilities: [headless]\nupdated_at: {1}\n"


@pytest.fixture
def home(tmp_path: Path) -> Path:
    home = tmp_path / "home"
    (home / "projects/demo/agents/codex/inbox").mkdir(parents=True)
    return home


def _agent(home: Path, name: str = "codex") -> Path:
    return home / "projects/demo/agents" / name


def _fix(home: Path) -> tuple[list, list[str]]:
    project = home / "projects/demo"
    categories = [oacp_doctor.check_schemas(project), oacp_doctor.check_agent_status(project)]
    return categories, oacp_doctor.apply_fixes(categories, home, "demo")


def _rows(categories: list, name: str = "codex/status.yaml") -> list:
    return [row for cat in categories for row in cat.results if row.name == name]


# ── --fix ─────────────────────────────────────────────────────────────────


def test_fix_keeps_the_status_file_when_the_disk_is_full(home, monkeypatch) -> None:
    status = _agent(home) / "status.yaml"
    before = STATUS.format("codex", '"2026-01-01T00:00:00Z"')
    status.write_text(before, encoding="utf-8")

    def full_disk(handle):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "fsync", full_disk)
    categories, fixed = _fix(home)
    assert [path.name for path in _agent(home).iterdir() if path.is_file()] == ["status.yaml"]
    assert fixed == []
    assert status.read_text(encoding="utf-8") == before
    row = _rows(categories)[-1]
    assert row.severity == Severity.error  # so that doctor exits with 1
    assert "No space left on device" in row.fix_hint


def _full_status(date: str = '"2026-01-01T00:00:00Z"') -> str:
    return STATUS.format("codex", date).replace("available", "busy")


@pytest.mark.parametrize(
    "before, when",
    [(None, "template"), ("", "template"), (None, "fsync"), ("", "fsync"), (_full_status(), "fsync")],
)
def test_fix_leaves_what_an_agent_saves_meanwhile(home, monkeypatch, before, when) -> None:
    status = _agent(home) / "status.yaml"
    if before is not None:
        status.write_text(before, encoding="utf-8")
    project = home / "projects/demo"
    categories = [oacp_doctor.check_schemas(project), oacp_doctor.check_agent_status(project)]
    newer = _full_status('"2026-03-10T11:59:00Z"') + "current_task: new\n"
    module, name = (os, "fsync") if when == "fsync" else (oacp_doctor, "_bundled_status_template")
    original = getattr(module, name)

    def save_first(*args):
        status.write_text(newer, encoding="utf-8")
        return original(*args)

    monkeypatch.setattr(module, name, save_first)
    assert oacp_doctor.apply_fixes(categories, home, "demo") == []
    assert "changed while doctor ran" in _rows(categories)[-1].fix_hint
    assert status.read_text(encoding="utf-8") == newer
    assert not list(_agent(home).glob(".status.yaml.*"))


@pytest.mark.parametrize(
    "text",
    [
        _full_status("\n  2020-01-01T00:00:00Z"),
        _full_status('"2020-01-01T00:00:00Z"').replace("updated_at", '"updated_at"'),
        '{runtime: codex, status: busy, capabilities: [], updated_at: "2020-01-01T00:00:00Z"}\n',
    ],
    ids=["value on the next line", "quoted key", "flow mapping"],
)
def test_fix_says_when_it_cannot_renew_the_date(home, text) -> None:
    status = _agent(home) / "status.yaml"
    status.write_text(text, encoding="utf-8")
    categories, fixed = _fix(home)
    assert fixed == []
    assert status.read_text(encoding="utf-8") == text
    assert "by hand" in _rows(categories)[-1].fix_hint


def test_fix_keeps_the_line_endings(home) -> None:
    status = _agent(home) / "status.yaml"
    status.write_bytes(_full_status().replace("\n", "\r\n").encode())
    assert _fix(home)[1] == ["Updated codex/status.yaml timestamp"]
    assert status.read_bytes().count(b"\r\n") == _full_status().count("\n")


def test_fix_does_not_touch_a_file_it_cannot_replace_in_one_step(home) -> None:
    status = _agent(home) / "status.yaml"
    status.write_text(_full_status(), encoding="utf-8")
    os.link(status, home / "second-name")
    categories, fixed = _fix(home)
    assert fixed == []
    assert status.read_text(encoding="utf-8") == _full_status()
    row = _rows(categories)[-1]
    assert (row.severity, "hard link" in row.fix_hint) == (Severity.error, True)


@pytest.mark.skipif(os.geteuid() == 0, reason="root can write everywhere")
def test_fix_does_not_truncate_in_a_folder_it_cannot_write(home) -> None:
    status = _agent(home) / "status.yaml"
    status.write_text(_full_status(), encoding="utf-8")
    _agent(home).chmod(0o555)
    try:
        categories, fixed = _fix(home)
    finally:
        _agent(home).chmod(0o755)
    assert (fixed, _rows(categories)[-1].severity) == ([], Severity.error)
    assert status.read_text(encoding="utf-8") == _full_status()


def test_fix_does_not_follow_a_link_to_a_pipe(home) -> None:
    os.mkfifo(home / "pipe")
    (_agent(home) / "status.yaml").symlink_to(home / "pipe")
    categories, fixed = _fix(home)
    assert (fixed, _rows(categories)[-1].severity) == ([], Severity.error)


@pytest.mark.parametrize("source", ["agent_card.yaml", "profile.yaml"])
@pytest.mark.parametrize("before", [None, ""])
def test_fix_takes_the_runtime_that_the_agent_declares(home, source, before) -> None:
    agent = _agent(home, "sample_agent")
    agent.mkdir()
    if before is not None:
        (agent / "status.yaml").write_text(before, encoding="utf-8")
    declared = agent if source == "agent_card.yaml" else home / "agents/sample_agent"
    declared.mkdir(parents=True, exist_ok=True)
    (declared / source).write_text("runtime: codex\n", encoding="utf-8")
    _fix(home)
    data = yaml.safe_load((agent / "status.yaml").read_text(encoding="utf-8"))
    assert data["runtime"] == "codex"
    assert "headless" in data["capabilities"] and "mcp_tools" not in data["capabilities"]


@pytest.mark.parametrize("left", ["", "\n"])
def test_fix_recreates_a_status_file_that_was_cut_off_to_nothing(home, left) -> None:
    status = _agent(home) / "status.yaml"
    status.write_text(left, encoding="utf-8")
    categories, fixed = _fix(home)
    assert fixed == ["Created codex/status.yaml"]
    assert {row.severity for row in _rows(categories)} == {Severity.ok}
    assert yaml.safe_load(status.read_text(encoding="utf-8"))["runtime"] == "codex"
    assert _fix(home)[1] == []


def test_fix_leaves_a_damaged_status_file_with_content_alone(home) -> None:
    status = _agent(home) / "status.yaml"
    status.write_text("# my notes\nruntime: [", encoding="utf-8")
    assert _fix(home)[1] == []
    assert status.read_text(encoding="utf-8") == "# my notes\nruntime: ["


@pytest.mark.parametrize("agent", ["codex", "claude", "sample_agent"])
def test_fix_does_not_give_an_agent_the_example_model(home, agent) -> None:
    _agent(home, agent).mkdir(exist_ok=True)
    _fix(home)
    text = (_agent(home, agent) / "status.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    assert data["model"] == "unknown"
    assert ("parallel_teams" in data["capabilities"]) == (agent == "claude")
    assert ("headless" in data["capabilities"]) == (agent != "sample_agent")
    assert oacp_doctor._validate_status_data(data, agent) == []


def test_a_homes_own_template_keeps_its_values(home) -> None:
    (home / "templates").mkdir()
    (home / "templates/agent_status.template.yaml").write_text(
        STATUS.format("claude", '"2026-02-16T20:00:00Z"') + "model: my-model\n",
        encoding="utf-8",
    )
    _agent(home, "claude").mkdir()
    _fix(home)
    models = {
        name: yaml.safe_load((_agent(home, name) / "status.yaml").read_text())["model"]
        for name in ("claude", "codex")
    }
    assert models == {"claude": "my-model", "codex": "my-model"}


@pytest.mark.parametrize("before", [None, ""])
def test_fix_does_not_call_a_file_valid_that_the_template_made_invalid(home, before) -> None:
    (home / "templates").mkdir()
    (home / "templates/agent_status.template.yaml").write_text("status: nap\n", encoding="utf-8")
    if before is not None:
        (_agent(home) / "status.yaml").write_text(before, encoding="utf-8")
    rows = _rows(_fix(home)[0])
    assert len(rows) == (1 if before is None else 2)
    for row in rows:
        assert row.severity == Severity.error
        assert "status 'nap'" in row.message


def test_fix_works_without_the_list_of_default_capabilities(home, monkeypatch) -> None:
    monkeypatch.setattr(oacp_doctor, "_runtime_capabilities", lambda runtime: None)
    assert _fix(home)[1] == ["Created codex/status.yaml"]
    data = yaml.safe_load((_agent(home) / "status.yaml").read_text(encoding="utf-8"))
    assert (data["model"], "headless" in data["capabilities"]) == ("unknown", True)


# ── status.yaml ───────────────────────────────────────────────────────────


def test_a_date_without_quotes_is_valid(home) -> None:
    status = _agent(home) / "status.yaml"
    project = home / "projects/demo"
    status.write_text(STATUS.format("codex", "2026-03-10T11:30:00Z"), encoding="utf-8")
    assert _rows([oacp_doctor.check_schemas(project)])[0].severity == Severity.ok
    current = oacp_doctor.check_agent_status(project, now_fn=lambda: NOW)
    assert _rows([current])[0].severity == Severity.ok
    old = oacp_doctor.check_agent_status(project, now_fn=lambda: NOW + dt.timedelta(days=1))
    assert "stale" in _rows([old])[0].message


@pytest.mark.parametrize("date", ["2026-03-10", "2026-03-10T11:30:00+02:00", "'yesterday'"])
def test_a_date_that_is_not_utc_is_still_an_error(home, date) -> None:
    (_agent(home) / "status.yaml").write_text(STATUS.format("codex", date), encoding="utf-8")
    row = _rows([oacp_doctor.check_schemas(home / "projects/demo")])[0]
    assert row.severity == Severity.error


def test_an_old_status_file_does_not_read_like_a_crash(home) -> None:
    (_agent(home) / "status.yaml").write_text(
        STATUS.format("codex", '"2026-03-09T11:00:00Z"'), encoding="utf-8"
    )
    row = _rows([
        oacp_doctor.check_agent_status(home / "projects/demo", now_fn=lambda: NOW)
    ])[0]
    assert "stale (updated 25h ago)" in row.message
    assert not re.search("exited|crash|clean close", row.message + row.fix_hint)


# ── inbox ─────────────────────────────────────────────────────────────────


def _inbox_row(home: Path):
    return oacp_doctor.check_inbox_health(
        home / "projects/demo", now_fn=lambda: NOW
    ).results[0]


@pytest.mark.parametrize(
    "name, stale",
    [
        ("20260303120000_claude_task_request_a1b2.yaml", 168),
        ("20260303T120000Z_claude_task_request.yaml", 168),
        ("20260303T1200Z_claude_task_request.yaml", 168),
        ("20260310113000_claude_task_request_a1b2.yaml", None),
        ("20991231235959_claude_task_request_a1b2.yaml", None),  # a wrong clock
        ("20261399999999_claude_task_request_a1b2.yaml", None),
        ("note.yaml", None),
    ],
)
def test_a_copied_message_is_as_old_as_its_name_says(home, name, stale) -> None:
    message = _agent(home) / "inbox" / name
    message.write_text("id: x\n", encoding="utf-8")
    os.utime(message, (NOW.timestamp(),) * 2)
    row = _inbox_row(home)
    if stale is None:
        assert row.severity == Severity.ok
    else:
        assert row.severity == Severity.warn
        assert f"oldest {stale}h stale" in row.message


def test_a_message_archived_while_doctor_counts_is_skipped(home, monkeypatch) -> None:
    inbox = _agent(home) / "inbox"
    for name in ("a.yaml", "b.yaml"):
        (inbox / name).write_text("id: x\n", encoding="utf-8")
        os.utime(inbox / name, (NOW.timestamp(),) * 2)
    message_time = oacp_doctor._message_time

    def archive_first(path):
        if path.name == "a.yaml":
            path.unlink()
        return message_time(path)

    monkeypatch.setattr(oacp_doctor, "_message_time", archive_first)
    row = _inbox_row(home)
    assert (row.severity, row.message) == (Severity.ok, "codex/inbox — 1 message(s)")


# ── decision records ──────────────────────────────────────────────────────


def _policy_row(home: Path):
    category = oacp_doctor.check_autonomy(home / "projects/demo")
    return next(row for row in category.results if "policy-refs" in row.name)


def test_a_moved_home_does_not_lose_the_policy_of_its_records(home, tmp_path) -> None:
    config = _agent(home) / "config.yaml"
    config.write_text("autonomy:\n  default_mode: always_pause\n", encoding="utf-8")
    records = _agent(home) / "audit/autonomy_decisions"
    records.mkdir(parents=True)
    (records / "one.yaml").write_text(f"policy_path: {config}\n", encoding="utf-8")
    moved = tmp_path / "moved"
    shutil.move(home, moved)
    assert _policy_row(moved).severity == Severity.ok

    (_agent(moved) / "config.yaml").unlink()
    assert _policy_row(moved).severity == Severity.warn


def test_the_same_file_of_another_project_does_not_count(home) -> None:
    (_agent(home) / "config.yaml").write_text("{}\n", encoding="utf-8")
    records = _agent(home) / "audit/autonomy_decisions"
    records.mkdir(parents=True)
    (records / "one.yaml").write_text(
        "policy_path: /gone/projects/other/agents/codex/config.yaml\n", encoding="utf-8"
    )
    assert _policy_row(home).severity == Severity.warn


# ── script pins ───────────────────────────────────────────────────────────


def test_the_command_for_a_changed_script_can_be_pasted(home, tmp_path) -> None:
    script = tmp_path / "my tools" / "it's done.sh"
    script.parent.mkdir()
    script.write_text("true\n", encoding="utf-8")
    config = _agent(home) / "config.yaml"
    config.write_text(yaml.safe_dump({"envelope": {"trusted_scripts": [
        {"path": str(script), "sha256": "0" * 64, "env": ["DONE_TYPE", "DONE_ID"]},
    ]}}), encoding="utf-8")

    def pins():
        category = oacp_doctor.check_autonomy(home / "projects/demo")
        return [r for r in category.results if "trusted_scripts" in r.name]

    command = shlex.split(pins()[-1].fix_hint.split("re-pin: ")[1])
    assert command[:3] == ["oacp", "trust", "pin-script"]
    assert trust_cli.main([*command[2:], "--oacp-dir", str(home)]) == 0
    entry = yaml.safe_load(config.read_text())["envelope"]["trusted_scripts"][0]
    assert entry["env"] == ["DONE_TYPE", "DONE_ID"]
    assert [row.severity for row in pins()] == [Severity.ok]
