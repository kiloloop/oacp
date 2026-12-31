# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Ordinary mapping-reader compatibility with synthetic names and data."""

from __future__ import annotations

import builtins
import datetime as dt
from pathlib import Path
import subprocess
import sys
from unittest import mock

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _oacp_yaml import YAMLMappingError, load_yaml_mapping  # noqa: E402
import agent_profile  # noqa: E402
import autonomy_gate  # noqa: E402
import envelope_compiler  # noqa: E402
from message_verify import MAX_MESSAGE_BYTES  # noqa: E402
import oacp_doctor  # noqa: E402
import oacp_inbox  # noqa: E402
import oacp_watch  # noqa: E402
import send_inbox_message  # noqa: E402
import trust_root  # noqa: E402
import validate_agent_card  # noqa: E402
import validate_message  # noqa: E402


@pytest.fixture
def without_pyyaml(monkeypatch):
    original = builtins.__import__

    def unavailable(name, *args, **kwargs):
        if name == "yaml":
            raise ImportError("synthetic missing PyYAML")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", unavailable)


def test_native_and_string_scalar_modes():
    text = "count: 7\nflag: true\nempty: null\ndate: 2026-10-16\n"
    assert load_yaml_mapping(text) == {
        "count": 7, "flag": True, "empty": None, "date": dt.date(2026, 10, 16),
    }
    assert load_yaml_mapping(text, string_scalars=True) == {
        "count": "7", "flag": "true", "empty": "null", "date": "2026-10-16",
    }


@pytest.mark.parametrize("text", ["", "# empty document\n", "null\n"])
def test_empty_policy_is_explicit(text):
    assert load_yaml_mapping(text, allow_empty=True) == {}
    with pytest.raises(YAMLMappingError, match="top-level YAML must be a mapping"):
        load_yaml_mapping(text)
    assert load_yaml_mapping("{}") == {}


@pytest.mark.parametrize("text", ["[alice, bob]", "alice", "7"])
@pytest.mark.parametrize("string_scalars", [False, True])
def test_non_mapping_roots_are_rejected(text, string_scalars):
    fallback = mock.Mock(return_value={})
    with pytest.raises(YAMLMappingError):
        load_yaml_mapping(text, string_scalars=string_scalars, fallback=fallback)
    fallback.assert_not_called()


def nested(line, first):
    """Ten levels, each of them ten times the one before: 10**10 in 700 bytes."""
    return "".join(
        f"x{i}: &x{i} " + line.format(", ".join([f"*x{i - 1}"] * 10) if i else first) + "\n"
        for i in range(10)
    )


BOMBS = {
    "lists": nested("[{}]", "a"),
    "merge keys": nested("{{<<: [{}]}}", "{a: b}"),
    "holds itself": "x: &x [*x]\n",
}


@pytest.mark.parametrize("string_scalars", [False, True])
@pytest.mark.parametrize("name", sorted(BOMBS))
def test_a_text_that_its_aliases_blow_up_is_refused_before_it_is_built(name, string_scalars):
    with pytest.raises(yaml.YAMLError, match="its aliases repeat too much"):
        load_yaml_mapping(BOMBS[name], string_scalars=string_scalars)


@pytest.mark.parametrize(
    "opened, closed, times", [("", "", 25_000), ("[" * 50, "]" * 50, 500)], ids=["flat", "nested"])
def test_a_text_with_too_many_parts_is_refused_before_all_of_it_is_read(opened, closed, times):
    text = "x: [" + f"{opened}a{closed}, " * times + "]"
    with pytest.raises(yaml.YAMLError, match="more than 20000 parts"):
        load_yaml_mapping(text)


@pytest.mark.parametrize(
    "number", ["1" + ":1" * 1000, "!!int 1" + ":1" * 1000, "1" + ":1" * 1000 + ".5"],
    ids=["whole", "tagged", "with a fraction"],
)
def test_a_number_that_takes_for_ever_is_refused(number):
    with pytest.raises(yaml.YAMLError, match="numbers is too long"):
        load_yaml_mapping(f"x: {number}\n")
    assert load_yaml_mapping("x: " + "9" * 1000)["x"] == int("9" * 1000)
    # Who keeps every value as text makes no number of it, and has nothing to refuse.
    text = number.replace("!!int ", "")
    assert load_yaml_mapping(f"x: {text}\n", string_scalars=True)["x"] == text


def test_a_status_that_never_ends_holds_up_nobody_who_writes_to_its_agent():
    text = BOMBS["lists"] + "status: *x9\n"
    assert send_inbox_message._parse_status_yaml(text) is None
    assert send_inbox_message._parse_status_yaml("status: Paused\n") == "paused"
    with pytest.raises(yaml.YAMLError):
        oacp_doctor._bounded_loader()(text)


@pytest.mark.parametrize(
    "rest", [BOMBS["lists"], "x: " + "9" * 1001 + "\n", "x: " + "[" * 5000 + "\n"],
    ids=["aliases", "long number", "deep"])
def test_nothing_is_taken_from_a_status_that_was_refused(rest):
    """Not even its first line, which counts when the file is only broken."""
    assert send_inbox_message._parse_status_yaml("status: offline\n" + rest) is None
    assert send_inbox_message._parse_status_yaml("status: offline\nx: [\n") == "offline"


def test_a_large_status_file_is_not_read(tmp_path):
    """Comments count for no limit on values, and 20 MB of them hold the sender up for seconds."""
    agent = tmp_path / "agents" / "bob"
    (agent / "inbox").mkdir(parents=True)
    status = agent / "status.yaml"
    said = "status: offline\n"
    room = MAX_MESSAGE_BYTES - len(said)
    status.write_text("#" * (room - 1) + "\n" + said, encoding="utf-8")
    assert "offline" in send_inbox_message._check_recipient_status(tmp_path, "bob", "P2")
    assert not [x for x in oacp_doctor.check_schemas(tmp_path).results if "larger" in x.message]

    status.write_text("#" * room + "\n" + said, encoding="utf-8")
    assert send_inbox_message._check_recipient_status(tmp_path, "bob", "P2") is None
    (found,) = oacp_doctor.check_schemas(tmp_path).results
    assert found.severity.value == "error" and "larger than 1048576 bytes" in found.message
    (found,) = oacp_doctor.check_agent_status(tmp_path).results
    assert "present" in found.message


def test_a_text_with_very_many_parts_still_loads():
    names = [f"agent-{number}" for number in range(15_000)]
    assert load_yaml_mapping(yaml.safe_dump({"to": names}))["to"] == names


@pytest.mark.parametrize("profile", [
    *BOMBS.values(), "x: [" + "a, " * 25_000 + "]", "x: 2026-99-99", "x: !!bool maybe", "x: " + "[" * 5000,
], ids=[*BOMBS, "many parts", "bad date", "bad tag", "deep"])
def test_a_task_profile_is_read_with_the_same_limits(profile):
    """It stands in the body, so the limits for the message do not reach it."""
    body = "Do it.\n\ntask_profile:\n" + "".join(f"  {line}\n" for line in profile.splitlines())
    assert autonomy_gate.extract_task_profile(body) == (None, "task_profile_unparsable")
    declared = "round: 2\n" + profile
    assert "body" in str(autonomy_gate._continuation_declaration(
        {"type": "review_request", "body": declared}))


@pytest.mark.parametrize("read", [
    lambda path: autonomy_gate._parse_yaml_mapping(path.read_bytes(), path),
    lambda path: envelope_compiler._parse_message_snapshot(path.read_bytes(), path),
    trust_root.load_catalog,
], ids=["gate", "envelope", "catalog"])
def test_what_reads_a_file_by_itself_has_the_same_limits(tmp_path, read):
    path = tmp_path / "written_by_another_agent.yaml"
    path.write_text(BOMBS["lists"], encoding="utf-8")
    with pytest.raises(Exception, match="its aliases repeat too much"):
        read(path)


def test_the_probe_for_signed_traffic_has_the_same_limits(tmp_path):
    """It reads whole inboxes, and takes no agent's word from a file over a limit."""
    inbox = tmp_path / "projects/demo/agents/bob/inbox"
    inbox.mkdir(parents=True)
    (inbox / "a.yaml").write_text(BOMBS["lists"] + "from: alice\n", encoding="utf-8")
    assert not trust_root._inbox_has_traffic_from(inbox, "alice")
    (inbox / "b.yaml").write_text("from: alice\n", encoding="utf-8")
    assert trust_root._inbox_has_traffic_from(inbox, "alice")


def test_ordinary_aliases_still_load():
    paths = [f"src/file_{number}.py" for number in range(200)]
    text = yaml.safe_dump({"touched": paths, "tests": paths, "again": [paths, paths]})
    assert "*id001" in text
    assert load_yaml_mapping(text, string_scalars=True)["again"] == [paths, paths]


@pytest.mark.parametrize("field", ["id", "from", "type", "priority", "created_at_utc", "subject"])
def test_one_such_message_does_not_block_the_inbox(tmp_path, field):
    """An unsigned one was enough, wherever `verify_mode` is not `enforce`."""
    inbox = tmp_path / "projects/demo/agents/bob/inbox"
    inbox.mkdir(parents=True)
    good = {
        "id": "msg-20260101000000-alice-0002", "from": "alice", "to": "bob", "type": "question",
        "priority": "P2", "created_at_utc": '"2026-01-01T00:00:00Z"', "subject": "Good",
        "body": "Hello",
    }
    bad = {**good, "id": "msg-20260101000000-alice-0001", field: "*x9"}
    watch = ["oacp_watch.py", "--project", "demo", "--agent", "bob"]

    def run(command):
        scripts = Path(__file__).resolve().parent.parent / "scripts"
        return subprocess.run(
            [sys.executable, str(scripts / command[0]), *command[1:], "--oacp-dir", str(tmp_path)],
            capture_output=True, text=True, timeout=60,
        )

    run(watch)  # its first scan only notes what is there
    for number, (fields, before) in enumerate([(bad, BOMBS["lists"]), (good, "")], 1):
        text = before + "".join(f"{key}: {value}\n" for key, value in fields.items())
        (inbox / f"20260101000000_alice_question_000{number}.yaml").write_text(text)
    for command in (["oacp_inbox.py", "demo", "--agent", "bob"], watch):
        done = run(command)
        assert "Good" in done.stdout, done.stdout + done.stderr
        if command is not watch:
            assert "(invalid YAML)" in done.stdout, done.stdout


def test_malformed_yaml_never_uses_fallback():
    fallback = mock.Mock(return_value={})
    with pytest.raises(yaml.YAMLError):
        load_yaml_mapping("field: [broken", fallback=fallback)
    fallback.assert_not_called()
    # Even an ImportError from the parser is not a missing dependency.
    with mock.patch.object(yaml, "load", side_effect=ImportError("parser failure")):
        with pytest.raises(ImportError, match="parser failure"):
            load_yaml_mapping("field: value", fallback=fallback)
    fallback.assert_not_called()


def test_fallback_only_when_pyyaml_import_is_missing(without_pyyaml):
    text = "field: value"
    fallback = mock.Mock(return_value={"field": "value"})
    assert load_yaml_mapping(text, fallback=fallback) == {"field": "value"}
    fallback.assert_called_once_with(text)
    with pytest.raises(ImportError, match="synthetic missing PyYAML"):
        load_yaml_mapping(text)
    with pytest.raises(YAMLMappingError):
        load_yaml_mapping(text, fallback=lambda raw: [])
    with pytest.raises(ValueError, match="^bounded parser failure$"):
        load_yaml_mapping(
            text, fallback=mock.Mock(side_effect=ValueError("bounded parser failure")),
            parse_error=lambda exc: RuntimeError(f"native parser: {exc}"),
        )


def test_snapshot_wrappers_use_exact_supplied_bytes_and_string_scalars(monkeypatch):
    def no_read(*args, **kwargs):
        raise AssertionError("snapshot parser must not reread a path")

    monkeypatch.setattr(Path, "read_text", no_read)
    monkeypatch.setattr(Path, "read_bytes", no_read)
    for module in (oacp_inbox, oacp_watch):
        assert module._parse_yaml_mapping_bytes(b"flag: true\r\ncount: 7\r\n", Path("unused")) == {
            "flag": "true", "count": "7",
        }
        assert module._parse_yaml_mapping_bytes(b"", Path("unused")) == {}
        with pytest.raises(ValueError, match="^top-level YAML must be a mapping: unused$"):
            module._parse_yaml_mapping_bytes(b"[alice]", Path("unused"))
        with pytest.raises(yaml.YAMLError):
            module._parse_yaml_mapping_bytes(b"field: [broken", Path("unused"))


def test_validation_and_profile_wrappers_keep_native_modes_and_errors(tmp_path):
    path = tmp_path / "sample.yaml"
    path.write_text("flag: true\ncount: 7\n")
    assert validate_message._load_message(path.read_text()) == {"flag": "true", "count": "7"}
    assert validate_agent_card._load_yaml(path) == {"flag": True, "count": 7}
    assert agent_profile._load_yaml(path) == {"flag": True, "count": 7}
    path.write_text("")
    assert validate_message._load_message("") == {}
    assert validate_agent_card._load_yaml(path) == {}
    assert agent_profile._load_yaml(path) == {}
    path.write_text("[alice]")
    with pytest.raises(validate_message.MessageValidationError, match="^top-level YAML must be a mapping/object$"):
        validate_message._load_message(path.read_text())
    with pytest.raises(ValueError, match="^top-level YAML must be a mapping$"):
        validate_agent_card._load_yaml(path)
    with pytest.raises(ValueError, match="^top-level YAML must be a mapping: "):
        agent_profile._load_yaml(path)
    path.write_text("field: [broken")
    with pytest.raises(validate_message.MessageValidationError, match="^YAML parse error: "):
        validate_message._load_message(path.read_text())
    with pytest.raises(ValueError, match="^YAML parse error: "):
        validate_agent_card._load_yaml(path)
    with pytest.raises(ValueError, match="^invalid YAML in "):
        agent_profile._load_yaml(path)


def test_wrapper_fallbacks_and_required_profile_dependency(tmp_path, without_pyyaml, monkeypatch):
    text = "name: alice\nbody: sample\n"
    path = tmp_path / "sample.yaml"
    path.write_text(text)
    assert validate_message._load_message(text) == {"name": "alice", "body": "sample"}
    assert validate_agent_card._load_yaml(path) == {"name": "alice", "body": "sample"}
    for module in (oacp_inbox, oacp_watch):
        assert module._parse_yaml_mapping_bytes(text.encode(), path) == {"name": "alice", "body": "sample"}
    with pytest.raises(validate_message.MessageValidationError, match="^line 1: expected key: value$"):
        validate_message._load_message("not a mapping")

    # Realistic nested list format with synthetic names.
    path.write_text(
        "capabilities:\n  tools:\n    - id: first\n      tags: [one, 'two #2']\n"
        "    - id: second\ndescription: 'A # B' # note\n"
    )
    assert validate_agent_card._load_yaml(path) == {
        "capabilities": {"tools": [{"id": "first", "tags": ["one", "two #2"]}, {"id": "second"}]},
        "description": "A # B",
    }
    monkeypatch.setattr(validate_agent_card, "_parse_simple_yaml", mock.Mock(side_effect=ValueError("bounded parser failure")))
    with pytest.raises(ValueError, match="^bounded parser failure$"):
        validate_agent_card._load_yaml(path)
    monkeypatch.setattr(agent_profile, "yaml", None)
    with pytest.raises(RuntimeError, match="^PyYAML is required: pip install pyyaml$"):
        agent_profile._load_yaml(path)
