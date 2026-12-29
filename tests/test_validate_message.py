# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""Tests for validate_message.py — inbox protocol v2 features."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _oacp_constants import AGENT_RE  # noqa: E402
from validate_message import validate_message_dict, validate_message_file  # noqa: E402


def _base_msg(**overrides):
    """Build a minimal valid message dict with optional overrides."""
    msg = {
        "id": "msg-20260213120000-claude-ab12",
        "from": "claude",
        "to": "codex",
        "type": "task_request",
        "priority": "P2",
        "created_at_utc": "2026-02-13T12:00:00Z",
        "subject": "Test subject",
        "body": "Test body",
    }
    msg.update(overrides)
    return msg


class TestToListAccepted(unittest.TestCase):
    def test_to_list_accepted(self):
        msg = _base_msg(to=["codex", "gemini"])
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])

    def test_to_single_string_still_works(self):
        msg = _base_msg(to="codex")
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])


class TestToListMaxExceeded(unittest.TestCase):
    def test_to_list_max_exceeded(self):
        recipients = [f"agent{i}" for i in range(11)]
        msg = _base_msg(to=recipients)
        errors = validate_message_dict(msg)
        self.assertTrue(any("exceeds maximum of 10" in e for e in errors))


class TestToListSelfSend(unittest.TestCase):
    def test_sender_in_list_rejected(self):
        msg = _base_msg(**{"from": "claude", "to": ["claude", "codex"]})
        errors = validate_message_dict(msg)
        self.assertTrue(any("must not include the sender" in e for e in errors))

    def test_sender_with_leading_underscore_rejected(self):
        msg = _base_msg(**{"from": "_bot"})
        errors = validate_message_dict(msg)
        self.assertTrue(any(AGENT_RE.pattern in e for e in errors))


class TestHandoffBroadcastRejected(unittest.TestCase):
    def test_handoff_broadcast_rejected(self):
        msg = _base_msg(type="handoff", to=["codex", "gemini"])
        # Handoff body contents must not suppress the envelope broadcast error.
        errors = validate_message_dict(msg)
        self.assertTrue(any("does not support broadcast" in e for e in errors))


class TestExpiresAtValid(unittest.TestCase):
    def test_expires_at_valid(self):
        msg = _base_msg(expires_at="2026-02-14T12:00:00Z")
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])

    def test_expires_at_empty_ok(self):
        msg = _base_msg()  # no expires_at
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])


class TestExpiresAtInvalidFormat(unittest.TestCase):
    def test_expires_at_invalid_format(self):
        msg = _base_msg(expires_at="not-a-date")
        errors = validate_message_dict(msg)
        self.assertTrue(any("expires_at" in e for e in errors))

    def test_expires_at_wrong_format(self):
        msg = _base_msg(expires_at="2026-02-14 12:00:00")
        errors = validate_message_dict(msg)
        self.assertTrue(any("expires_at" in e for e in errors))


class TestChannelAccepted(unittest.TestCase):
    def test_channel_accepted(self):
        msg = _base_msg(channel="review")
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])

    def test_channel_with_hyphens(self):
        msg = _base_msg(channel="my-channel_01")
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])


class TestChannelTooLong(unittest.TestCase):
    def test_channel_too_long(self):
        msg = _base_msg(channel="a" * 65)
        errors = validate_message_dict(msg)
        self.assertTrue(any("channel" in e for e in errors))

    def test_channel_invalid_chars(self):
        msg = _base_msg(channel="my channel!")
        errors = validate_message_dict(msg)
        self.assertTrue(any("channel" in e for e in errors))


class TestAutonomyHintAccepted(unittest.TestCase):
    def test_autonomy_hint_accepted(self):
        msg = _base_msg(autonomy_hint="auto_proceed")
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])

    def test_autonomy_hint_invalid_rejected(self):
        msg = _base_msg(autonomy_hint="totally_invalid_value")
        errors = validate_message_dict(msg)
        self.assertTrue(any("autonomy_hint" in e and "auto_proceed" in e for e in errors))

    def test_autonomy_hint_must_be_scalar(self):
        msg = _base_msg(autonomy_hint={"mode": "auto_proceed"})
        errors = validate_message_dict(msg)
        self.assertTrue(any("autonomy_hint" in e for e in errors))


class TestReviewTelemetryFields(unittest.TestCase):
    def test_all_six_fields_are_accepted_for_review_messages(self):
        msg = _base_msg(
            type="review_lgtm",
            model="gpt-5",
            turns=3,
            input_tokens=1200,
            output_tokens=450,
            wall_time_s=12.5,
            est_cost_usd=0.42,
        )
        self.assertEqual(validate_message_dict(msg), [])

    def test_an_id_that_yaml_does_not_read_as_text_is_refused(self):
        for message_id in (123, 0, 1.5, True, False):
            self.assertEqual(
                validate_message_dict(_base_msg(id=message_id)),
                ["field 'id' must be text: put it in quotes"],
            )
            self.assertEqual(validate_message_dict(_base_msg(id=str(message_id))), [])

    def test_a_file_is_checked_for_an_id_that_is_not_text(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "message.yaml"
            rest = yaml.safe_dump({k: v for k, v in _base_msg().items() if k != "id"})
            for written, errors in (
                ("msg-1", 0), ('"123"', 0), ("'true'", 0), ("!!str 123", 0), ("&a msg-1", 0),
                ("123", 1), ("0x7b", 1), ("1e3", 0), ("1.5", 1), ("true", 1), ("yes", 1),
                ("2026-02-13", 1), ("~", 1), ("", 1), ("[a]", 1), ("&a 123", 1), ("=", 1),
            ):
                # The gate cannot make a value of the last two subjects.
                for subject in ("hello", "2026-02-28", "2026-02-29", "!!int x"):
                    with self.subTest(id=written, subject=subject):
                        text = rest.replace("subject: ", f"subject: {subject} #")
                        path.write_text(f"id: {written}\n{text}", encoding="utf-8")
                        self.assertEqual(len(validate_message_file(path)), errors)

    def test_the_check_of_the_id_leaves_a_long_number_in_another_field_alone(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "message.yaml"
            for body in ("9" * 1_000, "9" * 1_001, "9" * 9_000, '"' + "9" * 1_001 + '"'):
                for written, errors in (("msg-1", 0), ("123", 1)):
                    with self.subTest(length=len(body), id=written):
                        text = yaml.safe_dump(_base_msg(id="ID", body="BODY"))
                        text = text.replace("id: ID", f"id: {written}").replace("BODY", body)
                        path.write_text(text, encoding="utf-8")
                        self.assertEqual(len(validate_message_file(path)), errors)

    def test_numeric_strings_from_yaml_base_loader_are_accepted(self):
        msg = _base_msg(
            type="review_feedback",
            model="claude-opus",
            turns="2",
            input_tokens="1000",
            output_tokens="250",
            wall_time_s="8.75",
            est_cost_usd="0.10",
        )
        self.assertEqual(validate_message_dict(msg), [])

    def test_telemetry_is_rejected_outside_review_loop(self):
        errors = validate_message_dict(_base_msg(model="gpt-5"))
        self.assertTrue(any("review telemetry fields" in error for error in errors))

    def test_invalid_telemetry_types_are_rejected(self):
        msg = _base_msg(
            type="review_addressed",
            model="",
            turns=-1,
            input_tokens="many",
            output_tokens=True,
            wall_time_s="NaN",
            est_cost_usd=-0.01,
        )
        errors = validate_message_dict(msg)
        for field in (
            "model",
            "turns",
            "input_tokens",
            "output_tokens",
            "wall_time_s",
            "est_cost_usd",
        ):
            self.assertTrue(any(field in error for error in errors), field)


class TestBackwardCompatStringTo(unittest.TestCase):
    def test_backward_compat_string_to(self):
        """v1 messages with string 'to' field must still validate."""
        msg = _base_msg(to="codex")
        errors = validate_message_dict(msg)
        self.assertEqual(errors, [])


class TestWorkflowBodyBoundary(unittest.TestCase):
    def test_errors_api_stays_compatible_without_collector(self):
        for kind in ("handoff", "handoff_complete"):
            self.assertEqual(validate_message_dict(_base_msg(type=kind)), [])

    def test_body_validation_leaves_message_and_compatibility_collector_unchanged(self):
        for kind in ("handoff", "handoff_complete"):
            msg = _base_msg(type=kind)
            original = dict(msg)
            notes = [{"code": "caller_note"}]
            self.assertEqual(validate_message_dict(msg, advisories=notes), [])
            self.assertEqual(msg, original)
            self.assertEqual(notes, [{"code": "caller_note"}])

    def test_workflow_body_does_not_hide_envelope_error(self):
        for kind in ("handoff", "handoff_complete"):
            notes = []
            errors = validate_message_dict(
                _base_msg(type=kind, expires_at="invalid"), advisories=notes
            )
            self.assertTrue(any("expires_at" in error for error in errors))
            self.assertEqual(notes, [])


class TestSeveralFiles(unittest.TestCase):
    """The quickstart checks a whole inbox with one glob."""

    def run_main(self, *args):
        script = Path(__file__).resolve().parent.parent / "scripts" / "validate_message.py"
        return subprocess.run(
            [sys.executable, str(script), *map(str, args)], capture_output=True, text=True
        )

    def test_each_file_is_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            good, other, bad = (Path(tmp, name) for name in ("a.yaml", "b.yaml", "c.yaml"))
            for path in (good, other):
                path.write_text(yaml.safe_dump(_base_msg()), encoding="utf-8")
            bad.write_text("id: x\n", encoding="utf-8")

            result = self.run_main(good, other)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f"OK: {good}\nOK: {other}\n")

            result = self.run_main(bad, good)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, f"OK: {good}\n")
            for line in result.stderr.splitlines():
                self.assertTrue(line.startswith(f"ERROR: {bad}: "), line)

            alone = self.run_main(bad)
            self.assertEqual(alone.returncode, 1)
            self.assertNotIn(str(bad), alone.stderr)


if __name__ == "__main__":
    unittest.main()
