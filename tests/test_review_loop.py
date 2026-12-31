# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""Tests for review loop message type validation."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from validate_message import validate_message_dict  # noqa: E402


# Realistic review envelopes with synthetic participants and content.
def _make_message(**overrides):
    """Build a valid baseline message dict, applying any overrides."""
    base = {
        "id": "msg-20260213T1000Z-author-001",
        "from": "author",
        "to": "reviewer",
        "type": "review_request",
        "priority": "P1",
        "created_at_utc": "2026-02-13T10:00:00Z",
        "subject": "Review: test PR",
        "body": "pr: 86\nbranch: author/test\ndiff_summary: test changes",
    }
    base.update(overrides)
    return base


class TestReviewMessages(unittest.TestCase):
    def test_review_request_with_or_without_related_pr(self):
        for fields in ({}, {"related_pr": "86"}):
            with self.subTest(fields=fields):
                self.assertEqual(validate_message_dict(_make_message(**fields)), [])

    def test_review_bodies_are_preserved(self):
        for kind, body in (
            (
                "review_request",
                "pr: 86\nbranch: author/review-loop\ndiff_summary: adds protocol\n"
                "handoff_ref: packets/handoff/20260213.yaml",
            ),
            (
                "review_feedback",
                "findings_packet: packets/findings/20260213_test_r1.yaml\n"
                "round: 1\nblocking_count: 2",
            ),
            (
                "review_feedback",
                "findings_packet: packets/findings/20260213_reviewer_r1.yaml\n"
                "round: 1\nblocking_count: 0",
            ),
            (
                "review_feedback",
                "findings_packet: packets/findings/test_r3.yaml\nround: 3\n"
                "blocking_count: 1\nescalation: max_rounds_exceeded",
            ),
            (
                "review_addressed",
                "commit_sha: abc1234\nchanges_summary: Fixed issue\nround: 1",
            ),
            ("review_lgtm", "quality_gate_result: pass\nmerge_ready: true"),
        ):
            with self.subTest(kind=kind, body=body):
                message = _make_message(type=kind, body=body)
                self.assertEqual(validate_message_dict(message), [])
                self.assertEqual(message["body"], body)

    def test_non_review_types_still_accept_opaque_bodies(self):
        for kind in (
            "task_request", "question", "notification", "handoff", "handoff_complete",
            "follow_up", "brainstorm_request", "brainstorm_followup",
        ):
            with self.subTest(kind=kind):
                self.assertEqual(validate_message_dict(_make_message(type=kind)), [])

    def test_invalid_types(self):
        for kind in ("invalid_type", "", "review_requst"):
            with self.subTest(kind=kind):
                errors = validate_message_dict(_make_message(type=kind))
                self.assertTrue(any("type" in e for e in errors), errors)

    def test_review_messages_still_require_valid_envelope_fields(self):
        for kind, field, value in (
            ("review_request", "subject", None),
            ("review_feedback", "priority", "P9"),
            ("review_lgtm", "from", "invalid agent name with spaces"),
            ("review_addressed", "created_at_utc", "not-a-date"),
        ):
            with self.subTest(kind=kind, field=field):
                msg = _make_message(type=kind)
                if value is None:
                    del msg[field]
                else:
                    msg[field] = value
                errors = validate_message_dict(msg)
                self.assertTrue(any(field in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
