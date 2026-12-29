# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Exercise private review admission through the signed CLI and its audit store."""

from __future__ import annotations

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))

import autonomy_gate  # noqa: E402
import trust_cli  # noqa: E402
from finalize_autonomy_record import validate_audit_record  # noqa: E402
from message_signing import (  # noqa: E402
    CRYPTO_AVAILABLE,
    generate_keypair,
    load_signers,
    sign_and_append,
)
from send_inbox_message import build_message_dict, render_yaml  # noqa: E402
from trust_root import import_public_stub  # noqa: E402

pytestmark = pytest.mark.skipif(
    not CRYPTO_AVAILABLE, reason="requires the crypto extra"
)


# Realistic receiver layout and wire format, synthetic names and message data.
class Receiver:
    def __init__(self, home):
        self.home = home
        project = home / "projects" / "sample"
        self.root = project / "agents" / "reviewer"
        self.audit = self.root / "audit" / "autonomy_decisions"
        self.config = self.root / "config.yaml"
        (self.root / "inbox").mkdir(parents=True)
        (home / "keys").mkdir()
        generate_keypair("reviewer", home)
        author = generate_keypair("author", home)
        import_public_stub(
            Path(author["public_stub_path"]), project, receiver="reviewer"
        )
        self.signers = load_signers("author", home)

    def configure(
        self, enabled=True, *, mode="enforce", signed=True, grants=False, **settings
    ):
        template = (
            Path(__file__).parent
            / "conformance/autonomy/configs/auto_review_continuation_enabled.yaml"
        )
        config = yaml.safe_load(template.read_text(encoding="utf-8"))
        config["signing"] = {"verify_mode": mode}
        policy = config["autonomy"]
        policy["continuation_grants"]["enabled"] = grants
        policy["private_repo_allowlist"] = ["Sample/Widget"]
        if enabled is not None:
            policy["allow_private_reviews"] = enabled
        policy.update(settings)
        self.config.write_text(yaml.safe_dump(config), encoding="utf-8")
        if signed:
            assert (
                trust_cli.main(
                    [
                        "sign-policy",
                        "--project",
                        "sample",
                        "--agent",
                        "reviewer",
                        "--oacp-dir",
                        str(self.home),
                    ]
                )
                == 0
            )

    def request(
        self,
        number=1,
        *,
        signed=True,
        kind="review_request",
        related="7",
        text=None,
        **fields,
    ):
        data = {"repo": "sample/widget", "pr": 7, "round": 1, **fields}
        message = build_message_dict(
            sender="author",
            recipient="reviewer",
            msg_type=kind,
            subject="Review",
            body=text if text is not None else yaml.safe_dump(data),
            priority="P1",
            related_pr=related,
            conversation_id=f"conv-20260101-author-{number}",
        )
        raw = render_yaml(message).encode()
        path = self.root / "inbox" / f"review-{number}.yaml"
        path.write_bytes(sign_and_append(raw, self.signers) if signed else raw)
        return path

    def gate(self, path, *, code=0, audit=None):
        run = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "autonomy_gate.py"),
                "--oacp-dir",
                str(self.home),
                "--config",
                str(self.config),
                "--receiver",
                "reviewer",
                "--message",
                str(path),
                "--audit-dir",
                str(audit or self.audit),
            ],
            text=True,
            capture_output=True,
        )
        assert run.returncode == code, run.stderr
        return json.loads(run.stdout) if code != 2 else run.stderr

    def record(self, decision):
        return next(self.audit.glob(f"*_{decision['message_id']}.yaml"))


@pytest.fixture
def receiver(tmp_path):
    return Receiver(tmp_path)


@pytest.mark.parametrize("grants", [True, False])
def test_private_review_signed_receipt(receiver, grants):
    receiver.configure(grants=grants)
    message = receiver.request(
        side_effects=["comments_on_github", "submits_github_review"]
    )
    decision = receiver.gate(message)
    assert decision["decision"] == "auto_accepted", decision["reason_codes"]
    assert "private_review_accepted" in decision["reason_codes"]
    assert decision["scope_envelope_source"] == "private_review"
    assert decision["continuation_grant"]["decision"] != "accepted"
    record = yaml.safe_load(receiver.record(decision).read_text(encoding="utf-8"))
    assert record["review"] == {
        "repo": "sample/widget",
        "pr": 7,
        "round": 1,
        "max_rounds": 3,
        "effective_round": 1,
        "side_effects": [
            "comments_on_github",
            "sends_oacp_reply",
            "submits_github_review",
            "writes_findings_packet",
        ],
    }
    assert not validate_audit_record(record)
    scope = record["scope_envelope"]
    assert scope["comments_on_github"] and scope["submits_github_review"]
    assert not scope["merges_pr"] and not scope["commits_changes"]
    assert receiver.gate(message)["reason_codes"] == ["message_replayed"]
    scope["merges_pr"] = True
    assert validate_audit_record(record)


@pytest.mark.parametrize(
    ("settings", "reason"),
    [
        ({"enabled": None}, "continuation_grant_ignored_disabled"),
        ({"enabled": False, "grants": True}, "continuation_grant_missing_approval"),
        ({"enabled": "true"}, "config_malformed"),
        ({"default_mode": "always_pause"}, "mode_always_pause"),
        ({"signed": False}, "private_review_unverified"),
        ({"mode": "warn"}, "private_review_unverified"),
        ({"mode": "off"}, "private_review_unverified"),
        ({"private_repo_allowlist": []}, "private_review_ineligible"),
    ],
)
def test_receiver_controls_opt_in(receiver, settings, reason):
    receiver.configure(**settings)
    decision = receiver.gate(receiver.request())
    assert decision["decision"] == "paused"
    assert reason in decision["reason_codes"]


def test_verified_intake_and_canonical_history_required(receiver, tmp_path):
    receiver.configure()
    unsigned = receiver.request(signed=False)
    assert receiver.gate(unsigned, code=3)["decision"] == "intake_rejected"
    assert not list(receiver.audit.glob("*.yaml"))
    signed = receiver.request(2)
    other = receiver.gate(signed, audit=tmp_path / "other")
    assert other["reason_codes"] == ["private_review_unverified"]
    receiver.config.write_bytes(
        receiver.config.read_bytes().replace(b"Widget", b"Other")
    )
    assert receiver.gate(signed)["reason_codes"] == ["policy_auth_invalid"]


@pytest.mark.parametrize(
    "fields",
    [
        {"pr": True},
        {"pr": "7"},
        {"repo": "other/widget"},
        {"related": "8"},
        {"text": "repo: sample/widget\npr: 7\npr: 8"},
        {"text": "missing identity"},
        {"public_visibility": True},
        {"task_profile": {}},
        {"continuation_grants": {}},
        {"round": False},
        {"round": 0},
        {"max_rounds": 4},
        {"review_round": 2},
        {"merges_pr": True},
        {"side_effects": "comments_on_github"},
        {"side_effects": ["merges_pr"]},
        {"side_effects": ["commits_changes"]},
        {"side_effects": ["files_issues"]},
        {"side_effects": ["comments_on_github", "comments_on_github"]},
    ],
)
def test_ineligible_request_pauses(receiver, fields):
    receiver.configure()
    decision = receiver.gate(receiver.request(**fields))
    assert decision["decision"] == "paused"
    assert decision["reason_codes"] == ["private_review_ineligible"]


@pytest.mark.parametrize("kind", ["review_addressed", "review_feedback", "review_lgtm"])
def test_no_new_authority_for_other_messages(receiver, kind):
    receiver.configure()
    decision = receiver.gate(receiver.request(kind=kind))
    assert decision["decision"] == "paused"
    assert "private_review_accepted" not in decision["reason_codes"]


def test_count_by_pr_across_threads_and_concurrent_reservations(receiver):
    receiver.configure()
    for number in (1, 2):
        decision = receiver.gate(receiver.request(number, repo="SAMPLE/Widget"))
        assert decision["review"]["effective_round"] == number
        assert decision["decision"] == "auto_accepted"
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(receiver.gate, [receiver.request(3), receiver.request(4)])
        )
    assert sorted(d["decision"] for d in results) == ["auto_accepted", "paused"]
    assert sorted(d["review"]["effective_round"] for d in results) == [3, 4]
    assert any(d["reason_codes"] == ["private_review_round_exceeded"] for d in results)
    other = receiver.gate(receiver.request(5, pr=8, related="8"))
    assert other["decision"] == "auto_accepted"
    assert other["review"]["effective_round"] == 1


@pytest.mark.parametrize("fields", [{"round": 4}, {"round": 3, "max_rounds": 2}])
def test_respect_lower_limits_and_declared_round(receiver, fields):
    receiver.configure()
    result = receiver.gate(receiver.request(**fields))
    assert result["reason_codes"] == ["private_review_round_exceeded"]


@pytest.mark.parametrize("declined", [True, False])
def test_no_or_hold_survives_opt_in_and_thread_change(receiver, declined):
    receiver.configure(enabled=False)
    first = receiver.gate(receiver.request())
    if declined:
        subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "record_autonomy_outcome.py"),
                str(receiver.record(first)),
                "--decision",
                "declined",
                "--actor",
                "operator",
                "--grant-decision",
                "not_requested",
            ],
            check=True,
        )
    receiver.configure()
    assert receiver.gate(receiver.request(2))["reason_codes"] == ["private_review_held"]


def test_realized_effects_and_terminal_receipt(receiver):
    receiver.configure()
    decision = receiver.gate(receiver.request(side_effects=["submits_github_review"]))
    path = receiver.record(decision)
    record = yaml.safe_load(path.read_text(encoding="utf-8"))
    scope = record["scope_envelope"]
    assert not scope["comments_on_github"]
    assert scope["submits_github_review"]
    assert scope["estimated_minutes"] == 25 and scope["expected_files_touched"] == 2
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "finalize_autonomy_record.py"),
            str(path),
            "--final-state",
            "done",
            "--started-at",
            record["created_at_utc"],
            "--actual-files-touched",
            "1",
            "--realized",
            "submits_github_review",
            "--realized",
            "writes_findings_packet",
            "--realized",
            "sends_oacp_reply",
            "--reply-message-id",
            "msg-20260101000000-reviewer-1234",
            "--predicted-risk-materialized",
            "false",
        ],
        check=True,
    )
    record = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert not validate_audit_record(record)
    assert record["result"]["final_state"] == "done"
    second = receiver.gate(receiver.request(2))
    assert second["review"]["effective_round"] == 2
    assert not second["scope_envelope"]["submits_github_review"]
    assert not second["scope_envelope"]["comments_on_github"]
    for effect in ("comments_on_github", "submits_github_review", "merges_pr"):
        checkpoint = autonomy_gate.evaluate_threshold_checkpoint(
            second["scope_envelope"],
            second["continuation_grant"],
            {
                "actual_minutes": 1,
                "actual_files_touched": 0,
                "side_effects_actual": {effect: True},
            },
        )
        assert checkpoint["breached"]


@pytest.mark.parametrize("cancelled_by", ["human", "sender"])
def test_before_start_cancellation(receiver, cancelled_by):
    receiver.configure()
    decision = receiver.gate(receiver.request())
    path = receiver.record(decision)
    record = yaml.safe_load(path.read_text())
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "finalize_autonomy_record.py"),
            str(path),
            "--final-state",
            "cancelled",
            "--cancelled-at",
            record["created_at_utc"],
            "--cancelled-by",
            cancelled_by,
            "--reason",
            "Withdrawn",
        ],
        check=True,
    )
    later = receiver.gate(receiver.request(2))
    if cancelled_by == "human":
        assert later["reason_codes"] == ["private_review_held"]
    else:
        assert later["review"]["effective_round"] == 1


def manual_grant(receiver, **limits):
    receiver.configure(enabled=False, grants=True)
    original = receiver.request()
    first = receiver.gate(original)
    scope = receiver.root / "scope.yaml"
    scope.write_text(
        yaml.safe_dump(
            {
                "allowed_types": ["review_request", "review_addressed"],
                "max_round": 3,
                "expires_at_utc": "2099-01-01T00:00:00Z",
                "max_actual_minutes": 15,
                "max_actual_files_touched": 1,
                "writes_findings_packet": True,
                "sends_oacp_reply": True,
                **limits,
            }
        )
    )
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "record_autonomy_outcome.py"),
            str(receiver.record(first)),
            "--decision",
            "approved",
            "--actor",
            "operator",
            "--grant-decision",
            "approved",
            "--grant-scope-file",
            str(scope),
        ],
        check=True,
    )
    return original


def test_grants_share_the_same_pr_limit_and_hold(receiver):
    original = manual_grant(receiver)
    receiver.configure(grants=True)
    assert receiver.gate(original)["reason_codes"] == ["message_replayed"]
    granted = receiver.gate(receiver.request(kind="review_addressed"))
    assert granted["scope_envelope_source"] == "continuation_grant"
    assert granted["review"]["effective_round"] == 2
    third = receiver.gate(receiver.request(2))
    assert third["review"]["effective_round"] == 3
    fourth = receiver.gate(receiver.request())
    assert fourth["reason_codes"] == ["private_review_round_exceeded"]
    assert fourth["decision"] == "paused"
    assert receiver.gate(receiver.request())["reason_codes"] == ["private_review_held"]


def test_unreadable_or_incomplete_history_stops_admission(receiver):
    receiver.configure()
    first = receiver.gate(receiver.request())
    path = receiver.record(first)
    record = yaml.safe_load(path.read_text())
    del record["review"]
    path.write_text(yaml.safe_dump(record))
    assert "incomplete private review history" in receiver.gate(
        receiver.request(2), code=2
    )
    path.write_text("bad: [")
    assert "ERROR:" in receiver.gate(receiver.request(3), code=2)
    assert len(list(receiver.audit.glob("*.yaml"))) == 1


@pytest.mark.parametrize(
    "text",
    [
        "repo: sample/widget\npr: '7'",
        "pr: 7",
        "please review",
        "repo: sample/widget\npr: 9",
        "repo: sample/widget\npr: 7\npr: 8",
    ],
)
def test_corrected_request_cannot_lose_a_decline(receiver, text):
    receiver.configure()
    first = receiver.gate(receiver.request(text=text))
    assert first["reason_codes"] == ["private_review_ineligible"]
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "record_autonomy_outcome.py"),
            str(receiver.record(first)),
            "--decision",
            "declined",
            "--actor",
            "operator",
            "--grant-decision",
            "not_requested",
        ],
        check=True,
    )
    assert receiver.gate(receiver.request(2))["reason_codes"] == ["private_review_held"]
    record = yaml.safe_load(receiver.record(first).read_text())
    assert record["review"]["pr"] == 7 and "repo" not in record["review"]
    assert (
        receiver.gate(receiver.request(3, related="8", pr=8))["review"][
            "effective_round"
        ]
        == 1
    )


def test_number_only_holds_are_conservative_and_never_start_a_review(receiver):
    receiver.configure(private_repo_allowlist=["sample/widget", "sample/gadget"])
    first = receiver.gate(receiver.request(text="pr: 7"))
    assert first["decision"] == "paused"
    assert first["scope_envelope"] is None
    assert receiver.gate(receiver.request(2, repo="sample/gadget"))["reason_codes"] == [
        "private_review_held"
    ]


@pytest.mark.parametrize(
    ("limits", "reason"),
    [
        ({"max_round": 1}, "private_review_round_exceeded"),
        ({"expires_at_utc": "2020-01-01T00:00:00Z"}, "private_review_held"),
        ({"allowed_types": ["review_addressed"]}, "private_review_held"),
        ({"sends_oacp_reply": False}, "private_review_held"),
    ],
)
@pytest.mark.parametrize("grants", [True, False])
def test_new_thread_keeps_prior_restrictions(receiver, limits, reason, grants):
    manual_grant(receiver, **limits)
    receiver.configure(grants=grants)
    result = receiver.gate(receiver.request(2, round=2))
    assert result["decision"] == "paused"
    assert result["reason_codes"] == [reason]
    assert (
        receiver.gate(receiver.request(3, pr=8, related="8"))["decision"]
        == "auto_accepted"
    )


def test_new_thread_keeps_prior_budgets_and_effects(receiver):
    manual_grant(receiver, max_round=2)
    receiver.configure(grants=True)
    result = receiver.gate(receiver.request(2))
    assert result["decision"] == "auto_accepted"
    record = yaml.safe_load(receiver.record(result).read_text())
    assert record["review"]["max_rounds"] == 2
    assert record["scope_envelope"]["estimated_minutes"] == 15
    assert record["scope_envelope"]["expected_files_touched"] == 1
    assert not validate_audit_record(record)
    record["scope_envelope"]["estimated_minutes"] = 25
    assert validate_audit_record(record)


@pytest.mark.parametrize("action", ["comments_on_github", "submits_github_review"])
def test_new_thread_cannot_add_actions_to_a_narrow_grant(receiver, action):
    manual_grant(receiver)
    receiver.configure(grants=True)
    result = receiver.gate(receiver.request(2, side_effects=[action]))
    assert result["reason_codes"] == ["private_review_held"]


def test_conflicting_numbers_hold_both_until_resolved(receiver):
    receiver.configure()
    decision = receiver.gate(receiver.request(pr=9))
    assert decision["review"] == {"pr": 7, "body_pr": 9}
    second = receiver.gate(receiver.request(2, pr=9, related="9"))
    assert second["reason_codes"] == ["private_review_held"]


def test_manual_unbound_approval_confers_no_extra_authority_or_start(receiver):
    receiver.configure()
    first = receiver.gate(receiver.request(text="pr: 7"))
    subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "record_autonomy_outcome.py"),
            str(receiver.record(first)),
            "--decision",
            "approved",
            "--actor",
            "operator",
            "--grant-decision",
            "not_requested",
        ],
        check=True,
    )
    result = receiver.gate(receiver.request(2))
    assert result["review"]["effective_round"] == 1
    assert not result["scope_envelope"]["submits_github_review"]


def test_prior_bound_grant_applies_only_to_its_repository(receiver):
    manual_grant(receiver, max_round=1)
    receiver.configure(
        grants=True, private_repo_allowlist=["sample/widget", "sample/gadget"]
    )
    result = receiver.gate(receiver.request(2, repo="sample/gadget", round=2))
    assert result["decision"] == "auto_accepted"
    assert "prior_limits" not in result["review"]


def test_incomplete_prior_grant_requires_a_human(receiver):
    manual_grant(receiver)
    path = next(receiver.audit.glob("*.yaml"))
    record = yaml.safe_load(path.read_text())
    del record["result"]["human_outcome"]["grant"]["granted_scope"]["max_round"]
    path.write_text(yaml.safe_dump(record))
    receiver.configure(grants=True)
    assert receiver.gate(receiver.request(2))["reason_codes"] == ["private_review_held"]
