# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Policy-file signing: authorized-policy identity, fail-closed tamper."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

SCRIPTS_DIR = Path(__file__).parent.parent / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import autonomy_gate  # noqa: E402
import trust_cli  # noqa: E402
import trust_root  # noqa: E402
from message_signing import (  # noqa: E402
    CRYPTO_AVAILABLE,
    generate_keypair,
    load_signers,
    sign_and_append,
    split_signed_message,
)
from message_verify import intake_verify, load_allowed_signers  # noqa: E402
from policy_signing import (  # noqa: E402
    POLICY_KIND_ALLOWED_SIGNERS,
    POLICY_KIND_RECEIVER_CONFIG,
    POLICY_STATUS_INVALID,
    POLICY_STATUS_UNSIGNED,
    POLICY_STATUS_VERIFIED,
    PolicyAuthError,
    load_authorized_policy,
    policy_context,
    require_policy_authorized,
    sign_policy_file,
    verify_policy_bytes,
    verify_policy_file,
)
from send_inbox_message import build_message_dict, render_yaml  # noqa: E402

PROJECT = "policy-signing"
CONFIG_CTX = policy_context(PROJECT, "dave", POLICY_KIND_RECEIVER_CONFIG)
PINS_CTX = policy_context(PROJECT, "dave", POLICY_KIND_ALLOWED_SIGNERS)

pytestmark = pytest.mark.skipif(
    not CRYPTO_AVAILABLE, reason="requires the cryptography extra"
)

CONFIG_TEXT = """\
signing:
  verify_mode: enforce
autonomy:
  default_mode: auto_review
  auto_review_thresholds:
    max_estimated_minutes: 45
    max_expected_files_touched: 5
    destructive_ops: pause
    external_side_effects: pause
    auth_config_or_secrets: pause
    dependency_changes: pause
    public_visibility: pause
    git_push_or_deploy: pause
  allow_without_task_profile:
    - notification
"""


@pytest.fixture()
def workspace(tmp_path: Path) -> dict:
    home = tmp_path / "oacp_home"
    (home / "keys").mkdir(parents=True)
    receiver_dir = home / "projects" / "policy-signing" / "agents" / "dave"
    (receiver_dir / "inbox").mkdir(parents=True)
    (receiver_dir / "trust").mkdir(parents=True)

    report = generate_keypair("dave", home)
    stub = json.loads(Path(report["public_stub_path"]).read_text(encoding="utf-8"))

    config_path = receiver_dir / "config.yaml"
    config_path.write_text(CONFIG_TEXT, encoding="utf-8")
    pins_path = receiver_dir / "trust" / "allowed_signers.yaml"
    pins_path.write_text(
        "version: 1\n"
        "signers:\n"
        "  - agent: dave\n"
        f"    kid: {stub['kid']}\n"
        "    jwk:\n"
        "      kty: OKP\n"
        "      crv: Ed25519\n"
        f"      x: {stub['jwk']['x']}\n"
        "    status: active\n",
        encoding="utf-8",
    )
    return {
        "home": home,
        "receiver_dir": receiver_dir,
        "config_path": config_path,
        "pins_path": pins_path,
        "kid": stub["kid"],
        "key_path": Path(report["key_path"]),
    }


def _sign_both(workspace: dict) -> None:
    signers = load_signers("dave", workspace["home"])
    sign_policy_file(workspace["config_path"], signers, context=CONFIG_CTX)
    sign_policy_file(workspace["pins_path"], signers, context=PINS_CTX)


def _enroll_both(workspace: dict) -> None:
    """Sign + enroll via the CLI path (the production signing flow)."""
    exit_code = trust_cli.main(
        [
            "sign-policy",
            "--project", PROJECT,
            "--agent", "dave",
            "--oacp-dir", str(workspace["home"]),
        ]
    )
    assert exit_code == 0


def _verify(workspace: dict, path: Path) -> dict:
    kind = (
        POLICY_KIND_RECEIVER_CONFIG
        if path.name == "config.yaml"
        else POLICY_KIND_ALLOWED_SIGNERS
    )
    return verify_policy_file(
        path, workspace["home"], receiver="dave", kind=kind
    )


def _load_for_project(workspace: dict, path: Path) -> dict:
    """Load as the inbox and the trust commands do: they name the project."""
    _policy, auth, _raw = load_authorized_policy(
        path,
        workspace["home"],
        receiver="dave",
        kind=(CONFIG_CTX if path.name == "config.yaml" else PINS_CTX)["kind"],
        project=PROJECT,
    )
    return auth


def _write_message(workspace: dict, *, signed: bool) -> Path:
    payload = render_yaml(
        build_message_dict(
            sender="dave",
            recipient="dave",
            msg_type="notification",
            subject="Policy signing round-trip",
            body="content line",
        )
    ).encode("utf-8")
    if signed:
        payload = sign_and_append(payload, load_signers("dave", workspace["home"]))
    path = workspace["receiver_dir"] / "inbox" / "message.yaml"
    path.write_bytes(payload)
    return path


def test_sign_verify_roundtrip_and_resign(workspace: dict) -> None:
    _sign_both(workspace)
    for path in (workspace["config_path"], workspace["pins_path"]):
        auth = _verify(workspace, path)
        assert auth["status"] == POLICY_STATUS_VERIFIED
        assert auth["signer_agent"] == "dave"
        assert auth["signer_kid"] == workspace["kid"]
        # The signed file still parses as YAML, with the trailer as a key.
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert "auth" in data

    # Re-signing after an edit is the normal flow and round-trips again.
    config = workspace["config_path"]
    body = config.read_bytes().decode("utf-8")
    config.write_text(
        body.replace("max_estimated_minutes: 45", "max_estimated_minutes: 40"),
        encoding="utf-8",
    )
    report = sign_policy_file(
        config, load_signers("dave", workspace["home"]), context=CONFIG_CTX
    )
    assert report["resigned"] is True
    auth = _verify(workspace, config)
    assert auth["status"] == POLICY_STATUS_VERIFIED


def test_unsigned_policy_is_bootstrap_loadable(workspace: dict) -> None:
    for path in (workspace["config_path"], workspace["pins_path"]):
        auth = _verify(workspace, path)
        assert auth["status"] == POLICY_STATUS_UNSIGNED
        require_policy_authorized(auth, path)  # does not raise


def test_tamper_after_signing_fails_closed(workspace: dict) -> None:
    _sign_both(workspace)
    tampers = {
        workspace["config_path"]: (
            b"max_estimated_minutes: 45",
            b"max_estimated_minutes: 99",
        ),
        workspace["pins_path"]: (b"agent: dave", b"agent: eve"),
    }
    for path, (old, new) in tampers.items():
        tampered = path.read_bytes().replace(old, new, 1)
        assert tampered != path.read_bytes()
        path.write_bytes(tampered)
        auth = _verify(workspace, path)
        assert auth["status"] == POLICY_STATUS_INVALID
        with pytest.raises(PolicyAuthError):
            require_policy_authorized(auth, path)


def test_foreign_local_key_does_not_authorize_receiver_policy(
    workspace: dict,
) -> None:
    generate_keypair("mallory", workspace["home"])
    sign_policy_file(
        workspace["config_path"],
        load_signers("mallory", workspace["home"]),
        context=CONFIG_CTX,
    )
    auth = _verify(workspace, workspace["config_path"])
    assert auth["status"] == POLICY_STATUS_INVALID
    assert "not the receiver" in auth["reason"]


def test_message_signature_never_authorizes_policy(workspace: dict) -> None:
    # Sign the config with the MESSAGE profile: same key, wrong class.
    payload = workspace["config_path"].read_bytes()
    signed = sign_and_append(payload, load_signers("dave", workspace["home"]))
    workspace["config_path"].write_bytes(signed)
    auth = _verify(workspace, workspace["config_path"])
    assert auth["status"] == POLICY_STATUS_INVALID


def test_auth_like_final_line_is_invalid_not_unsigned(workspace: dict) -> None:
    raw = workspace["config_path"].read_bytes() + b'auth: "not*base64url"\n'
    auth = verify_policy_bytes(raw, {}, receiver="dave")
    assert auth["status"] == POLICY_STATUS_INVALID


def _run_gate(workspace: dict, message_path: Path, audit_dir: Path) -> tuple:
    stdout, stderr = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        exit_code = autonomy_gate.main(
            [
                "--config", str(workspace["config_path"]),
                "--message", str(message_path),
                "--receiver", "dave",
                "--audit-dir", str(audit_dir),
                "--oacp-dir", str(workspace["home"]),
            ]
        )
    return exit_code, stdout.getvalue(), stderr.getvalue()


def test_gate_records_authorized_policy_identity(
    workspace: dict, tmp_path: Path
) -> None:
    _sign_both(workspace)
    message_path = _write_message(workspace, signed=True)
    audit_dir = tmp_path / "audit"

    exit_code, stdout, stderr = _run_gate(workspace, message_path, audit_dir)
    assert exit_code == 0, stderr
    decision = json.loads(stdout)
    assert decision["decision"] == "auto_accepted"
    assert decision["policy_auth"]["status"] == "verified"
    assert decision["policy_auth"]["signer_agent"] == "dave"
    assert decision["policy_auth"]["signer_kid"] == workspace["kid"]

    (audit_path,) = audit_dir.glob("*.yaml")
    audit = yaml.safe_load(audit_path.read_text(encoding="utf-8"))
    assert audit["policy_auth"]["status"] == "verified"
    assert audit["policy_sha256"] == decision["policy_sha256"]


def test_policy_sha256_is_trailer_independent(workspace: dict, tmp_path: Path) -> None:
    message_path = _write_message(workspace, signed=True)
    # Unsigned run, then signed run: verify_mode enforce holds for both, and
    # the hash must name the same policy content.
    exit_code, stdout, _ = _run_gate(workspace, message_path, tmp_path / "a")
    assert exit_code == 0
    unsigned_hash = json.loads(stdout)["policy_sha256"]
    _sign_both(workspace)
    exit_code, stdout, _ = _run_gate(workspace, message_path, tmp_path / "b")
    assert exit_code == 0
    assert json.loads(stdout)["policy_sha256"] == unsigned_hash


def test_gate_fails_closed_on_tampered_config(
    workspace: dict, tmp_path: Path
) -> None:
    _sign_both(workspace)
    config = workspace["config_path"]
    # Flip enforce to off AFTER signing: the tamper must not get to choose
    # its own verify mode, and the gate must refuse to evaluate.
    config.write_bytes(
        config.read_bytes().replace(b"verify_mode: enforce", b"verify_mode: off")
    )
    message_path = _write_message(workspace, signed=False)
    audit_dir = tmp_path / "audit"

    exit_code, stdout, stderr = _run_gate(workspace, message_path, audit_dir)
    assert exit_code == 0, stderr
    decision = json.loads(stdout)
    assert decision["decision"] == "paused"
    assert decision["reason_codes"] == ["policy_auth_invalid"]
    assert decision["result"]["completion_kind"] == "config_malformed"
    assert decision["policy_auth"]["status"] == "invalid"

    (audit_path,) = audit_dir.glob("*.yaml")
    audit = yaml.safe_load(audit_path.read_text(encoding="utf-8"))
    assert audit["reason_codes"] == ["policy_auth_invalid"]


def test_tampered_trust_root_rejects_at_enforce_intake(
    workspace: dict, tmp_path: Path
) -> None:
    _sign_both(workspace)
    message_path = _write_message(workspace, signed=True)

    intake = intake_verify(
        message_path,
        workspace["config_path"],
        receiver="dave",
        oacp_dir=str(workspace["home"]),
    )
    assert intake["action"] == "proceed"
    assert intake["message_auth"]["status"] == "verified"

    pins = workspace["pins_path"]
    pins.write_bytes(pins.read_bytes().replace(b"status: active", b"status: active ", 1))
    intake = intake_verify(
        message_path,
        workspace["config_path"],
        receiver="dave",
        oacp_dir=str(workspace["home"]),
    )
    assert intake["action"] == "reject"
    assert "trust root signature invalid" in intake["message_auth"]["reason"]


# ---------------------------------------------------------------------------
# Single-read snapshot discipline: verified bytes ARE the evaluated bytes
# ---------------------------------------------------------------------------

def test_gate_never_rereads_config_after_verification(
    workspace: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping the config after its verification must not change the mode.

    A deterministic verify-then-swap: the config is verified as enforce,
    then replaced on disk with an unsigned off-mode config before the gate
    proceeds. The gate must keep enforcing from its verified snapshot —
    the unsigned message rejects at intake (exit 3), never auto-accepts.
    """
    import policy_signing as ps

    _sign_both(workspace)
    message_path = _write_message(workspace, signed=False)
    original = ps.verify_policy_data

    def swap_after_verify(raw: bytes, home: Path, **kwargs: object) -> dict:
        result = original(raw, home, **kwargs)
        workspace["config_path"].write_text(
            "signing:\n  verify_mode: off\n", encoding="utf-8"
        )
        return result

    monkeypatch.setattr(ps, "verify_policy_data", swap_after_verify)
    exit_code, stdout, stderr = _run_gate(
        workspace, message_path, tmp_path / "audit"
    )
    assert exit_code == 3, stderr
    assert json.loads(stdout)["decision"] == "intake_rejected"


def test_gate_evaluates_verified_message_snapshot(
    workspace: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Swapping the message after intake verification must not be evaluated."""
    import hashlib

    import message_verify as mv

    _sign_both(workspace)
    message_path = _write_message(workspace, signed=True)
    original_bytes = message_path.read_bytes()
    orig_intake = mv.intake_verify

    def swap_after_intake(*args: object, **kwargs: object) -> dict:
        result = orig_intake(*args, **kwargs)
        message_path.write_text(
            "id: msg-swapped\n"
            "from: eve\n"
            "to: dave\n"
            "type: notification\n"
            'created_at_utc: "2026-01-01T00:00:00Z"\n'
            "subject: swapped\n"
            "body: swapped\n",
            encoding="utf-8",
        )
        return result

    monkeypatch.setattr(mv, "intake_verify", swap_after_intake)
    exit_code, stdout, stderr = _run_gate(
        workspace, message_path, tmp_path / "audit"
    )
    assert exit_code == 0, stderr
    decision = json.loads(stdout)
    assert decision["sender"] == "dave"
    assert (
        decision["message_sha256"]
        == hashlib.sha256(original_bytes).hexdigest()
    )


# ---------------------------------------------------------------------------
# Enrollment: signature stripping / unsupported downgrades fail closed
# ---------------------------------------------------------------------------

def test_signature_stripping_after_enrollment_fails_closed(
    workspace: dict,
) -> None:
    _enroll_both(workspace)
    for path in (workspace["config_path"], workspace["pins_path"]):
        prefix, auth_value = split_signed_message(path.read_bytes())
        assert auth_value is not None
        path.write_bytes(prefix)
        auth = _verify(workspace, path)
        assert auth["status"] == POLICY_STATUS_INVALID
        assert "enrolled" in auth["reason"]


def test_unsupported_crypto_on_enrolled_policy_fails_closed(
    workspace: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    import policy_signing as ps

    _enroll_both(workspace)
    monkeypatch.setattr(ps, "CRYPTO_AVAILABLE", False)
    auth = _verify(workspace, workspace["config_path"])
    assert auth["status"] == POLICY_STATUS_INVALID
    assert "cryptography" in auth["reason"]


def test_gate_fails_closed_on_stripped_enrolled_config(
    workspace: dict, tmp_path: Path
) -> None:
    _enroll_both(workspace)
    config = workspace["config_path"]
    prefix, _auth = split_signed_message(config.read_bytes())
    # Strip the trailer AND flip the mode: the classic downgrade attempt.
    config.write_bytes(prefix.replace(b"verify_mode: enforce", b"verify_mode: off"))
    message_path = _write_message(workspace, signed=False)

    exit_code, stdout, stderr = _run_gate(workspace, message_path, tmp_path / "a")
    assert exit_code == 0, stderr
    decision = json.loads(stdout)
    assert decision["decision"] == "paused"
    assert decision["reason_codes"] == ["policy_auth_invalid"]


# ---------------------------------------------------------------------------
# Context binding: a signature authorizes one project/receiver/kind only
# ---------------------------------------------------------------------------

def test_cross_project_replay_is_rejected(workspace: dict) -> None:
    _sign_both(workspace)
    other_dir = (
        workspace["home"] / "projects" / "other-project" / "agents" / "dave"
    )
    other_dir.mkdir(parents=True)
    replayed = other_dir / "config.yaml"
    replayed.write_bytes(workspace["config_path"].read_bytes())

    auth = verify_policy_file(
        replayed,
        workspace["home"],
        receiver="dave",
        kind=POLICY_KIND_RECEIVER_CONFIG,
    )
    assert auth["status"] == POLICY_STATUS_INVALID
    assert "context mismatch" in auth["reason"]


def test_cross_kind_replay_is_rejected(workspace: dict) -> None:
    # A receiver-config signature must never authorize the trust root.
    _sign_both(workspace)
    workspace["pins_path"].write_bytes(workspace["config_path"].read_bytes())
    auth = _verify(workspace, workspace["pins_path"])
    assert auth["status"] == POLICY_STATUS_INVALID
    assert "context mismatch" in auth["reason"]


def test_signed_policy_outside_workspace_layout_is_invalid(
    workspace: dict, tmp_path: Path
) -> None:
    _sign_both(workspace)
    stray = tmp_path / "stray-config.yaml"
    stray.write_bytes(workspace["config_path"].read_bytes())
    auth = verify_policy_file(
        stray,
        workspace["home"],
        receiver="dave",
        kind=POLICY_KIND_RECEIVER_CONFIG,
    )
    assert auth["status"] == POLICY_STATUS_INVALID
    assert "context unresolved" in auth["reason"]


# ---------------------------------------------------------------------------
# Location: an enrolled target is the file at its own place, not behind a link
# ---------------------------------------------------------------------------

def _replace_by_link(path: Path, target: Path) -> None:
    """Move *path* to *target*, strip any signature, leave a link behind."""
    target.parent.mkdir(parents=True, exist_ok=True)
    path.rename(target)
    for policy in [target] if target.is_file() else target.rglob("*.yaml"):
        prefix, auth_value = split_signed_message(policy.read_bytes())
        if auth_value is not None:
            policy.write_bytes(prefix)
    path.symlink_to(target, target_is_directory=target.is_dir())


# Every component below projects/, as steps up from the file.
@pytest.mark.parametrize(
    ("which", "steps_up"),
    [("config_path", n) for n in range(4)] + [("pins_path", n) for n in range(5)],
)
def test_enrolled_policy_behind_a_link_is_invalid(
    workspace: dict, tmp_path: Path, which: str, steps_up: int
) -> None:
    path = workspace[which]
    linked = [path, *path.parents][steps_up]
    _enroll_both(workspace)
    _replace_by_link(linked, tmp_path / "elsewhere" / "moved")

    auth = _verify(workspace, path)
    assert auth["status"] == POLICY_STATUS_INVALID
    assert "symlink" in auth["reason"]
    with pytest.raises(PolicyAuthError, match="symlink"):
        _load_for_project(workspace, path)


def test_enrolled_policy_behind_a_chain_of_relative_links_is_invalid(
    workspace: dict,
) -> None:
    _enroll_both(workspace)
    pins = workspace["pins_path"]
    _replace_by_link(pins, workspace["home"] / "elsewhere.yaml")
    pins.unlink()
    (pins.parent / "second.yaml").symlink_to("../../../../../elsewhere.yaml")
    pins.symlink_to("second.yaml")
    assert pins.is_file()
    assert _verify(workspace, pins)["status"] == POLICY_STATUS_INVALID


@pytest.mark.parametrize("signed", [False, True])
def test_enrolled_policy_linked_to_another_projects_file_is_invalid(
    workspace: dict, signed: bool
) -> None:
    # The file it leads to is loadable where it is, signed or not.
    other = workspace["home"] / "projects" / "other" / "agents" / "dave" / "config.yaml"
    other.parent.mkdir(parents=True)
    other.write_text(CONFIG_TEXT, encoding="utf-8")
    if signed:
        sign_policy_file(
            other,
            load_signers("dave", workspace["home"]),
            context=policy_context("other", "dave", POLICY_KIND_RECEIVER_CONFIG),
        )
    assert _verify(workspace, other)["status"] == (
        POLICY_STATUS_VERIFIED if signed else POLICY_STATUS_UNSIGNED
    )
    _enroll_both(workspace)
    config = workspace["config_path"]
    config.unlink()
    config.symlink_to(other)
    assert _verify(workspace, config)["status"] == POLICY_STATUS_INVALID


def test_renamed_project_loads_under_its_new_name_only(workspace: dict) -> None:
    _enroll_both(workspace)
    old = workspace["receiver_dir"].parent.parent
    new = old.with_name("renamed")
    old.rename(new)
    old.symlink_to("renamed")
    assert trust_cli.main(
        ["sign-policy", "--project", "renamed", "--agent", "dave",
         "--oacp-dir", str(workspace["home"])]
    ) == 0
    tail = Path("agents") / "dave" / "config.yaml"
    assert _verify(workspace, new / tail)["status"] == POLICY_STATUS_VERIFIED
    auth = _verify(workspace, old / tail)
    assert auth["status"] == POLICY_STATUS_INVALID
    assert str((new / tail).resolve()) in auth["reason"]
    assert "new name" in auth["reason"]


def test_validly_signed_policy_behind_a_link_is_still_invalid(
    workspace: dict, tmp_path: Path
) -> None:
    _enroll_both(workspace)
    config = workspace["config_path"]
    signed = config.read_bytes()
    _replace_by_link(config, tmp_path / "config.yaml")
    (tmp_path / "config.yaml").write_bytes(signed)
    assert _verify(workspace, config)["status"] == POLICY_STATUS_INVALID
    with pytest.raises(PolicyAuthError, match="symlink"):
        _load_for_project(workspace, config)


def test_inbox_and_trust_readers_refuse_a_signed_policy_behind_a_link(
    workspace: dict, tmp_path: Path
) -> None:
    from oacp_inbox import list_inbox

    _enroll_both(workspace)
    _write_message(workspace, signed=True)
    project_dir = workspace["receiver_dir"].parent.parent
    pins = workspace["pins_path"]

    def inbox() -> dict:
        report = list_inbox(PROJECT, agent="dave", oacp_dir=workspace["home"])
        return report["agents"][0]

    def stored_pins() -> dict:
        return trust_root._load_pins_authorized(
            pins, project_dir=project_dir, receiver="dave"
        )

    assert "policy_error" not in inbox()
    assert list(stored_pins()) == [workspace["kid"]]
    for path in (workspace["config_path"], pins):
        signed = path.read_bytes()
        _replace_by_link(path, tmp_path / path.name)
        (tmp_path / path.name).write_bytes(signed)
    assert "symlink" in inbox()["policy_error"]
    with pytest.raises(trust_root.TrustRootError, match="symlink"):
        stored_pins()


def test_policy_of_a_linked_home_or_folder_loads_for_its_project(
    workspace: dict, tmp_path: Path
) -> None:
    """The home may be a link; a folder below projects/ until it is enrolled."""
    real, home = workspace["home"], tmp_path / "linked-home"
    home.symlink_to(real)
    path = home / workspace["config_path"].relative_to(real)
    _enroll_both(workspace)
    assert _load_for_project(workspace, path)["status"] == POLICY_STATUS_VERIFIED
    assert (
        _load_for_project({**workspace, "home": home}, path)["status"]
        == POLICY_STATUS_VERIFIED
    )
    (real / "keys" / "policy_enrollment.json").unlink()
    _replace_by_link(workspace["receiver_dir"], tmp_path / "moved")
    assert _load_for_project(workspace, path)["status"] == POLICY_STATUS_UNSIGNED


@pytest.mark.parametrize("renamed_project", [False, True])
def test_policy_in_a_linked_folder_is_not_signed(
    workspace: dict, tmp_path: Path, capsys: pytest.CaptureFixture, renamed_project: bool
) -> None:
    config = workspace["config_path"]
    folder = config.parents[2] if renamed_project else config.parent
    _replace_by_link(folder, folder.with_name("moved"))
    script = tmp_path / "script.sh"
    script.write_text("true\n", encoding="utf-8")
    before = config.read_bytes()
    target = ["--project", PROJECT, "--agent", "dave", "--oacp-dir", str(workspace["home"])]
    for command in (["sign-policy"], ["pin-script", str(script)]):
        assert trust_cli.main([*command, *target]) == 1
        assert "symlink" in capsys.readouterr().err
        assert config.read_bytes() == before
        assert _load_for_project(workspace, config)["status"] == POLICY_STATUS_UNSIGNED


def test_signing_puts_the_file_in_place_of_a_link(workspace: dict, tmp_path: Path) -> None:
    config = workspace["config_path"]
    _replace_by_link(config, tmp_path / "config.yaml")
    _enroll_both(workspace)
    assert not config.is_symlink()
    assert _load_for_project(workspace, config)["status"] == POLICY_STATUS_VERIFIED


def test_policy_behind_a_link_loads_while_its_target_is_not_enrolled(
    workspace: dict, tmp_path: Path
) -> None:
    config = workspace["config_path"]
    _replace_by_link(config, tmp_path / "dotfiles" / "config.yaml")
    assert _verify(workspace, config)["status"] == POLICY_STATUS_UNSIGNED


def test_signed_policy_verifies_through_links_that_lead_to_it(
    workspace: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repo's .oacp link, an alias, a linked home and a relative path."""
    _enroll_both(workspace)
    home, receiver_dir = workspace["home"], workspace["receiver_dir"]
    project_dir = receiver_dir.parent.parent
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".oacp").symlink_to(project_dir)
    (home / "projects" / "alias").symlink_to(PROJECT)
    (tmp_path / "linked-home").symlink_to(home)
    monkeypatch.chdir(repo)
    tail = Path("agents") / "dave" / "trust" / "allowed_signers.yaml"
    for path, oacp_home in (
        (repo / ".oacp" / tail, home),
        (Path(".oacp") / tail, home),
        (repo / ".." / "repo" / ".oacp" / tail, home),
        (home / "projects" / "alias" / tail, home),
        (tmp_path / "linked-home" / "projects" / PROJECT / tail, home),
        (project_dir / tail, tmp_path / "linked-home"),
    ):
        auth = verify_policy_file(
            path, oacp_home, receiver="dave", kind=POLICY_KIND_ALLOWED_SIGNERS
        )
        assert auth["status"] == POLICY_STATUS_VERIFIED, (path, auth["reason"])


def test_enrolled_policy_behind_a_link_is_found_through_a_repo_link(
    workspace: dict, tmp_path: Path
) -> None:
    _enroll_both(workspace)
    project_dir = workspace["receiver_dir"].parent.parent
    (tmp_path / ".oacp").symlink_to(project_dir)
    _replace_by_link(workspace["config_path"], tmp_path / "elsewhere.yaml")
    path = tmp_path / ".oacp" / "agents" / "dave" / "config.yaml"
    assert _verify(workspace, path)["status"] == POLICY_STATUS_INVALID


def test_intake_rejects_when_the_enrolled_trust_root_is_a_link(
    workspace: dict, tmp_path: Path
) -> None:
    _enroll_both(workspace)
    message = _write_message(workspace, signed=True)

    def intake() -> dict:
        return intake_verify(
            message,
            workspace["config_path"],
            receiver="dave",
            oacp_dir=str(workspace["home"]),
        )

    assert intake()["action"] == "proceed"
    _replace_by_link(workspace["pins_path"], tmp_path / "pins.yaml")
    result = intake()
    assert result["action"] == "reject"
    assert "symlink" in result["message_auth"]["reason"]


def test_gate_pauses_when_the_enrolled_config_is_a_link(
    workspace: dict, tmp_path: Path
) -> None:
    _enroll_both(workspace)
    _replace_by_link(workspace["config_path"], tmp_path / "config.yaml")
    message_path = _write_message(workspace, signed=True)
    exit_code, stdout, stderr = _run_gate(workspace, message_path, tmp_path / "a")
    assert exit_code == 0, stderr
    decision = json.loads(stdout)
    assert decision["decision"] == "paused"
    assert decision["reason_codes"] == ["policy_auth_invalid"]


def test_doctor_reports_an_enrolled_trust_root_behind_a_link(
    workspace: dict, tmp_path: Path
) -> None:
    from oacp_doctor import Severity, check_autonomy

    _enroll_both(workspace)
    _replace_by_link(workspace["pins_path"], tmp_path / "pins.yaml")
    category = check_autonomy(workspace["receiver_dir"].parent.parent)
    rows = {row.name: row for row in category.results}
    row = rows["dave/trust/allowed_signers.yaml:policy-auth"]
    assert row.severity == Severity.error
    assert "symlink" in row.message


# ---------------------------------------------------------------------------
# Policy writers: enrolled trust files re-sign atomically or refuse
# ---------------------------------------------------------------------------

def test_revoke_resigns_enrolled_trust_root(workspace: dict) -> None:
    from trust_root import revoke_pin

    _enroll_both(workspace)
    project_dir = workspace["home"] / "projects" / PROJECT
    report = revoke_pin(project_dir, workspace["kid"], receiver="dave")
    assert report["receivers"]["dave"] == "revoked"

    auth = _verify(workspace, workspace["pins_path"])
    assert auth["status"] == POLICY_STATUS_VERIFIED
    pins = load_allowed_signers(workspace["pins_path"])
    assert pins[workspace["kid"]]["status"] == "revoked"


def test_revoke_refuses_when_enrolled_and_key_unavailable(
    workspace: dict,
) -> None:
    from message_verify import TrustRootError
    from trust_root import revoke_pin

    _enroll_both(workspace)
    before = workspace["pins_path"].read_bytes()
    workspace["key_path"].unlink()

    project_dir = workspace["home"] / "projects" / PROJECT
    with pytest.raises(TrustRootError, match="refusing to write"):
        revoke_pin(project_dir, workspace["kid"], receiver="dave")
    # Refused atomically: the trust root is untouched, never de-signed.
    assert workspace["pins_path"].read_bytes() == before


def test_import_resigns_enrolled_trust_root(workspace: dict) -> None:
    from trust_root import import_public_stub

    _enroll_both(workspace)
    peer = generate_keypair("carol", workspace["home"])
    project_dir = workspace["home"] / "projects" / PROJECT
    report = import_public_stub(
        Path(peer["public_stub_path"]), project_dir, receiver="dave"
    )
    assert report["pins"] == "added"

    auth = _verify(workspace, workspace["pins_path"])
    assert auth["status"] == POLICY_STATUS_VERIFIED
    pins = load_allowed_signers(workspace["pins_path"])
    assert peer["kid"] in pins


def test_a_missing_enrolled_trust_file_is_not_an_empty_one(workspace: dict) -> None:
    from message_verify import TrustRootError
    from oacp_doctor import check_trust
    from trust_root import TrustImportError, import_public_stub, revoke_pin

    project_dir = workspace["home"] / "projects" / PROJECT
    pins_path = workspace["pins_path"]
    peer = generate_keypair("carol", workspace["home"])
    stub = Path(peer["public_stub_path"])
    for receiver in ("dave", "erin"):
        (project_dir / "agents" / receiver / "inbox").mkdir(parents=True, exist_ok=True)
        import_public_stub(stub, project_dir, receiver=receiver)
    revoke_pin(project_dir, peer["kid"], receiver="dave")
    _enroll_both(workspace)
    signed = pins_path.read_bytes()
    pins_path.unlink()

    # A new file would trust the revoked key again, and be signed too.
    with pytest.raises(TrustRootError, match="missing but enrolled"):
        import_public_stub(stub, project_dir, receiver="dave")
    # Nor may a revocation pass over the receiver whose file is gone.
    for scope in ({"receiver": "dave"}, {"all_receivers": True}):
        with pytest.raises(TrustRootError, match="missing but enrolled"):
            revoke_pin(project_dir, peer["kid"], **scope)
    assert not pins_path.exists()
    erin = load_allowed_signers(project_dir / "agents" / "erin" / "trust" / pins_path.name)
    assert erin[peer["kid"]]["status"] == "active"
    # Doctor names the file, and does not say to import the keys.
    rows = check_trust(project_dir).results
    assert any("missing but enrolled" in row.message for row in rows)
    assert not any("import" in (row.fix_hint or "") for row in rows)

    pins_path.write_bytes(signed)
    with pytest.raises(TrustImportError, match="is revoked"):
        import_public_stub(stub, project_dir, receiver="dave")
    assert revoke_pin(project_dir, peer["kid"], all_receivers=True)["revoked"] == ["erin"]


def test_doctor_names_a_missing_enrolled_trust_file_that_was_the_only_one(
    workspace: dict,
) -> None:
    from oacp_doctor import Severity, check_trust

    project_dir = workspace["home"] / "projects" / PROJECT
    pins_path = workspace["pins_path"]
    text = pins_path.read_bytes()

    def rows() -> list:
        return [(row.name, row.severity) for row in check_trust(project_dir).results]

    # Never enrolled, no catalog: signing is not in use.
    pins_path.unlink()
    assert rows() == [("trust-root", Severity.skip)]

    pins_path.write_bytes(text)
    _enroll_both(workspace)
    signed = pins_path.read_bytes()
    pins_path.unlink()
    assert ("trust-pins-unreadable", Severity.error) in rows()
    assert any("missing but enrolled" in row.message for row in check_trust(project_dir).results)

    pins_path.write_bytes(signed)
    assert "trust-pins-unreadable" not in dict(rows())


def test_doctor_reports_a_missing_enrolled_config(workspace: dict) -> None:
    from oacp_doctor import Severity, check_autonomy

    project_dir = workspace["home"] / "projects" / PROJECT
    config_path = workspace["config_path"]
    text = config_path.read_bytes()

    def row():
        return next(r for r in check_autonomy(project_dir).results if r.name == "dave/config.yaml")

    # Never enrolled: the defaults apply.
    config_path.unlink()
    assert row().severity is Severity.ok and "defaults to always_pause" in row().message

    config_path.write_bytes(text)
    _enroll_both(workspace)
    signed = config_path.read_bytes()
    config_path.unlink()
    assert row().severity is Severity.error
    assert "missing but enrolled" in row().message and "always_pause" not in row().message

    config_path.write_bytes(signed)
    assert row().severity is Severity.ok


def _change_pins(workspace: dict, command: str, peer: dict) -> None:
    from trust_root import import_public_stub, revoke_pin

    project_dir = workspace["home"] / "projects" / PROJECT
    if command == "import":
        import_public_stub(Path(peer["public_stub_path"]), project_dir, receiver="dave")
    else:
        revoke_pin(project_dir, workspace["kid"], receiver="dave")


@pytest.mark.parametrize("command", ["import", "revoke"])
def test_trust_writers_wait_for_the_pins_file_lock(
    workspace: dict, command: str
) -> None:
    import threading

    from policy_signing import (
        policy_file_lock,
        replace_policy_file,
        signed_policy_bytes,
    )

    peer = generate_keypair("carol", workspace["home"])
    _enroll_both(workspace)
    pins_path = workspace["pins_path"]
    failures = []

    def change() -> None:
        try:
            _change_pins(workspace, command, peer)
        except BaseException as exc:  # noqa: BLE001 - shown by the main thread
            failures.append(exc)

    # Another writer changes the file while the command waits for the lock.
    with policy_file_lock(pins_path):
        other = threading.Thread(target=change)
        other.start()
        other.join(0.5)
        waited = other.is_alive()
        text = pins_path.read_text(encoding="utf-8")
        body = text[: text.index("auth:")] + (
            "  - agent: erin\n    status: revoked\n"
            "    kid: Y-oZpiDA50l51aPFywIVG7q2StWXroRQpm8G2F-6dAo\n"
        )

        signed, _ = signed_policy_bytes(
            body.encode("utf-8"),
            load_signers("dave", workspace["home"]),
            context=PINS_CTX,
        )
        replace_policy_file(pins_path, signed, expected=pins_path.read_bytes())
    other.join(30)
    assert waited, "the command did not wait for the lock"
    assert not failures
    pins = load_allowed_signers(pins_path)
    assert "erin" in {pin["agent"] for pin in pins.values()}, "the other change is lost"
    if command == "import":
        assert peer["kid"] in pins
    else:
        assert pins[workspace["kid"]]["status"] == "revoked"
    assert _verify(workspace, pins_path)["status"] == POLICY_STATUS_VERIFIED


@pytest.mark.parametrize("command", ["import", "revoke"])
def test_trust_writers_commit_only_a_file_that_verifies(
    workspace: dict, command: str
) -> None:
    from message_verify import TrustRootError

    peer = generate_keypair("carol", workspace["home"])
    _enroll_both(workspace)
    before = workspace["pins_path"].read_bytes()
    # The key that signs next has no public half in the keystore.
    new = generate_keypair("dave", workspace["home"])
    Path(new["public_stub_path"]).unlink()
    workspace["key_path"].unlink()

    with pytest.raises(TrustRootError, match="would not verify"):
        _change_pins(workspace, command, peer)
    assert workspace["pins_path"].read_bytes() == before
    assert not list(workspace["pins_path"].parent.glob("*.tmp"))


@pytest.mark.parametrize("command", ["import", "revoke"])
def test_trust_writers_keep_a_signature_without_an_enrollment_record(
    workspace: dict, command: str
) -> None:
    _sign_both(workspace)  # signed, not enrolled
    peer = generate_keypair("carol", workspace["home"])
    _change_pins(workspace, command, peer)
    auth = _verify(workspace, workspace["pins_path"])
    assert auth["status"] == POLICY_STATUS_VERIFIED


@pytest.mark.parametrize("command", ["import", "revoke"])
def test_trust_writers_refuse_when_the_file_changed_without_the_lock(
    workspace: dict, command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    import policy_signing
    from message_verify import TrustRootError

    peer = generate_keypair("carol", workspace["home"])
    pins_path = workspace["pins_path"]
    replace = policy_signing.replace_policy_file

    def edit_first(path: Path, content: bytes, **kwargs) -> None:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("# edited by hand\n")
        replace(path, content, **kwargs)

    monkeypatch.setattr(policy_signing, "replace_policy_file", edit_first)
    with pytest.raises(TrustRootError, match="changed underneath"):
        _change_pins(workspace, command, peer)
    assert pins_path.read_text(encoding="utf-8").endswith("# edited by hand\n")


@pytest.mark.parametrize("first", [False, True])
def test_import_keeps_a_file_saved_while_it_writes_its_own(
    workspace: dict, first: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    import policy_signing
    from message_verify import TrustRootError

    peer = generate_keypair("carol", workspace["home"])
    pins_path = workspace["pins_path"]
    saved = pins_path.read_bytes() + b"# edited by hand\n"
    if first:
        pins_path.unlink()
    fsync = policy_signing.os.fsync

    def save_during(fd: int) -> None:
        fsync(fd)
        if any(pins_path.parent.glob(".*.policy.tmp")):  # not the catalog's
            pins_path.write_bytes(saved)

    monkeypatch.setattr(policy_signing.os, "fsync", save_during)
    with pytest.raises(TrustRootError, match="changed underneath"):
        _change_pins(workspace, "import", peer)
    assert pins_path.read_bytes() == saved
    assert not list(pins_path.parent.glob(".*.tmp"))


def test_import_keeps_a_file_that_appears_before_it_writes(
    workspace: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    import trust_root
    from message_verify import TrustRootError

    peer = generate_keypair("carol", workspace["home"])
    pins_path = workspace["pins_path"]
    saved = pins_path.read_bytes()
    pins_path.unlink()
    build = trust_root._verified_pins_content

    def save_after(*args: object, **kwargs: object) -> bytes:
        content = build(*args, **kwargs)
        pins_path.write_bytes(saved)
        return content

    monkeypatch.setattr(trust_root, "_verified_pins_content", save_after)
    with pytest.raises(TrustRootError, match="changed underneath"):
        _change_pins(workspace, "import", peer)
    assert pins_path.read_bytes() == saved


@pytest.mark.parametrize("twin_name", ["erin", "carl"])  # after dave, before dave
@pytest.mark.parametrize("shared", ["folder", "pins", "lock", "pins and lock"])
def test_revoke_for_all_works_when_two_agents_share_files(
    workspace: dict, shared: str, twin_name: str
) -> None:
    # In a process of its own: waiting for a lock it holds, it would hang.
    trust = workspace["receiver_dir"] / "trust"
    lock = trust / "allowed_signers.yaml.lock"
    lock.touch()
    twin = workspace["receiver_dir"].parent / twin_name
    twin.mkdir()
    if shared == "folder":
        (twin / "trust").symlink_to(trust)
    else:
        (twin / "trust").mkdir()
        own = twin / "trust" / "allowed_signers.yaml"
        if "pins" in shared:
            own.symlink_to(workspace["pins_path"])
        else:
            own.write_bytes(workspace["pins_path"].read_bytes())
        if "lock" in shared:
            os.link(lock, twin / "trust" / lock.name)
    done = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "trust_cli.py"), "revoke",
         "--project", PROJECT, "--all-receivers",
         "--oacp-dir", str(workspace["home"]), "--json", "--", workspace["kid"]],
        capture_output=True, text=True, timeout=30,
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["revoked"] == sorted(["dave", twin_name])
    for name in ("dave", twin_name):
        pins = load_allowed_signers(
            workspace["receiver_dir"].parent / name / "trust" / "allowed_signers.yaml"
        )
        assert pins[workspace["kid"]]["status"] == "revoked"


def test_import_of_an_existing_pin_needs_no_lock(workspace: dict) -> None:
    from trust_root import TrustImportError

    peer = generate_keypair("carol", workspace["home"])
    _change_pins(workspace, "import", peer)
    # A folder where the lock file belongs: taking the lock now fails.
    lock = workspace["pins_path"].with_name("allowed_signers.yaml.lock")
    lock.unlink()
    lock.mkdir()
    _change_pins(workspace, "import", peer)
    text = workspace["pins_path"].read_text(encoding="utf-8")
    workspace["pins_path"].write_text(
        text.replace("status: active", "status: revoked"), encoding="utf-8"
    )
    with pytest.raises(TrustImportError, match="never reactivates"):
        _change_pins(workspace, "import", peer)


def test_a_failed_write_leaves_no_temp_file(
    workspace: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    import policy_signing
    from message_verify import TrustRootError

    def full_disk(_fd: int) -> None:
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(policy_signing.os, "fsync", full_disk)
    with pytest.raises(TrustRootError, match="No space left"):
        _change_pins(workspace, "revoke", {})
    assert not list(workspace["pins_path"].parent.glob(".*.tmp"))


def test_revoke_for_all_names_who_was_not_reached_when_a_write_fails(
    workspace: dict, monkeypatch: pytest.MonkeyPatch
) -> None:
    import policy_signing
    from message_verify import TrustRootError
    from trust_root import revoke_pin

    twin = workspace["receiver_dir"].parent / "erin" / "trust"
    twin.mkdir(parents=True)
    (twin / "allowed_signers.yaml").write_bytes(workspace["pins_path"].read_bytes())
    replace = policy_signing.replace_policy_file

    def fail_for_erin(path: Path, content: bytes, **kwargs) -> None:
        if "erin" in path.parts:
            raise OSError(28, "No space left on device")
        replace(path, content, **kwargs)

    monkeypatch.setattr(policy_signing, "replace_policy_file", fail_for_erin)
    with pytest.raises(TrustRootError, match="revoked for: dave; NOT revoked for: erin"):
        revoke_pin(
            workspace["home"] / "projects" / PROJECT,
            workspace["kid"],
            all_receivers=True,
        )


def test_sign_policy_leaves_the_files_untouched_when_the_candidate_does_not_verify(
    workspace: dict,
) -> None:
    from unittest.mock import patch

    import policy_signing

    befores = {
        path: path.read_bytes()
        for path in (workspace["config_path"], workspace["pins_path"])
    }
    rejected = {"status": POLICY_STATUS_INVALID, "reason": "synthetic round-trip failure"}
    with patch.object(policy_signing, "verify_policy_data", return_value=rejected):
        exit_code = trust_cli.main(
            [
                "sign-policy",
                "--project", PROJECT,
                "--agent", "dave",
                "--oacp-dir", str(workspace["home"]),
            ]
        )
    assert exit_code == 1
    # The candidate never reached disk and nothing was enrolled.
    for path, before in befores.items():
        assert path.read_bytes() == before
    assert not policy_signing.policy_enrolled(workspace["home"], CONFIG_CTX)
