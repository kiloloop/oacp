# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""`oacp trust bootstrap` and `oacp init --sign`: signed messages in one step,
without weakening anything that was already configured."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import message_signing  # noqa: E402
import trust_bootstrap  # noqa: E402
from init_project_workspace import initialize_workspace, main as init_main  # noqa: E402
from message_verify import (  # noqa: E402
    ALLOWED_SIGNERS_RELPATH,
    load_allowed_signers,
    verify_message,
)
from policy_signing import (  # noqa: E402
    POLICY_KIND_ALLOWED_SIGNERS,
    POLICY_KIND_RECEIVER_CONFIG,
    policy_context,
    policy_enrolled,
    sign_policy_file,
    verify_policy_file,
)
from send_inbox_message import send_message  # noqa: E402
from trust_bootstrap import BootstrapError, bootstrap_project  # noqa: E402
from trust_root import revoke_pin  # noqa: E402

needs_crypto = pytest.mark.skipif(
    not message_signing.CRYPTO_AVAILABLE, reason="cryptography not installed"
)


@pytest.fixture
def home(tmp_path: Path) -> Path:
    root = tmp_path / "home"
    initialize_workspace("demo", oacp_root=root, agents=["alice", "bob"])
    return root


def _agent(home: Path, name: str) -> Path:
    return home / "projects" / "demo" / "agents" / name


def _config(home: Path, name: str) -> Path:
    return _agent(home, name) / "config.yaml"


def _snapshot(home: Path) -> dict:
    return {
        str(path.relative_to(home)): path.read_bytes()
        for path in sorted(home.rglob("*")) if path.is_file() and path.suffix != ".lock"
    }


def _status(home: Path, sender: str, receiver: str) -> str:
    sent = send_message("demo", sender, receiver, "question", "hi", "ping", oacp_dir=home)
    pins = load_allowed_signers(_agent(home, receiver) / ALLOWED_SIGNERS_RELPATH)
    return verify_message(Path(sent["inbox_path"]).read_bytes(), pins)["status"]


def _cli(*args: str, home: Path) -> subprocess.CompletedProcess:
    env = {key: value for key, value in os.environ.items() if not key.startswith("OACP_")}
    env.update(OACP_HOME=str(home), PYTHONPATH=str(REPO_ROOT))
    return subprocess.run(
        [sys.executable, "-m", "oacp.cli", *args], capture_output=True, text=True, env=env
    )


def _policy_sign_config(home: Path, agent: str) -> dict:
    """Sign and enroll one config the way a user does before any trust setup."""
    key = message_signing.generate_keypair(agent, home)
    script = home / "tool.sh"
    script.write_text("true\n")
    done = _cli("trust", "pin-script", str(script), "--project", "demo", "--agent", agent, home=home)
    assert done.returncode == 0, done.stderr
    assert policy_enrolled(home, policy_context("demo", agent, POLICY_KIND_RECEIVER_CONFIG))
    return key


@needs_crypto
def test_init_sign_makes_the_first_send_verified(tmp_path: Path) -> None:
    home = tmp_path / "home"
    done = _cli("init", "demo", "--agents", "alice,bob", "--sign", home=home)
    assert done.returncode == 0, done.stderr
    for sender, receiver in (("alice", "bob"), ("bob", "alice")):
        sent = json.loads(_cli(
            "send", "demo", "--from", sender, "--to", receiver, "--type", "question",
            "--subject", "hi", "--body", "ping", "--json", home=home).stdout)
        checked = _cli(
            "verify", sent["inbox_path"], "--project", "demo", "--receiver", receiver, home=home)
        assert (checked.returncode, "signed-verified" in checked.stdout) == (0, True), checked


@needs_crypto
def test_enforce_is_the_default_and_an_unsigned_message_is_held(home: Path) -> None:
    from message_verify import read_verified_inbox_message, receiver_intake_context

    report = bootstrap_project("demo", home)
    assert report["ok"] and report["mode"] == "enforce"
    forged = _agent(home, "bob") / "inbox" / "forged.yaml"
    forged.write_text("id: x\nfrom: alice\n", encoding="utf-8")
    context = receiver_intake_context(
        _agent(home, "bob"), receiver="bob", project="demo", oacp_dir=str(home))
    assert context["mode"] == "enforce"
    assert read_verified_inbox_message(forged, context, lambda raw, _p: raw)["held"]


@needs_crypto
def test_keys_keep_their_private_modes(home: Path) -> None:
    bootstrap_project("demo", home)
    keys = home / "keys"
    private = [p for p in keys.glob("*/*/*/*.json") if not p.name.endswith(".pub.json")]
    assert len(private) == 2
    assert {stat.S_IMODE(p.stat().st_mode) for p in private} == {0o600}
    directories = [keys, *(p for p in keys.rglob("*") if p.is_dir())]
    assert {stat.S_IMODE(p.stat().st_mode) for p in directories} == {0o700}


@needs_crypto
def test_the_config_keeps_every_byte_and_gains_one_block(home: Path) -> None:
    config = _config(home, "alice")
    config.write_bytes(b"# mine\r\nautonomy:\r\n  default_mode: always_pause  # keep")
    before = config.read_bytes()
    bootstrap_project("demo", home, mode="warn")
    after = config.read_bytes()
    assert after.startswith(before + b"\r\n")
    assert b"\n" not in after.replace(b"\r\n", b"")
    assert yaml.safe_load(after) == {
        "autonomy": {"default_mode": "always_pause"},
        "signing": {"sign_messages": True, "verify_mode": "warn"},
    }


@needs_crypto
def test_a_second_run_changes_nothing(home: Path) -> None:
    bootstrap_project("demo", home)
    before = _snapshot(home)
    report = bootstrap_project("demo", home, mode="warn")
    assert _snapshot(home) == before
    assert {row["outcome"] for row in report["pins"]} == {"unchanged"}
    assert {entry["config"] for entry in report["agents"].values()} == {"kept"}
    # Asking for warn never lowers a receiver that enforces.
    assert {e["signing"]["verify_mode"] for e in report["agents"].values()} == {"enforce"}
    assert any("kept alice's existing signing block" in w for w in report["warnings"])


@needs_crypto
@pytest.mark.parametrize("block", [
    "signing:\n  sign_messages: false\n  verify_mode: warn\n",
    "signing: null\n",
], ids=["opted-out", "empty"])
def test_an_existing_signing_block_is_never_overwritten(home: Path, block: str) -> None:
    config = _config(home, "alice")
    config.write_text("# mine\n" + block, encoding="utf-8")
    before = config.read_bytes()
    report = bootstrap_project("demo", home)
    assert config.read_bytes() == before
    # It keeps its owner's choice and says what that choice costs.
    assert not report["ok"]
    assert {"from": "alice", "to": "bob", "status": "unsigned"} in report["pairs"]
    assert {"from": "bob", "to": "alice", "status": "verified"} in report["pairs"]


@needs_crypto
def test_a_revoked_pin_stays_revoked_and_the_run_is_not_ok(home: Path) -> None:
    kid = bootstrap_project("demo", home)["agents"]["alice"]["kids"][0]
    revoke_pin(home / "projects" / "demo", kid, receiver="bob")
    pins_path = _agent(home, "bob") / ALLOWED_SIGNERS_RELPATH
    before = pins_path.read_bytes()
    report = bootstrap_project("demo", home)
    assert pins_path.read_bytes() == before
    assert load_allowed_signers(pins_path)[kid]["status"] == "revoked"
    assert not report["ok"]
    assert _cli("trust", "bootstrap", "demo", home=home).returncode == 1


def _joined_after_a_revocation(home: Path, **revoke) -> str:
    """alice's first key is revoked and replaced, then carol joins; returns its kid."""
    from add_agent import add_agent

    kid = bootstrap_project("demo", home)["agents"]["alice"]["kids"][0]
    message_signing.generate_keypair("alice", home)
    revoke_pin(home / "projects" / "demo", kid, **revoke)
    add_agent("demo", "carol", oacp_root=home)
    return kid


def _pins(home: Path, receiver: str) -> dict:
    return load_allowed_signers(_agent(home, receiver) / ALLOWED_SIGNERS_RELPATH)


@needs_crypto
@pytest.mark.parametrize(
    "revoke", [{"all_receivers": True}, {"receiver": "bob"}], ids=["all-receivers", "one"])
def test_a_revoked_key_is_left_out_of_an_agent_that_joined_later(
    home: Path, revoke: dict
) -> None:
    kid = _joined_after_a_revocation(home, **revoke)
    done = _cli("trust", "bootstrap", "demo", home=home)
    assert done.returncode == 0, done.stdout + done.stderr
    assert _pins(home, "bob")[kid]["status"] == "revoked"
    assert kid not in _pins(home, "carol")
    note = next(line for line in done.stdout.splitlines() if "carol" in line and kid in line)
    assert "bob revoked it" in note and "oacp trust import" in note
    # The key nobody revoked reached carol in the same run.
    active = [p for p in _pins(home, "carol").values() if p["agent"] == "alice"]
    assert [p["status"] for p in active] == ["active"]
    assert _status(home, "alice", "carol") == "verified"

    before = _pins(home, "carol")
    report = bootstrap_project("demo", home)
    assert report["ok"] and _pins(home, "carol") == before
    row = {"receiver": "carol", "signer": "alice", "kid": kid, "outcome": "revoked"}
    assert row in report["pins"]


@needs_crypto
def test_doctor_does_not_ask_for_the_key_bootstrap_left_out(home: Path) -> None:
    from oacp_doctor import Severity, check_trust

    kid = _joined_after_a_revocation(home, all_receivers=True)
    bootstrap_project("demo", home)
    assert _status(home, "alice", "carol") == "verified"  # traffic: a sign of a live key
    category = check_trust(home / "projects" / "demo")
    assert category.worst_severity == Severity.ok, category.results
    assert any(kid in r.message and "bob revoked it" in r.message for r in category.results)


@needs_crypto
def test_a_revoked_key_is_trusted_again_only_where_it_is_imported_by_name(home: Path) -> None:
    from add_agent import add_agent

    kid = _joined_after_a_revocation(home, all_receivers=True)
    [note] = [w for w in bootstrap_project("demo", home)["warnings"] if w.startswith("carol")]
    # The command works exactly as printed, from any folder.
    done = _cli(*shlex.split(note.partition("To trust it there anyway: oacp ")[2]), home=home)
    assert done.returncode == 0, done.stderr
    add_agent("demo", "dave", oacp_root=home)
    bootstrap_project("demo", home)
    assert _pins(home, "carol")[kid]["status"] == "active"
    assert kid not in _pins(home, "dave")


@needs_crypto
def test_the_only_key_of_an_agent_stays_out_and_the_run_is_not_ok(home: Path) -> None:
    from add_agent import add_agent

    kid = bootstrap_project("demo", home)["agents"]["alice"]["kids"][0]
    revoke_pin(home / "projects" / "demo", kid, all_receivers=True)
    add_agent("demo", "carol", oacp_root=home)
    report = bootstrap_project("demo", home)
    assert not report["ok"] and kid not in _pins(home, "carol")
    assert {"from": "alice", "to": "carol", "status": "untrusted"} in report["pairs"]


@needs_crypto
def test_a_revocation_by_an_agent_whose_key_lives_elsewhere_counts(home: Path) -> None:
    kid = _joined_after_a_revocation(home, all_receivers=True)
    for path in (home / "keys").glob("*/bob/*/*.json"):
        path.unlink()
    pins_path = _agent(home, "alice") / ALLOWED_SIGNERS_RELPATH
    document = yaml.safe_load(pins_path.read_text())
    document["signers"][0]["instance"] = None  # nothing proves bob's key was minted here
    pins_path.write_text(yaml.safe_dump(document))
    report = bootstrap_project("demo", home)
    assert "bob" not in report["agents"]
    assert kid not in _pins(home, "carol")


@needs_crypto
def test_an_agent_added_later_joins_on_the_next_run(home: Path) -> None:
    from add_agent import add_agent

    bootstrap_project("demo", home)
    add_agent("demo", "carol", oacp_root=home)
    assert _status(home, "carol", "bob") == "unsigned"
    report = bootstrap_project("demo", home)
    assert report["ok"] and len(report["pairs"]) == 6
    assert _status(home, "carol", "bob") == _status(home, "bob", "carol") == "verified"


@needs_crypto
def test_an_enrolled_config_is_re_signed_never_stripped(home: Path) -> None:
    _policy_sign_config(home, "alice")
    report = bootstrap_project("demo", home)
    assert report["ok"], report
    assert report["agents"]["alice"]["config"] == "added, re-signed"
    auth = verify_policy_file(
        _config(home, "alice"), home, receiver="alice", kind=POLICY_KIND_RECEIVER_CONFIG)
    assert auth["status"] == "verified", auth
    config = yaml.safe_load(_config(home, "alice").read_text())
    assert config["signing"]["verify_mode"] == "enforce"
    assert config["envelope"]["trusted_scripts"]


@needs_crypto
def test_an_enrolled_trust_file_is_re_signed_when_a_pin_is_added(home: Path) -> None:
    from add_agent import add_agent

    bootstrap_project("demo", home)
    _cli("trust", "sign-policy", "--project", "demo", "--agent", "alice", home=home)
    add_agent("demo", "carol", oacp_root=home)
    assert bootstrap_project("demo", home)["ok"]
    auth = verify_policy_file(
        _agent(home, "alice") / ALLOWED_SIGNERS_RELPATH, home,
        receiver="alice", kind=POLICY_KIND_ALLOWED_SIGNERS)
    assert auth["status"] == "verified", auth


@needs_crypto
def test_a_tampered_signed_config_refuses_before_any_write(home: Path) -> None:
    _policy_sign_config(home, "alice")
    config = _config(home, "alice")
    config.write_bytes(config.read_bytes().replace(b"always_pause  #", b"auto_review  #"))
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="fails its policy signature"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


@needs_crypto
def test_a_signed_config_without_its_key_refuses_before_any_write(home: Path) -> None:
    Path(_policy_sign_config(home, "alice")["key_path"]).unlink()
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="signing key is not on this machine"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


@needs_crypto
def test_a_deleted_enrolled_config_is_not_replaced_by_a_fresh_one(home: Path) -> None:
    _policy_sign_config(home, "alice")
    _config(home, "alice").unlink()
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="missing but enrolled"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


@needs_crypto
def test_deleting_an_enrolled_trust_file_does_not_undo_its_revocations(home: Path) -> None:
    kid = bootstrap_project("demo", home)["agents"]["alice"]["kids"][0]
    revoke_pin(home / "projects" / "demo", kid, receiver="bob")
    signed = _cli("trust", "sign-policy", "--project", "demo", "--agent", "bob", home=home)
    assert signed.returncode == 0, signed.stderr
    (_agent(home, "bob") / ALLOWED_SIGNERS_RELPATH).unlink()
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="missing but enrolled"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


@needs_crypto
@pytest.mark.parametrize("change", ["edited", "deleted"])
def test_a_signed_config_that_changes_during_the_run_is_not_signed(
    home: Path, monkeypatch, change: str
) -> None:
    _policy_sign_config(home, "alice")
    config = _config(home, "alice")
    write = trust_bootstrap._write_signing_block

    def change_first(project, agent, *args):
        if agent == "alice" and change == "edited":
            config.write_bytes(config.read_bytes().replace(b"always_pause  #", b"auto_review  #"))
        elif agent == "alice":
            config.unlink()
        return write(project, agent, *args)

    monkeypatch.setattr(trust_bootstrap, "_write_signing_block", change_first)
    with pytest.raises(BootstrapError, match="changed while"):
        bootstrap_project("demo", home)
    if change == "deleted":
        assert not config.exists()
        return
    auth = verify_policy_file(config, home, receiver="alice", kind=POLICY_KIND_RECEIVER_CONFIG)
    assert auth["status"] == "invalid" and b"signing:" not in config.read_bytes()


@needs_crypto
@pytest.mark.parametrize("signed", [True, False], ids=["signed", "unsigned"])
def test_a_valid_change_during_the_run_keeps_its_bytes_and_a_rerun_finishes(
    home: Path, monkeypatch, signed: bool
) -> None:
    config = _config(home, "alice")
    if signed:
        _policy_sign_config(home, "alice")
    write = trust_bootstrap._write_signing_block
    theirs = []

    def change_first(project, agent, *args):
        if agent == "alice" and signed:
            script = home / "second.sh"
            script.write_text("true\n")
            done = _cli("trust", "pin-script", str(script), "--project", "demo",
                        "--agent", "alice", home=home)
            assert done.returncode == 0, done.stderr
        elif agent == "alice":
            config.write_bytes(config.read_bytes() + b"# a note\n")
        if agent == "alice":
            theirs.append(config.read_bytes())
        return write(project, agent, *args)

    with monkeypatch.context() as patch:
        patch.setattr(trust_bootstrap, "_write_signing_block", change_first)
        with pytest.raises(BootstrapError, match="changed while"):
            bootstrap_project("demo", home)
    assert [config.read_bytes()] == theirs

    assert bootstrap_project("demo", home)["ok"]
    data = yaml.safe_load(config.read_text(encoding="utf-8"))
    assert data["signing"]["verify_mode"] == "enforce"
    if signed:
        assert len(data["envelope"]["trusted_scripts"]) == 2
    else:
        assert b"# a note\n" in config.read_bytes()


@needs_crypto
def test_a_revocation_that_lands_during_the_run_is_respected(home: Path, monkeypatch) -> None:
    import trust_root
    from add_agent import add_agent

    kid = bootstrap_project("demo", home)["agents"]["alice"]["kids"][0]
    add_agent("demo", "aaron", oacp_root=home)  # served before bob, who revokes
    add = trust_root.import_public_stub
    revoked = []

    def revoke_first(stub, project_dir, **kwargs):
        if not revoked:
            revoked.append(revoke_pin(project_dir, kid, receiver="bob"))
        return add(stub, project_dir, **kwargs)

    monkeypatch.setattr(trust_root, "import_public_stub", revoke_first)
    with pytest.raises(BootstrapError, match="is revoked"):
        bootstrap_project("demo", home)
    assert kid not in _pins(home, "aaron")


@needs_crypto
def test_a_key_with_loose_modes_is_reported_not_replaced(home: Path) -> None:
    report = message_signing.generate_keypair("alice", home)
    os.chmod(report["key_path"], 0o644)
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="group/world-accessible"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


@needs_crypto
def test_a_layout_that_cannot_take_a_block_refuses_before_any_write(home: Path) -> None:
    _config(home, "bob").write_text("{autonomy: {default_mode: always_pause}}\n")
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="add this by hand"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


@needs_crypto
@pytest.mark.parametrize("block, reason", [
    ('signing:\n  sign_messages: "false"\n', "must be a boolean"),
    ("signing: enforce\n", "must be a mapping"),
    ("signing:\n  sign_messages: true\n  kid: 7\n", "must be a non-empty string"),
    ("signing:\n  sign_messages: true\n  kid: gone\n", "gone"),
], ids=["quoted-boolean", "not-a-mapping", "kid-type", "kid-not-here"])
def test_signing_settings_no_sender_could_use_refuse_before_any_write(
    home: Path, block: str, reason: str
) -> None:
    _config(home, "bob").write_text(block, encoding="utf-8")
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match=reason):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


def _signed_config_whose_result_has(home: Path, agent: str, size: int) -> None:
    """A signed config that is *size* bytes long once it has an enforce block."""
    _policy_sign_config(home, agent)
    config = _config(home, agent)
    payload, _auth = message_signing.split_signed_message(config.read_bytes())
    trailer = len(config.read_bytes()) - len(payload)
    block = len(trust_bootstrap._SIGNING_BLOCK.format(mode="enforce"))
    padding = size - len(payload) - trailer - block
    config.write_bytes(payload + b"#" * (padding - 1) + b"\n")
    sign_policy_file(config, message_signing.load_signers(agent, home),
                     context=policy_context("demo", agent, POLICY_KIND_RECEIVER_CONFIG))


@needs_crypto
def test_a_signed_config_may_reach_the_size_limit_and_not_pass_it(home: Path) -> None:
    from policy_signing import MAX_POLICY_BYTES

    _signed_config_whose_result_has(home, "bob", MAX_POLICY_BYTES + 1)
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match="size bound"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before
    # The mode asked for is the one measured: warn is three bytes shorter.
    assert bootstrap_project("demo", home, mode="warn")["ok"]


@needs_crypto
def test_a_signed_config_at_the_size_limit_is_written(home: Path) -> None:
    from policy_signing import MAX_POLICY_BYTES

    _signed_config_whose_result_has(home, "bob", MAX_POLICY_BYTES)
    assert bootstrap_project("demo", home)["ok"]
    assert _config(home, "bob").stat().st_size == MAX_POLICY_BYTES


@needs_crypto
@pytest.mark.parametrize("damage", ["stub", "catalog"])
def test_a_key_that_could_not_be_imported_refuses_before_any_write(
    home: Path, damage: str
) -> None:
    from trust_root import CATALOG_RELPATH, import_public_stub

    key = message_signing.generate_keypair("bob", home)
    stub = Path(key["public_stub_path"])
    project = home / "projects" / "demo"
    if damage == "stub":
        stub.write_text("{}", encoding="utf-8")
    else:
        import_public_stub(stub, project, catalog_only=True)
        catalog = project / CATALOG_RELPATH
        recorded = key["instance_urn"].rpartition(":")[2]
        text = catalog.read_text(encoding="utf-8")
        assert recorded in text
        catalog.write_text(
            text.replace(recorded, "00000000-0000-4000-8000-000000000000"), encoding="utf-8")
    before = _snapshot(home)
    with pytest.raises(BootstrapError):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before


def _with_peers(home: Path, tmp_path: Path) -> Path:
    """Twelve peers in the catalog and in bob's pins; returns the pins file."""
    from trust_root import import_public_stub

    for number in range(12):
        other = message_signing.generate_keypair(f"peer{number}", tmp_path / "other-machine")
        import_public_stub(
            Path(other["public_stub_path"]), home / "projects" / "demo", receiver="bob")
    return _agent(home, "bob") / ALLOWED_SIGNERS_RELPATH


def _refused_unchanged_then_ok(home: Path, monkeypatch, limit: tuple, reason: str) -> None:
    """One below *limit* (module, name, value) refuses without a write; *limit* is enough."""
    module, name, value = limit
    before = _snapshot(home)
    with monkeypatch.context() as patch:
        patch.setattr(module, name, value - 1)
        with pytest.raises(BootstrapError, match=reason):
            bootstrap_project("demo", home)
        assert _snapshot(home) == before
        patch.setattr(module, name, value)
        assert bootstrap_project("demo", home)["ok"]


@needs_crypto
@pytest.mark.parametrize("change", ["new-key", "filled-columns"])
def test_pins_may_reach_the_size_limit_and_not_pass_it(
    home: Path, tmp_path: Path, monkeypatch, change: str
) -> None:
    import policy_signing
    from trust_root import import_public_stub

    pins = _with_peers(home, tmp_path)
    if change == "filled-columns":
        # An entry from before these columns keeps its place and grows.
        key = message_signing.generate_keypair("alice", home)
        import_public_stub(
            Path(key["public_stub_path"]), home / "projects" / "demo", receiver="bob")
        full = pins.stat().st_size
        data = yaml.safe_load(pins.read_text(encoding="utf-8"))
        entry = next(e for e in data["signers"] if e["agent"] == "alice")
        entry.update(domain=None, instance=None)
        pins.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        assert pins.stat().st_size == full - 64
    else:
        shutil.copytree(home, tmp_path / "trial")
        assert bootstrap_project("demo", tmp_path / "trial")["ok"]
        full = (_agent(tmp_path / "trial", "bob") / ALLOWED_SIGNERS_RELPATH).stat().st_size
    _refused_unchanged_then_ok(
        home, monkeypatch, (policy_signing, "MAX_POLICY_BYTES", full), "exceed")
    assert pins.stat().st_size == full


@needs_crypto
def test_a_catalog_may_reach_its_read_limit_and_not_pass_it(
    home: Path, tmp_path: Path, monkeypatch
) -> None:
    import _oacp_yaml
    from trust_root import CATALOG_RELPATH

    _with_peers(home, tmp_path)
    shutil.copytree(home, tmp_path / "trial")
    assert bootstrap_project("demo", tmp_path / "trial")["ok"]
    full = tmp_path / "trial" / "projects" / "demo" / CATALOG_RELPATH
    needed = sum(
        isinstance(event, (yaml.ScalarEvent, yaml.CollectionStartEvent))
        for event in yaml.parse(full.read_text(encoding="utf-8")))
    _refused_unchanged_then_ok(home, monkeypatch, (_oacp_yaml, "_PARTS", needed), "parts")


@needs_crypto
@pytest.mark.parametrize("keys", [8, 9])
def test_the_key_a_config_selects_is_pinned_however_old_it_is(home: Path, keys: int) -> None:
    made = {message_signing.generate_keypair("alice", home)["kid"] for _ in range(keys)}
    newest = [signer.kid for signer in message_signing.load_signers("alice", home)]
    assert len(newest) == message_signing.MAX_SIGNATURES
    chosen = next(iter(made - set(newest)), newest[-1])
    _config(home, "alice").write_text(
        f"signing:\n  sign_messages: true\n  verify_mode: enforce\n  kid: {chosen}\n",
        encoding="utf-8")
    report = bootstrap_project("demo", home)
    assert report["ok"], report["pairs"]
    assert set(_pins(home, "bob")) == {*newest, chosen}
    assert _status(home, "alice", "bob") == "verified"

    # Selecting a key does not undo its revocation.
    revoke_pin(home / "projects" / "demo", chosen, receiver="bob")
    assert not bootstrap_project("demo", home)["ok"]
    assert _pins(home, "bob")[chosen]["status"] == "revoked"


@needs_crypto
def test_a_folder_with_two_names_gets_one_block(home: Path) -> None:
    _agent(home, "zoe").symlink_to("bob", target_is_directory=True)
    report = bootstrap_project("demo", home)
    assert [report["agents"][name]["config"] for name in ("bob", "zoe")] == ["added", "kept"]
    assert _config(home, "bob").read_text(encoding="utf-8").count("\nsigning:") == 1


@needs_crypto
def test_an_agent_whose_key_lives_elsewhere_gets_no_second_identity(
    home: Path, tmp_path: Path
) -> None:
    from trust_root import import_public_stub

    other = message_signing.generate_keypair("alice", tmp_path / "other-machine")
    import_public_stub(
        Path(other["public_stub_path"]), home / "projects" / "demo", receiver="bob")
    before = _config(home, "alice").read_bytes()
    report = bootstrap_project("demo", home)
    assert message_signing.list_keys(home, agent="alice") == []
    assert _config(home, "alice").read_bytes() == before
    assert "alice" not in report["agents"]
    assert any("left alice alone" in warning for warning in report["warnings"])


@needs_crypto
def test_a_key_from_another_project_is_not_adopted_for_an_agent_recorded_elsewhere(
    home: Path, tmp_path: Path
) -> None:
    from trust_root import import_public_stub

    initialize_workspace("first", oacp_root=home, agents=["alice", "carol"])
    here = bootstrap_project("first", home)["agents"]["alice"]["kids"][0]
    other = message_signing.generate_keypair("alice", tmp_path / "other-machine")
    import_public_stub(
        Path(other["public_stub_path"]), home / "projects" / "demo", receiver="bob")
    before = _config(home, "alice").read_bytes()

    report = bootstrap_project("demo", home)
    assert set(_pins(home, "bob")) == {other["kid"]}
    assert _config(home, "alice").read_bytes() == before
    assert "alice" not in report["agents"]
    warning = next(w for w in report["warnings"] if "left alice alone" in w)

    # The step it names is what associates the key with this project.
    command = warning.partition("If it runs here now: ")[2].partition(", then re-run")[0]
    done = _cli(*shlex.split(command)[1:], home=home)
    assert done.returncode == 0, (command, done.stderr)
    assert bootstrap_project("demo", home)["ok"]
    assert set(_pins(home, "bob")) == {other["kid"], here}


@needs_crypto
def test_a_revoked_local_key_does_not_make_an_unrelated_one_welcome(
    home: Path, tmp_path: Path
) -> None:
    from trust_root import import_public_stub

    project = home / "projects" / "demo"
    old = bootstrap_project("demo", home)["agents"]["alice"]["kids"][0]
    revoke_pin(project, old, receiver="bob")
    moved = message_signing.generate_keypair("alice", tmp_path / "other-machine")
    import_public_stub(Path(moved["public_stub_path"]), project, receiver="bob")
    unrelated = message_signing.generate_keypair("alice", home)["kid"]
    report = bootstrap_project("demo", home)
    assert "alice" not in report["agents"]
    assert unrelated not in _pins(home, "bob")


@needs_crypto
def test_a_rotated_local_key_is_still_added_beside_a_remote_one(
    home: Path, tmp_path: Path
) -> None:
    from trust_root import import_public_stub

    bootstrap_project("demo", home)
    other = message_signing.generate_keypair("alice", tmp_path / "other-machine")
    import_public_stub(
        Path(other["public_stub_path"]), home / "projects" / "demo", receiver="bob")
    added = message_signing.generate_keypair("alice", home)["kid"]
    assert bootstrap_project("demo", home)["ok"]
    assert added in _pins(home, "bob")


@needs_crypto
def test_messages_that_become_held_are_counted(home: Path) -> None:
    send_message("demo", "alice", "bob", "question", "hi", "ping", oacp_dir=home)
    report = bootstrap_project("demo", home)
    assert any("1 message(s) already in bob/inbox" in w for w in report["warnings"])


@needs_crypto
def test_a_config_file_is_created_when_the_agent_has_none(home: Path) -> None:
    _config(home, "bob").unlink()
    report = bootstrap_project("demo", home)
    assert report["ok"] and report["agents"]["bob"]["config"] == "created"
    assert yaml.safe_load(_config(home, "bob").read_text()) == {
        "signing": {"sign_messages": True, "verify_mode": "enforce"}}


@needs_crypto
def test_concurrent_runs_mint_one_key_per_agent(home: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("OACP_")}
    env.update(OACP_HOME=str(home), PYTHONPATH=str(REPO_ROOT))
    runs = [
        subprocess.Popen([sys.executable, "-m", "oacp.cli", "trust", "bootstrap", "demo"],
                         env=env, stdout=subprocess.DEVNULL)
        for _ in range(4)
    ]
    assert [run.wait(timeout=60) for run in runs] == [0] * 4
    assert len(message_signing.list_keys(home)) == 2


def test_without_the_crypto_extra_it_fails_before_writing(home: Path, monkeypatch) -> None:
    monkeypatch.setattr(message_signing, "CRYPTO_AVAILABLE", False)
    before = _snapshot(home)
    with pytest.raises(BootstrapError, match=r"uv tool install 'oacp-cli\[crypto\]'"):
        bootstrap_project("demo", home)
    assert _snapshot(home) == before and not (home / "keys").exists()


def test_init_sign_without_the_crypto_extra_creates_no_project(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(message_signing, "CRYPTO_AVAILABLE", False)
    assert init_main(["demo", "--oacp-dir", str(tmp_path / "h"), "--sign"]) == 1
    assert "oacp-cli[crypto]" in capsys.readouterr().err
    # The same command must work once the extra is installed: init is create-only.
    assert not (tmp_path / "h").exists()


def test_init_sign_plan_lists_the_trust_steps_and_writes_nothing(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    monkeypatch.setattr(message_signing, "CRYPTO_AVAILABLE", True)
    argv = ["demo", "--oacp-dir", str(tmp_path / "h"), "--agents", "alice,bob", "--sign"]
    assert init_main([*argv, "--dry-run", "--json"]) == 0
    operations = [a["operation"] for a in json.loads(capsys.readouterr().out)["actions"]]
    for operation in ("ensure_signing_key", "pin_project_agents", "add_signing_block"):
        assert operations.count(operation) == 2
    assert not (tmp_path / "h").exists()


def test_an_unknown_project_is_refused(tmp_path: Path, capsys) -> None:
    assert trust_bootstrap.main(["nope", "--oacp-dir", str(tmp_path)]) == 1
    assert "project workspace not found" in capsys.readouterr().err
    assert trust_bootstrap.main(["../x", "--oacp-dir", str(tmp_path), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False
