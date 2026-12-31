#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""trust_bootstrap.py — keys and mutual pins for a project's local agents.

Usage:
    trust_bootstrap.py <project> [--mode enforce|warn] [--oacp-dir <path>] [--json]

One command for what `oacp trust keygen` and `oacp trust import` do pair by
pair: every agent of the project gets a signing key if it has none, every
agent's public key is pinned by every other agent, and every receiver config
without a `signing:` block gains one. After it, `oacp send` between two of
these agents is signed and verifies with no further step.

It only adds. An existing `signing:` block stays as written whatever `--mode`
says, a revoked pin stays revoked, a key that any receiver of the project revoked
is not pinned anywhere new, an existing key is reused, and the rest of
`config.yaml` keeps its bytes, comments included. A policy-signed config is
re-signed with its receiver's own key, exactly as `oacp trust pin-script` does;
one that fails verification, or whose key is not on this machine, refuses the
whole run before anything is written, and one that changes during the run is
left as it is. An agent this project records only by another machine's key is
left alone, even when another project gave that name a key here: adding a second
identity would let this machine sign in its name.

The run ends by signing a probe for every sender/receiver pair and verifying it
against the receiver's pins, so exit 0 means the pairs were checked, not assumed.

Exit codes: 0 every local pair verifies · 1 refused, or a pair does not verify
· 2 usage error
"""

from __future__ import annotations

import argparse
import copy
import json
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_scripts_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(_scripts_dir))

from _oacp_constants import AGENT_RE, existing_agent_names  # noqa: E402
from _oacp_lock import exclusive_lock  # noqa: E402
import message_signing  # noqa: E402
from message_signing import SigningUnavailableError  # noqa: E402
from trust_root import CATALOG_RELPATH  # noqa: E402

MODES = ("enforce", "warn")
BOOTSTRAP_LOCK_FILENAME = "bootstrap.lock"
CRYPTO_HINT = (
    "message signing needs the crypto extra; reinstall with it: "
    "uv tool install 'oacp-cli[crypto]' "
    "(pipx: pipx install --force 'oacp-cli[crypto]'; pip: pip install 'oacp-cli[crypto]')"
)
# A key still to be created, to measure the room its pin will take.
_KEY_STAND_IN = {
    "domain": "x" * 36, "instance": "x" * 36,
    "jwk": {"kty": "OKP", "crv": "Ed25519", "x": "x" * 43}, "created_at_utc": None,
}
_SIGNING_BLOCK = """
# Added by `oacp trust bootstrap`: sign what this agent sends, and check every
# inbound message against the keys pinned in trust/allowed_signers.yaml.
signing:
  sign_messages: true
  verify_mode: {mode}  # off | warn | enforce
"""


class BootstrapError(ValueError):
    """The bootstrap cannot proceed; the message says what to do."""


def require_crypto() -> None:
    """Fail before any write when this install cannot sign."""
    if not message_signing.CRYPTO_AVAILABLE:
        raise BootstrapError(CRYPTO_HINT)


# ---------------------------------------------------------------------------
# config.yaml edit
# ---------------------------------------------------------------------------

def _config_data(raw: bytes, path: Path) -> Dict[str, Any]:
    import yaml

    try:
        data = yaml.safe_load(raw.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise BootstrapError(f"cannot parse {path}: {exc}") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise BootstrapError(f"{path} must be a YAML mapping")
    data.pop("auth", None)
    return data


def _with_signing_block(payload: bytes, path: Path, mode: str) -> bytes:
    """*payload* with a signing block appended and every prior byte kept."""
    text = payload.decode("utf-8")
    newline = "\r\n" if "\r\n" in text else "\n"
    block = _SIGNING_BLOCK.format(mode=mode)
    if not text:
        block = block.lstrip("\n")
    elif not text.endswith("\n"):
        block = "\n" + block
    candidate = payload + block.replace("\n", newline).encode("utf-8")
    expected = _config_data(payload, path)
    expected["signing"] = {"sign_messages": True, "verify_mode": mode}
    try:
        landed = _config_data(candidate, path) == expected
    except BootstrapError:
        landed = False
    if not landed:
        # Flow style, an explicit document end, a tab-indented tail: a layout
        # that cannot take an appended block is the owner's to edit.
        raise BootstrapError(
            f"{path} cannot take an appended block without changing its other "
            f"keys; add this by hand and re-run:\n{_SIGNING_BLOCK.format(mode=mode).strip()}"
        )
    return candidate


# ---------------------------------------------------------------------------
# Plan (read-only: every refusal happens here)
# ---------------------------------------------------------------------------

def _read_policy(
    path: Path, home: Path, project: str, agent: str, kind: str
) -> Tuple[Dict[str, Any], Optional[bytes], bool]:
    """One verified read of a policy file: its mapping, its bytes, signed or not.

    The bytes are None when there is no file. Refuses one no writer may touch.
    """
    import policy_signing

    context = policy_signing.policy_context(project, agent, kind)
    try:
        if not path.is_file():
            # An enrolled file that is gone took its limits and revocations
            # with it; a fresh one in its place would sign that loss.
            policy_signing.require_absence_authorized(
                path, home, receiver=agent, kind=kind, project=project)
            return {}, None, False
        data, auth, raw = policy_signing.load_authorized_policy(
            path, home, receiver=agent, kind=kind, project=project, on_invalid="return")
        enrolled = policy_signing.policy_enrolled(home, context)
    except policy_signing.PolicyAuthError as exc:
        raise BootstrapError(str(exc)) from exc
    resign = f"oacp trust sign-policy --project {project} --agent {agent}"
    if auth["status"] == policy_signing.POLICY_STATUS_UNSIGNED:
        return data, raw, False
    if auth["status"] != policy_signing.POLICY_STATUS_VERIFIED:
        raise BootstrapError(
            f"{path} fails its policy signature ({auth['reason']}); review the file, "
            f"then re-sign it: {resign}"
        )
    if not enrolled:
        # The pins writer re-signs enrolled targets only, so this signature
        # would be dropped by the first import.
        raise BootstrapError(
            f"{path} is signed but not enrolled on this machine; enroll it first: {resign}"
        )
    return data, raw, True


def _runs_elsewhere(
    agent: str,
    catalog: Dict[str, Dict[str, Any]],
    pins: Dict[str, Dict[str, Dict[str, Any]]],
    local_instance: Optional[str],
    local_kids: Set[str],
) -> bool:
    """This project records *agent* only by keys of another machine.

    Keys are shared by every project of the home, so one that exists here may
    belong to another project's agent of the same name. It counts for this
    project once it is recorded here and no receiver revoked it. An entry
    without an instance cannot prove it was minted here.
    """
    from trust_root import revoking_receivers

    entries = [
        (kid, entry) for known in (catalog, *pins.values()) for kid, entry in known.items()
        if entry.get("agent") == agent
    ]
    elsewhere = {
        kid for kid, entry in entries
        if kid not in local_kids
        and (not entry.get("instance") or entry["instance"] != local_instance)
    }
    here = {kid for kid, _entry in entries} - elsewhere
    return bool(elsewhere) and (
        not local_kids or all(revoking_receivers(pins, kid) for kid in here))


def _left_alone(
    project: str, agent: str, signers: Sequence[Any], pins: Dict[str, Dict[str, Dict[str, Any]]]
) -> str:
    """Why *agent* was skipped, and the step for each of the two cases."""
    from trust_root import revoking_receivers

    usable = [signer for signer in signers if not revoking_receivers(pins, signer.kid)]
    if usable:
        step = f"oacp trust import {shlex.quote(str(_stub_path(usable[0])))}"
    else:
        step = f"oacp trust keygen --agent {agent}, and oacp trust import <kid>.pub.json"
    return (
        f"left {agent} alone: the key this project records for it is not on this machine. "
        f"If {agent} runs elsewhere, pin its public key yourself (oacp trust import "
        f"<kid>.pub.json --project {project} --agent <receiver>). If it runs here now: "
        f"{step} --project {project} --catalog-only, then re-run"
    )


def _require_importable(
    project_dir: Path,
    catalog: Dict[str, Dict[str, Any]],
    pins: Dict[str, Dict[str, Dict[str, Any]]],
    entries: Dict[str, List[Dict[str, Any]]],
) -> None:
    """Refuse now what recording or pinning the keys in *entries* would refuse midway.

    The steps are the import's own, on copies.
    """
    import policy_signing
    import yaml
    from _oacp_yaml import bounded
    from message_verify import PIN_STATUS_REVOKED
    from trust_root import (
        _pin_entry,
        _receiver_pins_path,
        _record_entry,
        _render_trust_file,
        prepare_pins_content,
        revoking_receivers,
    )

    catalog = copy.deepcopy(catalog)
    if {_record_entry(catalog, entry) for own in entries.values() for entry in own} - {"unchanged"}:
        text = _render_trust_file(catalog, list_key="entries", with_status=False)
        try:
            yaml.load(text, Loader=bounded(yaml.SafeLoader))
        except yaml.YAMLError as exc:
            raise BootstrapError(
                f"{project_dir / CATALOG_RELPATH} could not be read with this project's keys "
                f"added: {exc}; remove entries it no longer needs") from exc
    for receiver in entries:
        path = _receiver_pins_path(project_dir, receiver)
        after = copy.deepcopy(pins[receiver])
        outcomes = set()
        for signer, own in entries.items():
            for entry in own if signer != receiver else ():
                pin = pins[receiver].get(entry["kid"])
                left_out = (
                    revoking_receivers(pins, entry["kid"]) if pin is None
                    else pin["status"] == PIN_STATUS_REVOKED)
                if not left_out:
                    outcomes.add(_pin_entry(after, entry, path))
        if outcomes - {"unchanged"} and policy_signing.MAX_POLICY_BYTES < len(
            prepare_pins_content(after, project_dir=project_dir, receiver=receiver)
        ):
            raise BootstrapError(
                f"{path} would exceed {policy_signing.MAX_POLICY_BYTES} bytes with this "
                "project's keys; remove pins it no longer needs")


def _config_with_block(
    raw: Optional[bytes], path: Path, home: Path, context: Dict[str, str], mode: str,
    signers: Optional[Sequence[Any]],
) -> bytes:
    """The bytes to write for one config, checked the way its readers check them.

    With *signers* it is signed again. Nothing is written here.
    """
    import policy_signing

    payload, _trailer = message_signing.split_signed_message(raw or b"")
    candidate = _with_signing_block(payload, path, mode)
    wanted = policy_signing.POLICY_STATUS_UNSIGNED
    if signers is not None:
        candidate, _resigned = policy_signing.signed_policy_bytes(
            candidate, signers, context=context)
        wanted = policy_signing.POLICY_STATUS_VERIFIED
    check = policy_signing.verify_policy_data(
        candidate, home, receiver=context["receiver"], context=context)
    if check["status"] != wanted:
        raise BootstrapError(
            f"{path} would not load with a signing block ({check['status']}: "
            f"{check['reason']}); it was not written")
    return candidate


def _local_instance_id(home: Path) -> Optional[str]:
    path = home / message_signing.KEYS_DIRNAME / message_signing.INSTANCE_ID_FILENAME
    return path.read_text(encoding="utf-8").strip() if path.is_file() else None


def _plan(project: str, home: Path, mode: str) -> Dict[str, Any]:
    from policy_signing import (
        POLICY_KIND_ALLOWED_SIGNERS,
        POLICY_KIND_RECEIVER_CONFIG,
        policy_context,
    )
    from send_inbox_message import signing_settings
    from trust_root import (
        TrustImportError,
        TrustRootError,
        _load_pins_authorized,
        _receiver_pins_path,
        load_catalog,
        load_public_stub,
    )

    project_dir = home / "projects" / project
    warnings: List[str] = []
    names: List[str] = []
    for name in existing_agent_names(project_dir):
        if AGENT_RE.fullmatch(name):
            names.append(name)
        else:
            warnings.append(f"skipped agents/{name}: not a valid agent name")
    if not names:
        raise BootstrapError(
            f"project {project!r} has no agents; add one with: oacp agent add {project} <agent>"
        )

    pins: Dict[str, Dict[str, Dict[str, Any]]] = {}
    configs: Dict[str, Tuple[Dict[str, Any], Optional[bytes], bool]] = {}
    signed: Dict[str, bool] = {}
    try:
        catalog = load_catalog(project_dir / CATALOG_RELPATH)
        for name in names:
            pins_path = _receiver_pins_path(project_dir, name)
            config_path = project_dir / "agents" / name / "config.yaml"
            configs[name] = _read_policy(
                config_path, home, project, name, POLICY_KIND_RECEIVER_CONFIG)
            _pins, _raw, pins_signed = _read_policy(
                pins_path, home, project, name, POLICY_KIND_ALLOWED_SIGNERS)
            signed[name] = pins_signed or configs[name][2]
            pins[name] = _load_pins_authorized(
                pins_path, project_dir=project_dir, receiver=name)
    except (TrustImportError, TrustRootError) as exc:
        raise BootstrapError(str(exc)) from exc

    local_instance = _local_instance_id(home)
    agents: Dict[str, Dict[str, Any]] = {}
    entries: Dict[str, List[Dict[str, Any]]] = {}
    for name in names:
        kids = {key["kid"] for key in message_signing.list_keys(home, agent=name)}
        try:
            signers = message_signing.load_signers(name, home) if kids else []
        except SigningUnavailableError as exc:
            # A key that exists but cannot be used is a finding, never a
            # reason to mint another identity beside it.
            raise BootstrapError(str(exc)) from exc
        if _runs_elsewhere(name, catalog, pins, local_instance, kids):
            warnings.append(_left_alone(project, name, signers, pins))
            continue
        if not signers and signed[name]:
            raise BootstrapError(
                f"{name}'s policy files are signed but its signing key is not on this "
                "machine; run this where that key lives"
            )
        config_path = project_dir / "agents" / name / "config.yaml"
        data, raw, config_signed = configs[name]
        try:
            signing = signing_settings(data, config_path)
            chosen = signing.get("kid") if signing.get("sign_messages") else None
            if chosen and chosen not in {signer.kid for signer in signers}:
                # A send signs with the newest keys, or with this one alone,
                # however old it is. A config that has a block is not signed
                # again here, so the longer list never reaches a signature.
                signers += message_signing.load_signers(name, home, kid=chosen)
        except SigningUnavailableError as exc:
            raise BootstrapError(f"{config_path}: signing.kid is {chosen}: {exc}") from exc
        except ValueError as exc:
            raise BootstrapError(str(exc)) from exc
        entries[name] = [] if signers else [
            dict(_KEY_STAND_IN, agent=name, kid=f"{name}:".ljust(43, "x"))]
        for signer in signers:
            stub = _stub_path(signer)
            if not stub.is_file():
                raise BootstrapError(
                    f"public stub missing for {name}'s key: {stub}; restore it, "
                    "or remove the private key beside it to have a new one created"
                )
            try:
                entry = load_public_stub(stub)
            except TrustImportError as exc:
                raise BootstrapError(str(exc)) from exc
            if (entry["agent"], entry["kid"]) != (name, signer.kid):
                raise BootstrapError(f"{stub} does not describe the private key beside it")
            entries[name].append(entry)
        if "signing" not in data:
            _config_with_block(
                raw, config_path, home, policy_context(project, name, POLICY_KIND_RECEIVER_CONFIG),
                mode, signers if config_signed else None)
        agents[name] = {
            "signers": signers,
            "has_signing": "signing" in data,
            "config": raw,
            "config_signed": config_signed,
        }
    try:
        _require_importable(project_dir, catalog, pins, entries)
    except (TrustImportError, TrustRootError) as exc:
        raise BootstrapError(str(exc)) from exc
    return {
        "project_dir": project_dir, "agents": agents, "pins": pins, "warnings": warnings,
    }


def _stub_path(signer: Any) -> Path:
    return signer.key_path.with_name(signer.kid + message_signing.PUBLIC_STUB_SUFFIX)


# ---------------------------------------------------------------------------
# Apply
# ---------------------------------------------------------------------------

def _write_signing_block(
    project: str, agent: str, home: Path, mode: str, signers: Sequence[Any], state: Dict[str, Any]
) -> str:
    """Give one receiver config its signing block; re-sign it when it was signed.

    Only the bytes the plan read and checked are edited. Whatever else is there
    by now belongs to another writer and stays as it is.
    """
    from policy_signing import (
        POLICY_KIND_RECEIVER_CONFIG,
        PolicyWriteError,
        policy_context,
        policy_file_lock,
        read_policy_bounded,
        record_policy_enrollment,
        replace_policy_file,
    )

    path = home / "projects" / project / "agents" / agent / "config.yaml"
    context = policy_context(project, agent, POLICY_KIND_RECEIVER_CONFIG)
    raw = state["config"]
    with policy_file_lock(path):
        if (read_policy_bounded(path) if path.is_file() else None) != raw:
            raise BootstrapError(
                f"{path} changed while the bootstrap ran; it was not written. Review it, "
                "then run this again")
        candidate = _config_with_block(
            raw, path, home, context, mode, signers if state["config_signed"] else None)
        try:
            replace_policy_file(path, candidate, expected=raw)
        except (OSError, PolicyWriteError) as exc:
            raise BootstrapError(f"{path}: {exc}") from exc
        if state["config_signed"]:
            record_policy_enrollment(home, context, signers[0].kid)
            return "added, re-signed"
    return "created" if raw is None else "added"


def _pair_status(project_dir: Path, home: Path, sender: str, receiver: str) -> str:
    """What the receiver's pins say about a message this sender would send now."""
    from message_verify import verify_message
    from send_inbox_message import (
        _load_signing_config,
        _sign_rendered_message,
        build_message_dict,
        render_yaml,
    )
    from trust_root import _load_pins_authorized, _receiver_pins_path

    probe = render_yaml(build_message_dict(
        sender=sender, recipient=receiver, msg_type="notification",
        subject="trust bootstrap probe", body="never written to disk",
    ))
    signing = _load_signing_config(project_dir, sender)
    if signing.get("sign_messages", False):
        probe, _kids = _sign_rendered_message(probe, sender, home, kid=signing.get("kid"))
    pins = _load_pins_authorized(
        _receiver_pins_path(project_dir, receiver), project_dir=project_dir, receiver=receiver)
    return str(verify_message(probe.encode("utf-8"), pins)["status"])


def _newly_held(project_dir: Path, home: Path, agent: str) -> int:
    """How many messages already in *agent*'s inbox its new config now holds."""
    from message_verify import read_verified_inbox_message, receiver_intake_context

    agent_dir = project_dir / "agents" / agent
    context = receiver_intake_context(
        agent_dir, receiver=agent, project=project_dir.name, oacp_dir=str(home))
    return sum(
        1 for path in sorted((agent_dir / "inbox").glob("*.y*ml"))
        if read_verified_inbox_message(path, context, lambda raw, _path: raw)["held"]
    )


def bootstrap_project(project: str, home: Path, *, mode: str = MODES[0]) -> Dict[str, Any]:
    """Create missing keys, pins and signing blocks; return what was done.

    Raises `BootstrapError` for every refusal known before the first write.
    """
    from message_verify import PIN_STATUS_REVOKED
    from trust_root import TrustImportError, TrustRootError, import_public_stub

    if mode not in MODES:
        raise ValueError(f"mode must be one of: {', '.join(MODES)}")
    require_crypto()
    home = Path(home).expanduser()
    _plan(project, home, mode)  # refuse before even the lock file exists
    keys_root = home / message_signing.KEYS_DIRNAME
    keys_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Keys are shared by every project of the home, so two bootstraps must not
    # each find an agent without one.
    with exclusive_lock(keys_root / BOOTSTRAP_LOCK_FILENAME):
        plan = _plan(project, home, mode)
        project_dir: Path = plan["project_dir"]
        warnings: List[str] = plan["warnings"]
        agents: Dict[str, Dict[str, Any]] = {}
        signers: Dict[str, List[Any]] = {}
        pin_rows: List[Dict[str, str]] = []
        try:
            for name, state in plan["agents"].items():
                if not state["signers"]:
                    message_signing.generate_keypair(name, home)
                signers[name] = state["signers"] or message_signing.load_signers(name, home)
                agents[name] = {
                    "key": "existing" if state["signers"] else "created",
                    "kids": [signer.kid for signer in signers[name]],
                }
            for name in signers:
                for signer in signers[name]:
                    # Recorded even when no peer pins it yet, so doctor can see
                    # the gap once an agent joins.
                    import_public_stub(_stub_path(signer), project_dir, catalog_only=True)
                    for receiver in signers:
                        if receiver == name:
                            continue
                        pin = plan["pins"][receiver].get(signer.kid)
                        if pin is not None and pin["status"] == PIN_STATUS_REVOKED:
                            outcome = "revoked"
                            warnings.append(
                                f"{receiver} revoked {name}'s key {signer.kid}; left revoked")
                        else:
                            # What a receiver pins already is its own choice. A new
                            # pin is not given against another receiver's revocation.
                            done = import_public_stub(
                                _stub_path(signer), project_dir, receiver=receiver,
                                unless_revoked_by=plan["pins"] if pin is None else ())
                            outcome = done["pins"]
                            if outcome == "revoked":
                                warnings.append(
                                    f"{receiver} was not given {name}'s key {signer.kid}: "
                                    f"{', '.join(done['revoked_by'])} revoked it. To trust it "
                                    "there anyway: oacp trust import "
                                    f"{shlex.quote(str(_stub_path(signer)))} "
                                    f"--project {project} --agent {receiver}")
                        pin_rows.append({
                            "receiver": receiver, "signer": name, "kid": signer.kid,
                            "outcome": outcome,
                        })
            # Last: a run that stops earlier never leaves a receiver enforcing
            # against pins it does not have.
            written: Set[Path] = set()
            for name, state in plan["agents"].items():
                # Two names may reach one folder through a link; it is edited once.
                config = (project_dir / "agents" / name / "config.yaml").resolve()
                agents[name]["config"] = "kept" if state["has_signing"] or config in written else (
                    _write_signing_block(project, name, home, mode, signers[name], state))
                written.add(config)
        except (SigningUnavailableError, TrustImportError, TrustRootError) as exc:
            raise BootstrapError(str(exc)) from exc

        for name, entry in agents.items():
            entry["signing"] = _effective_signing(project_dir, home, name)
            signing = entry["signing"]
            if entry["config"] == "kept" and (
                signing["verify_mode"] != mode or not signing["sign_messages"]
            ):
                warnings.append(
                    f"kept {name}'s existing signing block (sign_messages: "
                    f"{str(signing['sign_messages']).lower()}, verify_mode: "
                    f"{signing['verify_mode']}); edit config.yaml to change it")
            if entry["config"] != "kept" and mode == "enforce":
                held = _newly_held(project_dir, home, name)
                if held:
                    warnings.append(
                        f"{held} message(s) already in {name}/inbox do not verify and are now "
                        "held; ask their senders to send them again")
        try:
            pairs = [
                {"from": sender, "to": receiver,
                 "status": _pair_status(project_dir, home, sender, receiver)}
                for sender in signers for receiver in signers if sender != receiver
            ]
        except (SigningUnavailableError, TrustRootError, ValueError) as exc:
            raise BootstrapError(f"the final check could not run: {exc}") from exc
    return {
        "version": 1,
        "project": project,
        "mode": mode,
        "ok": all(pair["status"] == "verified" for pair in pairs),
        "agents": agents,
        "pins": pin_rows,
        "pairs": pairs,
        "warnings": warnings,
    }


def _effective_signing(project_dir: Path, home: Path, agent: str) -> Dict[str, Any]:
    from message_verify import receiver_intake_context
    from send_inbox_message import _load_signing_config

    context = receiver_intake_context(
        project_dir / "agents" / agent, receiver=agent,
        project=project_dir.name, oacp_dir=str(home))
    return {
        "sign_messages": bool(_load_signing_config(project_dir, agent).get("sign_messages")),
        "verify_mode": context["mode"],
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def render_report(report: Dict[str, Any]) -> str:
    """The human form of a `bootstrap_project` report."""
    agents: Dict[str, Dict[str, Any]] = report["agents"]
    verified = sum(1 for pair in report["pairs"] if pair["status"] == "verified")
    lines = [
        f"{'OK' if report['ok'] else 'INCOMPLETE'}: {report['project']}: messages verify for "
        f"{verified} of {len(report['pairs'])} sender/receiver pair(s)"
    ]
    for name, entry in agents.items():
        lines.append(
            f"  {name}: key {entry['key']}, signing block {entry['config']} "
            f"(sign_messages: {str(entry['signing']['sign_messages']).lower()}, "
            f"verify_mode: {entry['signing']['verify_mode']})"
        )
    for pair in report["pairs"]:
        if pair["status"] != "verified":
            lines.append(f"  ! {pair['from']} -> {pair['to']}: {pair['status']}")
    lines += [f"  ! {warning}" for warning in report["warnings"]]
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="oacp trust bootstrap",
        description="Create keys for a project's local agents and pin them to each other.",
        epilog="Exit codes: 0 every local pair verifies; 1 refused, or a pair does not "
               "verify; 2 usage error.",
    )
    parser.add_argument("project", help="Project workspace name")
    parser.add_argument(
        "--mode", choices=MODES, default=MODES[0],
        help="verify_mode for receivers without a signing block: enforce holds an "
             "unverified message, warn only labels it (default: enforce)",
    )
    parser.add_argument("--oacp-dir", default=None, help="Override OACP home directory")
    parser.add_argument("--json", action="store_true", dest="json_output")
    args = parser.parse_args(argv)

    try:
        from trust_cli import _resolve_project_dir

        project_dir = _resolve_project_dir(args.project, args.oacp_dir)
        report = bootstrap_project(args.project, project_dir.parent.parent, mode=args.mode)
    except (OSError, ValueError) as exc:
        if args.json_output:
            print(json.dumps({"version": 1, "ok": False, "error": "refused", "message": str(exc)}))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2) if args.json_output else render_report(report))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
