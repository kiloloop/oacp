#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""message_verify.py — OACP receiver verify-before-parse.

Implements the receiver half of the message-signing design
("raw-prefix detached-JWS auth trailer v1"):

- **Verify before parse**: the auth trailer is extracted from the raw bytes
  with the strict last-physical-line rule, the bounded auth container and
  protected headers are structurally validated, and EdDSA verification runs
  over the exact raw prefix bytes — all before the payload YAML is parsed.
  Only a cryptographically verified prefix is then parsed for the
  ``from:`` identity cross-check.
- **Receiver-local pins only**: keys resolve via ``kid`` against the
  receiver's own ``allowed_signers.yaml`` pins. No network at verify time,
  ever. The pin-file reader here is the canonical trust-file reader
  (format v1, with reserved ``domain``/``instance`` columns from day one —
  see ``docs/protocol/message_signing.md``) and stays
  the single swap point behind `load_allowed_signers`. Catalog management,
  import, and drift detection live in ``trust_root.py`` and never run at
  verify time.
- **Three verify modes** (``signing.verify_mode`` in the receiver config).
  ``off`` skips verification. ``warn`` records identity and grants no
  authority: every outcome — unsigned / signed-unknown-kid /
  signed-verified / signed-INVALID — produces an annotation and a
  ``message_auth`` audit block, never a rejection. ``enforce`` makes
  rejection mechanism: at intake (`intake_verify`, invoked by the autonomy
  gate before any evaluation), only ``signed-verified`` proceeds — any
  other outcome quarantines an evidence copy and refuses to process the
  message, honoring the non-zero exit contract (exit 3).
- **No-clobber quarantine**: rejected and byte-tampered artifacts write an
  evidence copy aside into ``dead_letter/`` with exclusive-create
  semantics. The original message file is never touched, moved, or
  overwritten.

The ``message_auth`` block mirrors the schema-v2 ``human_outcome`` pattern:
a recorder (`attach_message_auth`) writes it into an existing autonomy audit
record under a lock, refusing silent overwrites. Audit schema stays v2 — the
block is additive.

Verification requires the optional ``cryptography`` dependency
(``pip install 'oacp-cli[crypto]'``); without it, signed messages annotate
as ``unsupported`` and processing continues (warn mode).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

_scripts_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(_scripts_dir))

from _oacp_constants import locked_audit, utc_now_iso  # noqa: E402
from message_signing import (  # noqa: E402
    CRYPTO_AVAILABLE,
    JWS_ALG,
    SIG_SCHEME,
    AuthFormatError,
    b64url_decode,
    decode_auth_value,
    jwk_thumbprint,
    signing_input,
    split_signed_message,
    validate_kid,
    validate_protected_header,
    validate_public_ed25519_jwk,
)

if CRYPTO_AVAILABLE:  # pragma: no cover - trivial import guard
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519

# Pinned message_auth status enum (v0.4.0 warn subset; replayed/id_collision
# join with the future receipt ledger).
STATUS_UNSIGNED = "unsigned"
STATUS_VERIFIED = "verified"
STATUS_INVALID = "invalid"
STATUS_UNTRUSTED = "untrusted"
STATUS_REVOKED = "revoked"
STATUS_UNSUPPORTED = "unsupported"

# Ruled warn-mode annotations per status.
ANNOTATIONS = {
    STATUS_UNSIGNED: "unsigned",
    STATUS_VERIFIED: "signed-verified",
    STATUS_UNTRUSTED: "signed-unknown-kid",
    STATUS_INVALID: "signed-INVALID",
    STATUS_REVOKED: "signed-REVOKED",
    STATUS_UNSUPPORTED: "signed-unverifiable (crypto unavailable)",
}

VERIFY_MODES = ("off", "warn", "enforce")
TRUST_FILE_VERSION = 1
PIN_STATUS_ACTIVE = "active"
PIN_STATUS_REVOKED = "revoked"
DEAD_LETTER_DIRNAME = "dead_letter"
ALLOWED_SIGNERS_RELPATH = Path("trust") / "allowed_signers.yaml"

MAX_MESSAGE_BYTES = 1024 * 1024  # bounded read before any processing

# Tri-state trailer framing: a present-but-malformed
# final auth trailer is a byte-tamper signal, distinct from a message that
# never carried authentication.
TRAILER_ABSENT = "absent"
TRAILER_OK = "ok"
TRAILER_MALFORMED = "malformed"


class TrustRootError(ValueError):
    """Raised when the receiver pin file exists but cannot be used."""


def read_message_bounded(path: Union[str, Path]) -> bytes:
    """Read at most MAX_MESSAGE_BYTES + 1 bytes from an untrusted message file.

    The cap is enforced at the file handle — an oversized inbox artifact is
    never fully allocated before being labeled invalid. The +1 byte lets
    verify_message distinguish exactly-at-cap from over-cap.

    A named pipe or a device in the folder is an OSError. Without
    ``O_NONBLOCK`` the open itself would wait for the pipe's other end.
    """
    # Windows has no O_NONBLOCK (nor FIFOs in the filesystem) and opens in text
    # mode without O_BINARY, which would change the bytes under verification.
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"not a regular file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read(MAX_MESSAGE_BYTES + 1)
    finally:
        os.close(fd)


def read_status_bounded(path: Path) -> str:
    """The text of an agent's ``status.yaml``; a ValueError when it is over the cap.

    Its reader is somebody else than its writer, as with a message, and parsing
    takes the longer the more there is of it, comments included.
    """
    raw = read_message_bounded(path)
    if len(raw) > MAX_MESSAGE_BYTES:
        raise ValueError(f"larger than {MAX_MESSAGE_BYTES} bytes")
    return raw.decode("utf-8")


def classify_auth_trailer(raw: bytes) -> Tuple[str, bytes, Optional[str]]:
    """Classify the message tail: (state, prefix_bytes, auth_value).

    ``ok`` — strict last-physical-line trailer; prefix is the signed bytes.
    ``malformed`` — the file ends in an auth-like column-0 line that fails
    exact framing (missing final LF, trailing whitespace, CRLF, oversized
    value, trailing blank lines): a byte-different signed artifact, never
    reported as unsigned.
    ``absent`` — no trailer and nothing auth-like at the end of the file.
    """
    prefix, value = split_signed_message(raw)
    if value is not None:
        return TRAILER_OK, prefix, value
    lines = raw.split(b"\n")
    while lines and lines[-1].strip(b" \t\r") == b"":
        lines.pop()
    if lines and lines[-1].startswith(b"auth:"):
        return TRAILER_MALFORMED, raw, None
    return TRAILER_ABSENT, raw, None


# ---------------------------------------------------------------------------
# Receiver config knob + pin-file reader (swappable)
# ---------------------------------------------------------------------------

def verify_mode_from_config(loaded: Any) -> str:
    """Resolve `signing.verify_mode` from an already-parsed receiver config.

    Snapshot-friendly form of `load_verify_mode`: callers that hold a
    verified config snapshot resolve the mode from THAT object instead of
    re-reading the file (the bytes verified must be the bytes that choose
    the mode). ``off``, ``warn``, and ``enforce`` are all real modes and
    are returned unmodified; any other value degrades to ``off``.
    """
    if not isinstance(loaded, dict):
        return "off"
    signing = loaded.get("signing")
    if not isinstance(signing, dict):
        return "off"
    mode = str(signing.get("verify_mode", "off")).strip().lower()
    if mode in VERIFY_MODES:
        return mode
    return "off"


def load_verify_mode(config_path: Path) -> str:
    """Read `signing.verify_mode` from a receiver config; default ``off``.

    Receivers without the knob (or without the file) behave exactly as
    today.
    """
    config_path = Path(config_path)
    if not config_path.is_file():
        return "off"
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except Exception:
        return "off"
    return verify_mode_from_config(loaded)


def load_allowed_signers(pins_path: Path) -> Dict[str, Dict[str, Any]]:
    """Load receiver-local pins as a ``kid -> entry`` map.

    Canonical trust-file reader (format v1 — keep this function the
    single swap point):

    ```yaml
    version: 1
    signers:
      - agent: iris
        domain: <trust-domain uuid>      # reserved, unused in v0.4.0
        instance: <instance uuid>        # reserved, unused in v0.4.0
        kid: <RFC 7638 thumbprint>
        jwk: {kty: OKP, crv: Ed25519, x: <base64url>}
        status: active                   # active | revoked
    ```

    This reader is the verify boundary, so it enforces the locked profile
    itself (doctor's drift check is advisory, never the enforcement):
    ``kid`` must be exactly the RFC 7638 thumbprint of the entry's strict
    public-only Ed25519 ``jwk`` (exactly kty/crv/x, 32-byte x). Any
    private component makes the whole file unusable. The reserved
    ``domain``/``instance`` columns are shape-checked (string or null) but
    carry no semantics in v0.4.0. A missing file returns no pins. A
    present-but-unreadable file raises `TrustRootError` — warn-mode
    callers record the reason and continue.
    """
    pins_path = Path(pins_path)
    if not pins_path.is_file():
        return {}
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(pins_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise TrustRootError(f"cannot read pin file {pins_path}: {exc}") from exc
    return parse_allowed_signers(loaded, pins_path)


def parse_allowed_signers(
    loaded: Any, pins_path: Path
) -> Dict[str, Dict[str, Any]]:
    """Validate an already-parsed pins document; see `load_allowed_signers`.

    Snapshot-friendly form: callers holding a policy-verified snapshot of
    the trust file validate THAT object instead of re-reading the path
    (*pins_path* is used only for error messages). The ``auth`` trailer
    key, when present, is ignored — it is authorization metadata handled
    by the policy-signature check, not pin content.
    """
    if not isinstance(loaded, dict):
        raise TrustRootError(f"pin file {pins_path} must be a YAML mapping")
    version = loaded.get("version")
    if version not in (TRUST_FILE_VERSION, str(TRUST_FILE_VERSION)):
        raise TrustRootError(
            f"pin file {pins_path} has unsupported version {version!r}"
        )
    signers = loaded.get("signers")
    if signers is None:
        return {}
    if not isinstance(signers, list):
        raise TrustRootError(f"pin file {pins_path}: signers must be a list")

    pins: Dict[str, Dict[str, Any]] = {}
    for index, entry in enumerate(signers):
        if not isinstance(entry, dict):
            raise TrustRootError(f"pin file {pins_path}: signers[{index}] must be a mapping")
        kid = entry.get("kid")
        agent = entry.get("agent")
        jwk = entry.get("jwk")
        status = str(entry.get("status", PIN_STATUS_ACTIVE)).strip().lower()
        if not isinstance(kid, str) or not kid:
            raise TrustRootError(f"pin file {pins_path}: signers[{index}] missing kid")
        try:
            validate_kid(kid)
        except AuthFormatError as exc:
            raise TrustRootError(
                f"pin file {pins_path}: signers[{index}]: {exc}"
            ) from exc
        if not isinstance(agent, str) or not agent:
            raise TrustRootError(f"pin file {pins_path}: signers[{index}] missing agent")
        if status not in (PIN_STATUS_ACTIVE, PIN_STATUS_REVOKED):
            raise TrustRootError(
                f"pin file {pins_path}: signers[{index}] has unknown status {status!r}"
            )
        # Active pins must carry usable key material; a revoked pin may
        # drop its jwk entirely, but if one is still present it must
        # satisfy the same locked profile so a later manual reactivation
        # cannot smuggle in bad material.
        if jwk is not None or status == PIN_STATUS_ACTIVE:
            try:
                jwk = validate_public_ed25519_jwk(jwk)
            except AuthFormatError as exc:
                raise TrustRootError(
                    f"pin file {pins_path}: signers[{index}]: {exc}"
                ) from exc
            if jwk_thumbprint(jwk) != kid:
                raise TrustRootError(
                    f"pin file {pins_path}: signers[{index}]: kid is not the "
                    "RFC 7638 thumbprint of its jwk"
                )
        if kid in pins:
            raise TrustRootError(f"pin file {pins_path}: duplicate kid {kid!r}")
        for column in ("domain", "instance"):
            value = entry.get(column)
            if value is not None and (
                not isinstance(value, str) or not value.strip()
            ):
                raise TrustRootError(
                    f"pin file {pins_path}: signers[{index}]: reserved column "
                    f"{column!r} must be a non-empty string or null"
                )
        pins[kid] = {
            "agent": agent,
            "domain": entry.get("domain"),
            "instance": entry.get("instance"),
            "jwk": jwk,
            "status": status,
        }
    return pins


# ---------------------------------------------------------------------------
# Verify-before-parse
# ---------------------------------------------------------------------------

def _parse_prefix_from(prefix: bytes) -> Optional[str]:
    """Parse the verified prefix and return its `from` value.

    Called only after cryptographic verification succeeded — the parsed
    bytes are exactly the bytes that were verified.
    """
    try:
        from validate_message import _load_message

        data = _load_message(prefix.decode("utf-8"))
    except Exception:
        return None
    value = data.get("from")
    return str(value).strip() if isinstance(value, str) else None


def _agent_name_from_urn(agent_urn_value: str) -> str:
    return agent_urn_value.rsplit(":", 1)[-1]


def verify_message(
    raw: bytes,
    pins: Dict[str, Dict[str, Any]],
    *,
    trust_source: Optional[str] = None,
    trust_error: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify raw message bytes against receiver-local pins (warn mode).

    Returns the ``message_auth`` block. Never raises for message-shaped
    problems and never rejects — the caller annotates and continues.
    """
    result: Dict[str, Any] = {
        "status": STATUS_UNSIGNED,
        "alg": None,
        "scheme": None,
        "claimed_sender": None,
        "verified_signer": None,
        "verified_instance": None,
        "kid": None,
        "payload_sha256": None,
        "trust_source": trust_source,
        "signatures_checked": [],
        "reason": trust_error,
        "verified_at_utc": utc_now_iso(),
    }
    if len(raw) > MAX_MESSAGE_BYTES:
        result["status"] = STATUS_INVALID
        result["reason"] = "message exceeds size bound"
        return result

    state, prefix, auth_value = classify_auth_trailer(raw)
    # For absent/malformed trailers the digest covers the whole raw artifact
    # (there is no defined signed prefix) — still forensically useful.
    result["payload_sha256"] = hashlib.sha256(prefix).hexdigest()
    if state == TRAILER_ABSENT:
        return result
    if state == TRAILER_MALFORMED:
        # A byte-tampered trailer must never be indistinguishable from a
        # never-signed message — and stays eligible for
        # evidence quarantine.
        result["status"] = STATUS_INVALID
        result["reason"] = (
            "auth framing: final line is auth-like but violates exact "
            'framing (auth: "<base64url>" + exactly one LF, bounded size)'
        )
        return result

    result["alg"] = JWS_ALG
    result["scheme"] = SIG_SCHEME
    try:
        entries = decode_auth_value(auth_value)
        headers = [validate_protected_header(e["protected"]) for e in entries]
    except AuthFormatError as exc:
        result["status"] = STATUS_INVALID
        result["reason"] = f"auth framing: {exc}"
        return result

    if not CRYPTO_AVAILABLE:
        result["status"] = STATUS_UNSUPPORTED
        result["reason"] = (
            "cryptography unavailable — install 'oacp-cli[crypto]' to verify"
        )
        result["signatures_checked"] = [
            {"kid": h["kid"], "agent": h["oacp"]["agent"], "outcome": "unchecked"}
            for h in headers
        ]
        return result

    saw_bad_signature = False
    saw_revoked = False
    # Every cryptographically verified entry is retained: OR acceptance must
    # be order-independent — a co-signature by another
    # agent must never mask the sender's own valid signature by position.
    verified: List[Tuple[Dict[str, str], Dict[str, Any]]] = []
    for entry, header in zip(entries, headers):
        kid = header["kid"]
        checked = {"kid": kid, "agent": header["oacp"]["agent"], "outcome": ""}
        result["signatures_checked"].append(checked)
        pin = pins.get(kid)
        if pin is None:
            checked["outcome"] = "unknown_kid"
            continue
        if pin["status"] == PIN_STATUS_REVOKED:
            # Revoked keys reject unseen messages regardless of any
            # self-declared date (backdating defense) — no crypto attempted.
            checked["outcome"] = "revoked"
            saw_revoked = True
            continue
        if pin["agent"] != _agent_name_from_urn(header["oacp"]["agent"]):
            checked["outcome"] = "pin_agent_mismatch"
            saw_bad_signature = True
            continue
        try:
            public_key = ed25519.Ed25519PublicKey.from_public_bytes(
                b64url_decode(pin["jwk"]["x"])
            )
            public_key.verify(
                b64url_decode(entry["signature"]),
                signing_input(entry["protected"], prefix),
            )
        except (InvalidSignature, AuthFormatError, ValueError):
            checked["outcome"] = "bad_signature"
            saw_bad_signature = True
            continue
        checked["outcome"] = "verified"
        verified.append((checked, header))

    if verified:
        # Parse the exact verified prefix ONCE; accept any verified header
        # whose agent matches the claimed sender, regardless of position.
        claimed = _parse_prefix_from(prefix)
        result["claimed_sender"] = claimed
        selected_header: Optional[Dict[str, Any]] = None
        for checked, header in verified:
            name = _agent_name_from_urn(header["oacp"]["agent"])
            if claimed is not None and name == claimed:
                if selected_header is None:
                    selected_header = header
            else:
                checked["outcome"] = "identity_mismatch"
        if selected_header is None:
            names = sorted(
                {_agent_name_from_urn(h["oacp"]["agent"]) for _, h in verified}
            )
            result["status"] = STATUS_INVALID
            result["reason"] = (
                f"signer identity mismatch: verified {', '.join(names)}, "
                f"message claims {claimed!r}"
            )
            return result
        result["status"] = STATUS_VERIFIED
        result["verified_signer"] = selected_header["oacp"]["agent"]
        result["verified_instance"] = selected_header["oacp"]["instance"]
        result["kid"] = selected_header["kid"]
        result["reason"] = None
        return result

    if saw_bad_signature:
        result["status"] = STATUS_INVALID
        result["reason"] = "signature present but failed verification"
    elif saw_revoked:
        result["status"] = STATUS_REVOKED
        result["reason"] = "all matching pins are revoked"
    else:
        result["status"] = STATUS_UNTRUSTED
        reason = "no signature matches a receiver-pinned kid"
        if trust_error:
            # With no usable pins every signed message lands here; the
            # load failure is the actual finding and must stay visible.
            reason = f"{reason} (trust root unusable: {trust_error})"
        result["reason"] = reason
    return result


def annotate(message_auth: Dict[str, Any]) -> str:
    """One-line warn annotation for logs / inbox surfaces."""
    status = message_auth.get("status", STATUS_UNSIGNED)
    label = ANNOTATIONS.get(status, status)
    parts = [f"[oacp-auth] {label}"]
    if message_auth.get("verified_signer"):
        parts.append(f"signer={message_auth['verified_signer']}")
    if message_auth.get("kid"):
        parts.append(f"kid={message_auth['kid'][:12]}…")
    if message_auth.get("reason"):
        parts.append(f"reason: {message_auth['reason']}")
    return " ".join(parts)


# ---------------------------------------------------------------------------
# No-clobber quarantine (write-aside; original never touched)
# ---------------------------------------------------------------------------

def quarantine_write_aside(
    raw: bytes, message_path: Path, dead_letter_dir: Path
) -> Path:
    """Write an evidence copy of *raw* into the dead-letter directory.

    Exclusive-create with a digest+timestamp+counter name — an existing
    quarantine file is never overwritten, and the original message file is
    never moved or modified (warn mode continues processing it).
    """
    dead_letter_dir = Path(dead_letter_dir)
    dead_letter_dir.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(raw).hexdigest()[:8]
    stamp = utc_now_iso().replace(":", "").replace("-", "")
    base = f"{Path(message_path).name}.{digest}.{stamp}"
    for counter in range(1000):
        suffix = "" if counter == 0 else f".{counter}"
        candidate = dead_letter_dir / f"{base}{suffix}"
        try:
            # O_BINARY (Windows only): evidence keeps its exact bytes, LF too.
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(str(candidate), flags, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
        return candidate
    raise OSError(f"could not allocate a unique quarantine name for {base}")


# ---------------------------------------------------------------------------
# message_auth audit recording (mirrors the schema-v2 outcome-block pattern)
# ---------------------------------------------------------------------------

def attach_message_auth(
    audit_path: Path,
    message_auth: Dict[str, Any],
    *,
    replace: bool = False,
    message_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Record a message_auth block into an existing autonomy audit record.

    Additive to schema v2 (like ``human_outcome``): locked read-modify-write,
    atomic replace, refuses to overwrite a recorded block unless *replace*.
    With *message_sha256* (the digest of the message bytes that produced
    the block) the write is refused unless it equals the record's own
    ``message_sha256``: the stamp binds to the snapshot the record admitted,
    never to another message's bytes. A record without a digest (pre-v2
    shapes) carries no binding to check.
    Warn mode: the block records identity and grants no authority — gates
    consume it as telemetry only.

    Concurrency: serialization uses the ONE
    shared stable audit lock (`_oacp_constants.locked_audit`) that every
    audit read-modify-write path holds — including the human-outcome
    recorder — so concurrent writers cannot drop each other's blocks.
    Locking the audit file itself is unsound because os.replace swaps the
    inode under waiters. The audit content is read only after the lock is
    held. The small ``.lock`` sibling persists; it carries no data.
    """
    import yaml  # type: ignore

    audit_path = Path(audit_path)
    with locked_audit(audit_path):
        audit = yaml.safe_load(audit_path.read_text(encoding="utf-8"))
        if not isinstance(audit, dict):
            raise ValueError(f"{audit_path} is not a YAML mapping")
        result = audit.get("result")
        if not isinstance(result, dict):
            raise ValueError("audit.result must be a mapping")
        recorded = audit.get("message_sha256")
        if message_sha256 is not None and recorded and str(recorded) != message_sha256:
            raise ValueError(
                "message bytes do not match the audit record's accepted snapshot "
                "(message_sha256)"
            )
        existing = result.get("message_auth")
        if not replace and isinstance(existing, dict) and existing.get("status"):
            raise ValueError(
                "audit already has a recorded message_auth block; use replace"
            )
        updated = copy.deepcopy(audit)
        updated["result"]["message_auth"] = copy.deepcopy(message_auth)

        content = yaml.safe_dump(updated, sort_keys=False, allow_unicode=True)
        mode = audit_path.stat().st_mode
        temp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(audit_path.parent),
                prefix=f".{audit_path.name}.",
                suffix=".ma.tmp",
                delete=False,
            ) as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
                temp_path = Path(handle.name)
            os.chmod(temp_path, mode)
            os.replace(temp_path, audit_path)
            temp_path = None
        finally:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()
        return updated


# ---------------------------------------------------------------------------
# Intake verification (the enforce-mode caller)
# ---------------------------------------------------------------------------

def _load_pins_policy_checked(
    pins_path: Path,
    *,
    receiver: Optional[str] = None,
    oacp_dir: Optional[str] = None,
) -> Tuple[Dict[str, Dict[str, Any]], Optional[str], Optional[Dict[str, Any]]]:
    """Load receiver pins, first verifying the trust file's own signature.

    Returns ``(pins, trust_error, trust_policy_auth)``. A trust file whose
    policy signature is INVALID is unusable exactly like an unreadable one
    (`TrustRootError` shape): no pins load, the reason is recorded, and
    under enforce every inbound message consequently rejects — tampering
    with the trust root fails closed instead of widening trust.
    """
    pins: Dict[str, Dict[str, Any]] = {}
    trust_error: Optional[str] = None
    trust_policy_auth: Optional[Dict[str, Any]] = None
    try:
        if pins_path.is_file():
            from _oacp_env import resolve_oacp_home

            import policy_signing

            home = (
                resolve_oacp_home(oacp_dir) if oacp_dir else resolve_oacp_home()
            )
            # One snapshot: the bytes whose policy signature is checked are
            # the bytes the pins are parsed from — the trust file cannot be
            # swapped between its authorization check and its use.
            try:
                loaded, trust_policy_auth, _raw = (
                    policy_signing.load_authorized_policy(
                        pins_path,
                        home,
                        receiver=receiver or "",
                        kind=policy_signing.POLICY_KIND_ALLOWED_SIGNERS,
                        on_invalid="return",
                    )
                )
            except policy_signing.PolicyAuthError as exc:
                raise TrustRootError(str(exc)) from exc
            if trust_policy_auth["status"] == policy_signing.POLICY_STATUS_INVALID:
                raise TrustRootError(
                    "trust root signature invalid: "
                    f"{trust_policy_auth['reason']}"
                )
            pins = parse_allowed_signers(loaded, pins_path)
    except (TrustRootError, OSError) as exc:
        trust_error = str(exc)
    return pins, trust_error, trust_policy_auth


def intake_verify(
    message_path: Path,
    config_path: Path,
    *,
    receiver: Optional[str] = None,
    oacp_dir: Optional[str] = None,
    message_raw: Optional[bytes] = None,
    verify_mode: Optional[str] = None,
) -> Dict[str, Any]:
    """Mechanized receive-path verification — rejection as mechanism.

    Called by the autonomy gate before any evaluation, so that a receiver's
    ``signing.verify_mode`` acts at intake rather than depending on
    per-receiver diligence:

    - ``off`` — no verification; action ``proceed`` with no message_auth.
    - ``warn`` — verify and annotate; action ``proceed`` (identity
      recorded, no authority granted).
    - ``enforce`` — only ``signed-verified`` proceeds. Any other outcome
      (unsigned, INVALID, unknown-kid, revoked, unsupported-crypto)
      quarantines a mode-600 evidence copy into the receiver's
      ``dead_letter/`` and returns action ``reject``: the message must not
      be processed, and callers honor the non-zero exit contract (exit 3).

    The pins load runs through the policy-signature check
    (`_load_pins_policy_checked`), so a tampered trust root fails closed.

    Snapshot discipline: callers that go on to PROCESS the message must
    pass ``message_raw`` (the exact bytes they will parse) and
    ``verify_mode`` (resolved from their verified config snapshot) — the
    path-based fallbacks exist for report-only callers; a processing
    caller that lets this function re-read the paths reintroduces the
    verify-then-swap window.
    """
    config_path = Path(config_path)
    mode = verify_mode if verify_mode is not None else load_verify_mode(config_path)
    if mode not in VERIFY_MODES:
        mode = "off"
    result: Dict[str, Any] = {
        "mode": mode,
        "action": "proceed",
        "message_auth": None,
        "annotation": None,
        "quarantine_copy": None,
        "trust_policy_auth": None,
    }
    if mode == "off":
        return result

    receiver_dir = config_path.parent
    pins_path = receiver_dir / ALLOWED_SIGNERS_RELPATH
    raw = (
        message_raw
        if message_raw is not None
        else read_message_bounded(Path(message_path))
    )
    pins, trust_error, trust_policy_auth = _load_pins_policy_checked(
        pins_path, receiver=receiver, oacp_dir=oacp_dir
    )
    result["trust_policy_auth"] = trust_policy_auth

    message_auth = verify_message(
        raw,
        pins,
        trust_source=str(pins_path),
        trust_error=trust_error,
    )
    result["message_auth"] = message_auth
    result["annotation"] = annotate(message_auth)

    if mode == "enforce" and message_auth["status"] != STATUS_VERIFIED:
        quarantined = quarantine_write_aside(
            raw, Path(message_path), receiver_dir / DEAD_LETTER_DIRNAME
        )
        message_auth["quarantine_copy"] = str(quarantined)
        result["quarantine_copy"] = str(quarantined)
        result["action"] = "reject"
    return result


# ---------------------------------------------------------------------------
# Shared receive-snapshot boundary (every non-gate inbox read path)
# ---------------------------------------------------------------------------

def receiver_intake_context(
    receiver_dir: Path,
    *,
    receiver: str,
    project: Optional[str] = None,
    oacp_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """Resolve one receiver's verify mode + pins for inbox read paths.

    The receiver config is an authorized policy read; a config that fails
    policy authorization cannot be allowed to choose its own (weaker)
    verify mode, so the context fails closed to ``enforce`` with the error
    recorded in ``policy_error``. The same holds for a config that is
    enrolled for signing and missing; one that never was means ``off``.
    Resolve the context once per receiver per pass and share it across that
    pass's `read_verified_inbox_message` calls.
    """
    receiver_dir = Path(receiver_dir)
    config_path = receiver_dir / "config.yaml"
    context: Dict[str, Any] = {
        "mode": "off",
        "pins": {},
        "trust_source": None,
        "trust_error": None,
        "policy_error": None,
    }
    from _oacp_env import resolve_oacp_home

    import policy_signing

    home = resolve_oacp_home(oacp_dir) if oacp_dir else resolve_oacp_home()
    try:
        if not config_path.is_file():
            policy_signing.require_absence_authorized(
                config_path,
                home,
                receiver=receiver,
                kind=policy_signing.POLICY_KIND_RECEIVER_CONFIG,
                project=project,
            )
            return context
        config, _policy_auth, _raw = policy_signing.load_authorized_policy(
            config_path,
            home,
            receiver=receiver,
            kind=policy_signing.POLICY_KIND_RECEIVER_CONFIG,
            project=project,
        )
    except policy_signing.PolicyAuthError as exc:
        context["mode"] = "enforce"
        context["policy_error"] = str(exc)
        context["trust_error"] = str(exc)
        return context
    context["mode"] = verify_mode_from_config(config)
    if context["mode"] == "off":
        return context
    pins_path = receiver_dir / ALLOWED_SIGNERS_RELPATH
    pins, trust_error, _trust_policy_auth = _load_pins_policy_checked(
        pins_path, receiver=receiver, oacp_dir=oacp_dir
    )
    context["pins"] = pins
    context["trust_source"] = str(pins_path)
    context["trust_error"] = trust_error
    return context


def read_verified_inbox_message(
    path: Path,
    context: Dict[str, Any],
    parse: Any,
    *,
    containing: bytes = b"",
) -> Dict[str, Any]:
    """THE non-gate inbox read: one bounded snapshot, verified before parsed.

    A snapshot without the bytes *containing* is neither verified nor parsed.

    *parse* is the caller's ``(raw: bytes, path: Path) -> data`` parser —
    it runs only when the context's mode allows this message to be parsed
    at all, so the verify-before-parse decision lives here, once, for
    every consumer (lister, watcher, parent lookup, diagnostics).

    Returns ``{raw, auth, held, data, error}``:

    - ``held`` — mode is ``enforce`` and the snapshot is not
      signed-verified. The message's (attacker-controlled) content MUST
      NOT be parsed or surfaced; ``data`` stays None and callers render
      from filesystem metadata only. Read paths are read-only, so a held
      result never quarantines — disposition belongs to the gate.
    - ``auth`` — the ``message_auth`` block (None when mode is ``off``).
    - ``error`` — read or parse failure (``data`` None).
    """
    result: Dict[str, Any] = {
        "raw": None,
        "auth": None,
        "held": False,
        "data": None,
        "error": None,
    }
    try:
        raw = read_message_bounded(Path(path))
    except OSError as exc:
        result["error"] = str(exc)
        return result
    result["raw"] = raw
    if containing not in raw:
        return result

    mode = context.get("mode", "off")
    if mode in ("warn", "enforce"):
        message_auth = verify_message(
            raw,
            context.get("pins") or {},
            trust_source=context.get("trust_source"),
            trust_error=context.get("trust_error"),
        )
        result["auth"] = message_auth
        if mode == "enforce" and message_auth["status"] != STATUS_VERIFIED:
            result["held"] = True
            return result

    try:
        result["data"] = parse(raw, Path(path))
    except Exception as exc:
        result["error"] = str(exc)
    return result


# ---------------------------------------------------------------------------
# CLI: manual verify (annotation entry point; enforce intake lives in
# `intake_verify`, invoked by the autonomy gate)
# ---------------------------------------------------------------------------

def _resolve_pins_path(args: argparse.Namespace) -> Optional[Path]:
    if args.pins:
        return Path(args.pins)
    if args.project and args.receiver:
        if args.oacp_dir:
            from _oacp_env import resolve_oacp_home

            home = resolve_oacp_home(args.oacp_dir)
        else:
            from _oacp_env import resolve_oacp_home

            home = resolve_oacp_home()
        return (
            home / "projects" / args.project / "agents" / args.receiver
            / ALLOWED_SIGNERS_RELPATH
        )
    return None


def _read_batch_message(path: str) -> bytes:
    """Read one regular-file snapshot without blocking on a FIFO open."""
    if not path:
        raise ValueError("empty input path")
    return read_message_bounded(path)  # as a Path it would lose a "/" at its end


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify a message file's auth trailer against receiver-local pins "
            "(warn mode: reports, never rejects)."
        )
    )
    parser.add_argument("message_file", nargs="?", help="Path to the message YAML file")
    parser.add_argument(
        "--batch", action="store_true",
        help="Read paths from stdin and stream one JSON verdict per line",
    )
    parser.add_argument("--pins", default=None, help="Path to allowed_signers.yaml")
    parser.add_argument("--project", default=None, help="Project name (with --receiver)")
    parser.add_argument("--receiver", default=None, help="Receiver agent name")
    parser.add_argument("--oacp-dir", default=None, help="Override OACP home directory")
    parser.add_argument(
        "--quarantine",
        action="store_true",
        help="Write-aside an evidence copy to dead_letter/ when INVALID",
    )
    parser.add_argument(
        "--attach-audit",
        default=None,
        help="Record the message_auth block into this autonomy audit YAML",
    )
    parser.add_argument("--json", action="store_true", dest="json_output")
    args = parser.parse_args()

    if args.batch:
        if args.message_file or args.quarantine or args.attach_audit:
            parser.error("--batch cannot combine with a message file, --quarantine, or --attach-audit")
    elif not args.message_file:
        parser.error("a message file is required without --batch")

    if not args.batch:
        message_path = Path(args.message_file)
        if not message_path.is_file():
            print(f"ERROR: message file does not exist: {message_path}", file=sys.stderr)
            return 2
        raw = read_message_bounded(message_path)

    pins_path = _resolve_pins_path(args)
    pins: Dict[str, Dict[str, Any]] = {}
    trust_error: Optional[str] = None
    if pins_path is not None:
        pins, trust_error, _trust_policy_auth = _load_pins_policy_checked(
            pins_path, receiver=args.receiver, oacp_dir=args.oacp_dir
        )

    if args.batch:
        try:
            for line in sys.stdin:
                # Preserve spaces in paths; remove only the input record ending.
                path = line.removesuffix("\n").removesuffix("\r")
                try:
                    raw = _read_batch_message(path)
                except (OSError, ValueError) as exc:
                    verdict = verify_message(
                        b"", pins, trust_source=str(pins_path) if pins_path else None,
                        trust_error=trust_error,
                    )
                    verdict.update(status=STATUS_INVALID, payload_sha256=None,
                                   reason=f"cannot read message: {exc}", read_error=True)
                else:
                    verdict = verify_message(
                        raw, pins, trust_source=str(pins_path) if pins_path else None,
                        trust_error=trust_error,
                    )
                print(json.dumps(dict(verdict, path=path)), flush=True)
        except (OSError, UnicodeError) as exc:
            print(f"ERROR: batch stream failed: {exc}", file=sys.stderr)
            if isinstance(exc, BrokenPipeError):
                # Prevent a second broken-pipe flush during interpreter shutdown.
                with open(os.devnull, "w") as sink:
                    os.dup2(sink.fileno(), sys.stdout.fileno())
            return 2
        return 0

    message_auth = verify_message(
        raw,
        pins,
        trust_source=str(pins_path) if pins_path else None,
        trust_error=trust_error,
    )

    if args.quarantine and message_auth["status"] == STATUS_INVALID:
        dead_letter_dir = message_path.parent.parent / DEAD_LETTER_DIRNAME
        quarantined = quarantine_write_aside(raw, message_path, dead_letter_dir)
        message_auth["quarantine_copy"] = str(quarantined)

    if args.attach_audit:
        try:
            attach_message_auth(
                Path(args.attach_audit),
                message_auth,
                message_sha256=hashlib.sha256(raw).hexdigest(),
            )
        except (OSError, ValueError) as exc:
            print(f"ERROR: attach-audit failed: {exc}", file=sys.stderr)
            return 2

    if args.json_output:
        print(json.dumps(message_auth, indent=2))
    else:
        print(annotate(message_auth))

    if message_auth["status"] in (STATUS_UNSIGNED, STATUS_VERIFIED):
        return 0
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
