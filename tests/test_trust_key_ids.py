# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""One key id in 64 starts with a dash. Its key can be used like any other."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, List

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import trust_cli  # noqa: E402
from message_signing import jwk_thumbprint  # noqa: E402
from message_verify import load_allowed_signers  # noqa: E402

URN = "123e4567-e89b-42d3-a456-426614174000"


def _dashed_stub() -> dict:
    for number in range(10_000):
        raw = hashlib.sha256(str(number).encode()).digest()
        jwk = {"kty": "OKP", "crv": "Ed25519",
               "x": base64.urlsafe_b64encode(raw).decode().rstrip("=")}
        kid = jwk_thumbprint(jwk)
        if kid.startswith("-"):
            return {"kid": kid, "jwk": jwk, "agent": "alice",
                    "agent_urn": f"urn:oacp:agent:{URN}:alice",
                    "instance_urn": f"urn:uuid:{URN}",
                    "created_at_utc": "2026-01-01T00:00:00Z"}
    raise AssertionError("no such key")


@pytest.fixture
def home(tmp_path: Path) -> Path:
    for name in ("alice", "bob"):
        (tmp_path / "projects/demo/agents" / name / "inbox").mkdir(parents=True)
    return tmp_path


def _run(home: Path, *argv: str) -> int:
    return trust_cli.main([*argv, "--oacp-dir", str(home)])


@pytest.mark.parametrize("order", [
    ["KID", "--project", "demo", "--agent", "bob"],
    ["--project", "demo", "--agent", "bob", "KID"],
    ["--project", "demo", "--agent", "bob", "--", "KID"],
])
def test_a_key_whose_id_starts_with_a_dash_is_imported_and_revoked(
    home: Path, monkeypatch: pytest.MonkeyPatch, order: List[str]
) -> None:
    stub = _dashed_stub()
    name = f"{stub['kid']}.pub.json"
    (home / name).write_text(json.dumps(stub), encoding="utf-8")
    monkeypatch.chdir(home)
    assert _run(home, "import", name, "--project", "demo", "--agent", "bob") == 0
    argv = [stub["kid"] if word == "KID" else word for word in order]
    revoke = ["revoke", "--oacp-dir", str(home), *argv]
    assert trust_cli.main(revoke) == 0
    pins = load_allowed_signers(home / "projects/demo/agents/bob/trust/allowed_signers.yaml")
    assert pins[stub["kid"]]["status"] == "revoked"


@pytest.mark.parametrize("command", [
    ["sign-policy", "--kid", "KID"],
    ["pin-script", "SCRIPT", "--kid", "KID"],
    ["pin-script", "--kid", "KID", "--", "SCRIPT"],
])
def test_such_an_id_can_follow_the_kid_option(
    home: Path, capsys: Any, command: List[str]
) -> None:
    script = home / "script.sh"
    script.write_text("true\n", encoding="utf-8")
    words = {"KID": _dashed_stub()["kid"], "SCRIPT": str(script)}
    verb, *rest = [words.get(word, word) for word in command]
    to = ["--project", "demo", "--agent", "bob", "--oacp-dir", str(home)]
    # Nothing to sign here, which is another matter than a wrong command.
    assert trust_cli.main([verb, *to, *rest]) == 1
    assert "not found" in capsys.readouterr().err


def test_a_mistyped_option_is_still_refused(home: Path) -> None:
    with pytest.raises(SystemExit):
        _run(home, "revoke", "-x", "--project", "demo", "--agent", "bob")
