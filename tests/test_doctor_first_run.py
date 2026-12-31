# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""What `oacp doctor` says about an agent that joined a signing project."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import message_signing  # noqa: E402
from add_agent import add_agent  # noqa: E402
from init_project_workspace import initialize_workspace  # noqa: E402
from oacp_doctor import Severity, check_trust  # noqa: E402
from trust_bootstrap import bootstrap_project  # noqa: E402


@pytest.mark.skipif(not message_signing.CRYPTO_AVAILABLE, reason="cryptography not installed")
def test_an_agent_that_does_not_sign_is_named_with_who_holds_it(tmp_path) -> None:
    initialize_workspace("demo", oacp_root=tmp_path, agents=["alice", "bob"])
    project = tmp_path / "projects" / "demo"
    assert "oacp trust bootstrap demo" in check_trust(project).results[0].fix_hint
    bootstrap_project("demo", tmp_path)
    assert check_trust(project).worst_severity == Severity.ok
    add_agent("demo", "carol", oacp_root=tmp_path)
    rows = [r for r in check_trust(project).results if r.name == "trust-unsigned-sender"]
    assert len(rows) == 1 and rows[0].severity == Severity.warn
    assert rows[0].message.startswith("carol:") and "alice, bob" in rows[0].message
    assert "oacp trust bootstrap demo" in rows[0].fix_hint
    bootstrap_project("demo", tmp_path)
    assert check_trust(project).worst_severity == Severity.ok


@pytest.mark.skipif(not message_signing.CRYPTO_AVAILABLE, reason="cryptography not installed")
@pytest.mark.parametrize("block", [
    "signing:\n  sign_messages: false\n  verify_mode: warn\n",
    "signing: null\n",
], ids=["opted-out", "empty"])
def test_an_agent_whose_own_block_does_not_sign_gets_a_hint_that_can_work(tmp_path, block) -> None:
    initialize_workspace("demo", oacp_root=tmp_path, agents=["alice", "bob"])
    project = tmp_path / "projects" / "demo"
    config = project / "agents" / "bob" / "config.yaml"
    config.write_text(block, encoding="utf-8")
    report = bootstrap_project("demo", tmp_path)
    assert any("sign_messages: false" in w for w in report["warnings"])

    def hint():
        rows = [r for r in check_trust(project).results if r.name == "trust-unsigned-sender"]
        return rows[0].fix_hint if rows else None

    # Bootstrap keeps an existing block, so running it again changes nothing.
    assert "sign_messages: true" in hint() and str(config) in hint()
    config.write_text("signing: {sign_messages: true, verify_mode: warn}\n", encoding="utf-8")
    assert hint() is None
    assert bootstrap_project("demo", tmp_path)["ok"]
