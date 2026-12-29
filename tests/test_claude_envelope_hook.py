# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""Tests for scripts/claude_envelope_hook.py with recorded tool_input shapes."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import claude_envelope_hook as hook  # noqa: E402
from envelope_compiler import (  # noqa: E402
    envelope_path,
    load_envelope,
    session_claim_path,
    write_envelope,
)


CONSTRAINTS: Dict[str, Any] = {
    "estimated_minutes": 30,
    "expected_files_touched": 2,
    "risk_tier": "P2",
    "target_repo": "example-org/private-repo",
    "destructive_ops": False,
    "external_side_effects": True,
    "creates_or_updates_pr": True,
    "comments_on_github": False,
    "commits_changes": True,
    "sends_oacp_reply_only": False,
    "touches_auth_config_or_secrets": False,
    "touches_dependencies": False,
    "public_visibility": False,
    "private_repo_allowlist": ["example-org/private-repo"],
}

# Commands the envelope's declared-false capabilities would cover if the hook
# read Bash. It does not: every one passes to the harness unread.
UNREAD_COMMANDS = [
    "ls",
    "gh pr merge 1",
    "git push origin main",
    "rm -rf build",
    "echo TOKEN=1 > .env",
    "oacp envelope clear --project test-proj --receiver claude",
    "bash -c 'gh pr merge 1'",
    "X=$(date); echo \"$X\" > out.txt",
]


def make_envelope(**overrides: Any) -> Dict[str, Any]:
    constraints = dict(CONSTRAINTS)
    constraints.update(overrides)
    return {
        "envelope_version": 1,
        "spec_version": "0.3.5",
        "compiler": "envelope_compiler.py",
        "compiled_at_utc": "2026-07-12T02:00:00Z",
        "project": "test-proj",
        "receiver": "claude",
        "message_id": "msg-1",
        "message_sha256": "0" * 64,
        "constraints": constraints,
        "counters": {"files_touched": []},
        "enforcement": "hooks",
    }


# ── File tools ───────────────────────────────────────────────────────────────


def edit(path: str, envelope: Optional[Dict[str, Any]] = None) -> hook.Decision:
    envelope = envelope or make_envelope()
    return hook.classify("Edit", {"file_path": path}, "/repo", envelope)


def _pyproject_text(version: str = "0.4.1") -> str:
    return f'''[build-system]
requires = ["hatchling>=1.27"]
build-backend = "hatchling.build"

[project]
name = "demo"
version = "{version}"
dependencies = [
  "PyYAML>=6.0",
]

[project.optional-dependencies]
crypto = ["cryptography>=3.4"]
'''


def test_secret_paths_denied() -> None:
    for path in (
        "/repo/.env",
        "/repo/.env.production",
        "/home/u/.ssh/id_rsa",
        "/repo/server.pem",
        "/repo/signing.key",
        "/oacp/projects/p/agents/claude/config.yaml",
        "/repo/aws_credentials.json",
    ):
        assert edit(path).action == "deny", path


def test_secret_path_allowed_when_declared() -> None:
    decision = edit(
        "/repo/.env", make_envelope(touches_auth_config_or_secrets=True)
    )
    assert decision.action == "allow"


def test_dependency_manifests_denied() -> None:
    for path in (
        "/repo/pyproject.toml",
        "/repo/package.json",
        "/repo/requirements-dev.txt",
        "/repo/uv.lock",
    ):
        assert edit(path).action == "deny", path


def test_dependency_manifest_allowed_when_declared() -> None:
    decision = edit(
        "/repo/pyproject.toml", make_envelope(touches_dependencies=True)
    )
    assert decision.action == "allow"


@pytest.mark.parametrize("tool_name", ["Edit", "Write"])
def test_version_only_pyproject_file_tool_edit_allowed(
    tmp_path: Path,
    tool_name: str,
) -> None:
    pyproject = tmp_path / "pyproject.toml"
    before = _pyproject_text()
    pyproject.write_text(before, encoding="utf-8")
    tool_input: Dict[str, Any] = {"file_path": str(pyproject)}
    if tool_name == "Edit":
        tool_input.update(
            old_string='version = "0.4.1"',
            new_string='version = "0.4.2"',
        )
    else:
        tool_input["content"] = _pyproject_text("0.4.2")

    decision = hook.classify(
        tool_name,
        tool_input,
        str(tmp_path),
        make_envelope(),
    )

    assert decision.action == "allow"


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            'dependencies = [\n  "PyYAML>=6.0",\n]',
            'dependencies = [\n  "PyYAML>=6.0",\n  "httpx>=0.27",\n]',
        ),
        (
            'crypto = ["cryptography>=3.4"]',
            'crypto = ["cryptography>=44"]',
        ),
        (
            'requires = ["hatchling>=1.27"]',
            'requires = ["hatchling>=1.28"]',
        ),
    ],
)
def test_real_pyproject_dependency_edit_stays_denied(
    tmp_path: Path,
    old: str,
    new: str,
) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(_pyproject_text(), encoding="utf-8")

    decision = hook.classify(
        "Edit",
        {"file_path": str(pyproject), "old_string": old, "new_string": new},
        str(tmp_path),
        make_envelope(),
    )

    assert decision.action == "deny"
    assert "touches_dependencies: false" in decision.reason


def test_mixed_version_and_dependency_pyproject_edit_stays_denied(
    tmp_path: Path,
) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(_pyproject_text(), encoding="utf-8")
    old = 'version = "0.4.1"\ndependencies = [\n  "PyYAML>=6.0",\n]'
    new = (
        'version = "0.4.2"\ndependencies = [\n'
        '  "PyYAML>=6.0",\n  "httpx>=0.27",\n]'
    )

    decision = hook.classify(
        "Edit",
        {"file_path": str(pyproject), "old_string": old, "new_string": new},
        str(tmp_path),
        make_envelope(),
    )

    assert decision.action == "deny"
    assert "touches_dependencies: false" in decision.reason


def test_pyproject_write_with_dependency_change_stays_denied(
    tmp_path: Path,
) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(_pyproject_text(), encoding="utf-8")
    content = _pyproject_text("0.4.2").replace(
        '  "PyYAML>=6.0",\n',
        '  "PyYAML>=6.0",\n  "httpx>=0.27",\n',
    )

    decision = hook.classify(
        "Write",
        {"file_path": str(pyproject), "content": content},
        str(tmp_path),
        make_envelope(),
    )

    assert decision.action == "deny"
    assert "touches_dependencies: false" in decision.reason


def test_relative_paths_normalized_against_cwd() -> None:
    decision = hook.classify("Edit", {"file_path": ".env"}, "/repo", make_envelope())
    assert decision.action == "deny"
    assert "'/repo/.env'" in decision.reason


def test_write_and_notebook_share_classification() -> None:
    assert (
        hook.classify("Write", {"file_path": "/repo/.env"}, "/repo", make_envelope())
        .action
        == "deny"
    )
    assert (
        hook.classify(
            "NotebookEdit", {"notebook_path": "/repo/nb.ipynb"}, "/repo", make_envelope()
        ).action
        == "allow"
    )
    assert (
        hook.classify(
            "NotebookEdit", {"notebook_path": "/repo/.env"}, "/repo", make_envelope()
        ).action
        == "deny"
    )


def test_unknown_tool_allowed() -> None:
    assert hook.classify("Grep", {}, "/repo", make_envelope()).action == "allow"


@pytest.mark.parametrize("command", UNREAD_COMMANDS)
def test_bash_is_not_read(command: str) -> None:
    decision = hook.classify("Bash", {"command": command}, "/repo", make_envelope())
    assert decision.action == "allow"


# ── End-to-end: process() + main() ───────────────────────────────────────────


@pytest.fixture(autouse=True)
def _hermetic_oacp_home(monkeypatch: pytest.MonkeyPatch):
    """Keep a developer's real $OACP_HOME out of marker discovery."""
    monkeypatch.delenv("OACP_HOME", raising=False)


def _make_workspace(tmp_path: Path) -> Path:
    """Create an OACP home + repo dir with a .oacp marker symlink."""
    project_dir = tmp_path / "home" / "projects" / "test-proj"
    project_dir.mkdir(parents=True)
    marker = project_dir / "workspace.json"
    marker.write_text(
        json.dumps({"project_name": "test-proj"}), encoding="utf-8"
    )
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".oacp").symlink_to(marker)
    return repo


def _install_envelope(tmp_path: Path, envelope: Dict[str, Any]) -> Path:
    target = envelope_path(tmp_path / "home", "test-proj", "claude")
    write_envelope(target, envelope)
    return target


def _agent_dir(tmp_path: Path) -> Path:
    return tmp_path / "home" / "projects" / "test-proj" / "agents" / "claude"


def _decision_log(tmp_path: Path) -> Path:
    return _agent_dir(tmp_path) / "audit" / "envelope_decisions.jsonl"


def _process_write(
    repo: Path, file_path: str, session_id: Optional[str] = None
) -> hook.Decision:
    payload: Dict[str, Any] = {
        "tool_name": "Write",
        "tool_input": {"file_path": file_path},
        "cwd": str(repo),
    }
    if session_id is not None:
        payload["session_id"] = session_id
    return hook.process(payload)


def _process_bash(
    repo: Path, command: str, session_id: Optional[str] = None
) -> hook.Decision:
    payload: Dict[str, Any] = {
        "tool_name": "Bash",
        "tool_input": {"command": command},
        "cwd": str(repo),
    }
    if session_id is not None:
        payload["session_id"] = session_id
    return hook.process(payload)


def test_process_no_marker_allows(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    assert _process_write(plain, ".env").action == "allow"


def test_process_no_envelope_allows(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    assert _process_write(repo, ".env").action == "allow"


def test_process_passes_bash_unread_and_logs_nothing(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    for command in UNREAD_COMMANDS:
        assert _process_bash(repo, command, "s-1").action == "allow", command
    assert not _decision_log(tmp_path).exists()


def test_process_enforces_no_file_count_and_never_rewrites_the_envelope(
    tmp_path: Path,
) -> None:
    # expected_files_touched is 2: the declared count is reported at finalize,
    # not enforced call by call, and the hook holds no counter of its own.
    repo = _make_workspace(tmp_path)
    target = _install_envelope(tmp_path, make_envelope())
    before = target.read_bytes()
    for name in ("a.py", "b.py", "c.py", "d.py", "e.py"):
        assert _process_write(repo, name).action == "allow", name
    assert target.read_bytes() == before
    assert load_envelope(target)["counters"]["files_touched"] == []


def test_process_foreign_session_gets_pre_envelope_behavior(tmp_path: Path) -> None:
    """The two-process scenario: a concurrent session must get pre-envelope
    behavior under another session's envelope, while the bound session stays
    enforced."""
    repo = _make_workspace(tmp_path)
    envelope = make_envelope()
    envelope["session_id"] = "sess-a"
    _install_envelope(tmp_path, envelope)

    assert _process_write(repo, ".env", "sess-b").action == "allow"
    owner = _process_write(repo, ".env", "sess-a")
    assert owner.action == "deny"
    assert "secret-class" in owner.reason


def test_foreign_session_cannot_write_envelope_state(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    envelope = make_envelope()
    envelope["session_id"] = "sess-a"
    target = _install_envelope(tmp_path, envelope)

    direct = _process_write(repo, str(target), "sess-b")
    assert direct.action == "deny"
    assert "bound to another session" in direct.reason

    # A symlinked spelling of the state directory is the same directory.
    alias = tmp_path / "alias"
    alias.symlink_to(target.parent)
    aliased = _process_write(repo, str(alias / target.name), "sess-b")
    assert aliased.action == "deny"

    # Bash is unread for a foreign session as for the bound one.
    assert _process_bash(repo, f"cat {target}", "sess-b").action == "allow"


def test_process_unbound_envelope_enforces_every_session(tmp_path: Path) -> None:
    """An envelope without a session binding keeps the (project, agent)
    scope even for callers that identify themselves."""
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    assert _process_write(repo, ".env", "sess-b").action == "deny"


def test_process_bound_envelope_enforces_unidentified_caller(tmp_path: Path) -> None:
    """A caller the harness gave no session id cannot be proven foreign, so
    a bound envelope still enforces it — scope never silently narrows."""
    repo = _make_workspace(tmp_path)
    envelope = make_envelope()
    envelope["session_id"] = "sess-a"
    _install_envelope(tmp_path, envelope)
    assert _process_write(repo, ".env").action == "deny"


def test_process_records_session_claim_for_compile_command(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    target = envelope_path(tmp_path / "home", "test-proj", "claude")
    claim_file = session_claim_path(target, "sess-a")

    decision = hook.process(
        {
            "tool_name": "Bash",
            "tool_input": {
                "command": (
                    "oacp envelope compile /inbox/msg_x.yaml "
                    "--receiver claude --oacp-dir /home"
                )
            },
            "cwd": str(repo),
            "session_id": "sess-a",
        }
    )
    assert decision.action == "allow"
    claim = json.loads(claim_file.read_text(encoding="utf-8"))
    assert claim["session_id"] == "sess-a"
    assert claim["message_name"] == "msg_x.yaml"

    claim_file.unlink()

    script_spelling = hook.process(
        {
            "tool_name": "Bash",
            "tool_input": {
                "command": "python3 scripts/envelope_compiler.py compile /inbox/msg_y.yaml"
            },
            "cwd": str(repo),
            "session_id": "sess-a",
        }
    )
    assert script_spelling.action == "allow"
    assert json.loads(claim_file.read_text(encoding="utf-8"))["message_name"] == "msg_y.yaml"


def test_compile_claim_recorded_for_module_cli_spelling(tmp_path: Path) -> None:
    """`python3 -m oacp.cli envelope compile …` is a supported front end and
    must record the claim like the executable spelling; end-to-end, the
    compiled envelope binds to the hook session."""
    repo = _make_workspace(tmp_path)
    home = tmp_path / "home"
    target = envelope_path(home, "test-proj", "claude")

    agent_dir = home / "projects" / "test-proj" / "agents" / "claude"
    agent_dir.mkdir(parents=True, exist_ok=True)
    conformance = Path(__file__).resolve().parent / "conformance" / "autonomy"
    (agent_dir / "config.yaml").write_bytes(
        (conformance / "configs" / "auto_review_standard.yaml").read_bytes()
    )
    inbox = agent_dir / "inbox"
    inbox.mkdir(exist_ok=True)
    message_path = inbox / "msg_m.yaml"
    message_path.write_bytes(
        (conformance / "messages" / "clean_task.yaml").read_bytes()
    )

    decision = hook.process(
        {
            "tool_name": "Bash",
            "tool_input": {
                "command": (
                    f"python3 -m oacp.cli envelope compile {message_path} "
                    f"--oacp-dir {home}"
                )
            },
            "cwd": str(repo),
            "session_id": "sess-a",
        }
    )
    assert decision.action == "allow"
    claim_file = session_claim_path(target, "sess-a")
    assert json.loads(claim_file.read_text(encoding="utf-8"))["message_name"] == "msg_m.yaml"

    from envelope_compiler import main as compiler_main

    assert compiler_main(
        ["compile", str(message_path), "--oacp-dir", str(home)]
    ) == 0
    assert load_envelope(target)["session_id"] == "sess-a"


def test_compile_claim_survives_option_before_positional(tmp_path: Path) -> None:
    """Value options must not be mistaken for the positional message."""
    repo = _make_workspace(tmp_path)
    target = envelope_path(tmp_path / "home", "test-proj", "claude")

    decision = hook.process(
        {
            "tool_name": "Bash",
            "tool_input": {
                "command": (
                    "oacp envelope compile --receiver claude "
                    "--oacp-dir /home /inbox/msg_z.yaml"
                )
            },
            "cwd": str(repo),
            "session_id": "sess-a",
        }
    )
    assert decision.action == "allow"
    claim_file = session_claim_path(target, "sess-a")
    assert json.loads(claim_file.read_text(encoding="utf-8"))["message_name"] == "msg_z.yaml"


def test_compile_claim_survives_audit_option_before_positional(
    tmp_path: Path,
) -> None:
    """--audit consumes a value: its argument is never the message.

    Covers the executable, module, and script spellings — a desynced
    option grammar would claim ``audit.yaml`` and leave the real compile
    unbound for every session.
    """
    repo = _make_workspace(tmp_path)
    target = envelope_path(tmp_path / "home", "test-proj", "claude")

    commands = (
        "oacp envelope compile --audit /audit/record.yaml "
        "--receiver claude /inbox/msg_z.yaml",
        "python3 -m oacp.cli envelope compile --audit /audit/record.yaml "
        "/inbox/msg_z.yaml",
        "python3 scripts/envelope_compiler.py compile "
        "--audit /audit/record.yaml /inbox/msg_z.yaml",
    )
    for index, command in enumerate(commands):
        session = f"sess-audit-{index}"
        decision = hook.process(
            {
                "tool_name": "Bash",
                "tool_input": {"command": command},
                "cwd": str(repo),
                "session_id": session,
            }
        )
        assert decision.action == "allow"
        claim_file = session_claim_path(target, session)
        claim = json.loads(claim_file.read_text(encoding="utf-8"))
        assert claim["message_name"] == "msg_z.yaml", command


def test_process_writes_no_claim_without_session_or_compile(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    target = envelope_path(tmp_path / "home", "test-proj", "claude")
    claim_file = session_claim_path(target, "sess-a")

    no_session = hook.process(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "oacp envelope compile /inbox/msg_x.yaml"},
            "cwd": str(repo),
        }
    )
    assert no_session.action == "allow"
    assert not claim_file.exists()

    not_compile = hook.process(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "oacp envelope show --project test-proj"},
            "cwd": str(repo),
            "session_id": "sess-a",
        }
    )
    assert not_compile.action == "allow"
    assert not claim_file.exists()


def test_main_emits_deny_json(tmp_path: Path, monkeypatch, capsys) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    payload = {
        "tool_name": "Write",
        "tool_input": {"file_path": ".env"},
        "cwd": str(repo),
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hook.main([]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    reason = output["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason.startswith("[oacp-envelope]")
    assert "msg-1" in reason


@pytest.mark.parametrize(
    "payload_tool",
    [
        ("Write", {"file_path": "a.py"}),
        ("Bash", {"command": "gh pr merge 1"}),
    ],
)
def test_main_allow_is_silent(
    tmp_path: Path, monkeypatch, capsys, payload_tool
) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    tool_name, tool_input = payload_tool
    payload = {"tool_name": tool_name, "tool_input": tool_input, "cwd": str(repo)}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hook.main([]) == 0
    assert capsys.readouterr().out == ""


def test_emit_prints_only_a_deny(capsys) -> None:
    hook.emit(hook.ALLOW)
    hook.emit(hook.Decision("unclassified", "[oacp-envelope] could not evaluate"))
    assert capsys.readouterr().out == ""
    hook.emit(hook._deny("outside the envelope"))
    output = json.loads(capsys.readouterr().out)
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_main_corrupt_envelope_passes_and_is_logged(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    repo = _make_workspace(tmp_path)
    target = envelope_path(tmp_path / "home", "test-proj", "claude")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{not json", encoding="utf-8")
    payload = {
        "tool_name": "Write",
        "tool_input": {"file_path": ".env"},
        "cwd": str(repo),
        "session_id": "s-1",
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hook.main([]) == 0
    assert capsys.readouterr().out == ""
    lines = [
        json.loads(line)
        for line in _decision_log(tmp_path).read_text(encoding="utf-8").splitlines()
    ]
    assert len(lines) == 1
    entry = lines[0]
    assert entry["decision"] == "unclassified"
    assert entry["reason"].startswith(
        "[oacp-envelope] envelope hook could not evaluate this call"
    )
    assert (entry["message_id"], entry["session_id"]) == (None, "s-1")


def test_main_malformed_stdin_is_silent(monkeypatch, capsys) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("not json"))
    assert hook.main([]) == 0
    assert capsys.readouterr().out == ""


# ── Protected receiver surfaces ──────────────────────────────────────────────


def test_bookkeeping_writes_allowed(tmp_path: Path) -> None:
    # The receiver's own audit notes, inbox claims and outbox copies are
    # ordinary writes; only audit/autonomy_decisions/ is authority.
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    agent = _agent_dir(tmp_path)
    for path in (
        agent / "audit" / "x_msg-1.md",
        agent / "inbox" / "20260713_alice_task.yaml",
        agent / "outbox" / "20260713_claude_reply.yaml",
    ):
        assert _process_write(repo, str(path)).action == "allow", path


def test_admission_audit_record_write_denied(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    audit_path = (
        _agent_dir(tmp_path) / "audit" / "autonomy_decisions" / "x_msg-1.yaml"
    )
    decision = _process_write(repo, str(audit_path))
    assert decision.action == "deny"
    assert "authority self-modification" in decision.reason


def test_envelope_state_write_denied(tmp_path: Path) -> None:
    # The active envelope is the policy object: direct writes are
    # self-modification, categorically.
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    decision = _process_write(
        repo, str(_agent_dir(tmp_path) / "state" / "active_envelope.json")
    )
    assert decision.action == "deny"
    assert "self-modification" in decision.reason


def test_symlinked_spelling_of_an_authority_root_is_denied(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    target = _install_envelope(tmp_path, make_envelope())
    alias = repo / "notes"
    alias.symlink_to(target.parent)
    decision = _process_write(repo, "notes/active_envelope.json")
    assert decision.action == "deny"
    assert "self-modification" in decision.reason


def test_trust_root_writes_denied_when_auth_false(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    for path in (
        _agent_dir(tmp_path) / "trust" / "allowed_signers.yaml",
        tmp_path / "home" / "projects" / "test-proj" / "trust" / "catalog.yaml",
    ):
        decision = _process_write(repo, str(path))
        assert decision.action == "deny", path
        assert "trust root" in decision.reason


def test_trust_root_write_allowed_when_auth_declared(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(
        tmp_path, make_envelope(touches_auth_config_or_secrets=True)
    )
    pins = _agent_dir(tmp_path) / "trust" / "allowed_signers.yaml"
    assert _process_write(repo, str(pins)).action == "allow"


def test_authority_roots_cover_state_and_audit_together(tmp_path: Path) -> None:
    context = hook.WorkspaceContext(
        oacp_root=tmp_path / "home",
        project="test-proj",
        receiver="claude",
        message_id="msg-1",
    )
    roots = {label: path for label, path in context.authority_roots()}
    assert set(roots) == {"envelope state", "autonomy audit record"}
    assert roots["envelope state"] == context.state_dir()
    assert roots["autonomy audit record"] == context.audit_dir()


# ── Decision ledger: one line per deny ───────────────────────────────────────


def test_process_logs_each_deny(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    log = _decision_log(tmp_path)

    assert _process_write(repo, "a.py", "s-1").action == "allow"
    assert not log.exists()

    denied = _process_write(repo, ".env", "s-1")
    assert denied.action == "deny"
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 1
    entry = lines[0]
    assert set(entry) == {"ts", "message_id", "session_id", "tool", "decision", "reason"}
    assert entry["decision"] == "deny"
    assert entry["message_id"] == "msg-1"
    assert entry["session_id"] == "s-1"
    assert entry["tool"] == "Write"
    assert entry["reason"] == denied.reason
    assert entry["reason"].startswith("[oacp-envelope]")
    assert entry["reason"].endswith("[task msg-1]")
    assert entry["ts"].endswith("Z")


def test_process_ledger_failure_never_changes_the_decision(tmp_path: Path) -> None:
    repo = _make_workspace(tmp_path)
    _install_envelope(tmp_path, make_envelope())
    log = _decision_log(tmp_path)
    log.parent.parent.mkdir(parents=True, exist_ok=True)
    log.parent.write_text("not a directory", encoding="utf-8")

    denied = _process_write(repo, ".env", "s-1")
    assert denied.action == "deny"
    assert log.parent.read_text(encoding="utf-8") == "not a directory"
