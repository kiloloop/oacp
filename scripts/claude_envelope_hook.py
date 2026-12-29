#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Claude PreToolUse hook: enforce the active runtime envelope on file tools.

Registered once by ``oacp setup claude`` (static shim). On every Bash / Edit /
Write / NotebookEdit call it looks for ``active_envelope.json`` in the agent
workspace of the project owning the tool call's cwd. No envelope means no
opinion: the hook exits 0 with no output and the harness's normal permission
flow proceeds.

With an envelope active, the hook judges the calls whose target is a field of
the call — the path an Edit, Write or NotebookEdit names — and never reads a
Bash command. Its only output is a PreToolUse ``deny``. It never prompts, and
an allow is *no output*, so the envelope can only tighten the harness's
permission surface, never bypass it.

A file-tool call is denied when its path is

- secret-class (``.env``, credentials, keys, ``~/.ssh``, an agent
  ``config.yaml``) or under a trust root (the receiver's pins, the project
  catalog) while the envelope declares
  ``touches_auth_config_or_secrets: false``;
- a dependency manifest while the envelope declares
  ``touches_dependencies: false`` — except a ``pyproject.toml`` edit that
  provably changes only the ``[project] version`` literal;
- under the receiver's ``state/`` directory, where the active envelope
  lives, or its ``audit/autonomy_decisions/`` directory, which holds the
  task's own records: writing either from inside the session is
  self-modification. The canonical ``oacp`` writers are the way in.

Containment in those two directories and the trust roots is judged on
resolved paths, so a symlink cannot carry one of them under another name.
Secret-class paths and dependency manifests are recognized by the path as
written: a link with a neutral name that points at one is not recognized.

A Bash call passes unread. What a shell command will do cannot be decided
from its text, so the harness's own permission flow and sandbox are the
controls on it. The one thing the hook takes from a Bash call is the session
binding: when no envelope is active and the call runs ``oacp envelope
compile``, the hook records which harness session is compiling, because only
the hook sees the session id.

The declared ``expected_files_touched`` is not enforced here. The receiver
reports the measured count when it finalizes the task's audit record.

Enforcement is session-scoped when the envelope carries a session binding: a
file-tool call from another session gets pre-envelope behavior, except that
it may not write the envelope state that protects the bound session.

Every ``deny`` under an active envelope is appended as one JSON line to
``agents/<receiver>/audit/envelope_decisions.jsonl`` (time, task, session,
tool, decision, reason). A call the hook cannot evaluate at all (a corrupt
envelope, an internal error) passes and is recorded there as
``unclassified`` where the workspace resolves. The ledger is best-effort and
never changes a decision.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from envelope_compiler import envelope_path, load_envelope, write_session_claim

# One JSON line per deny under an active envelope, beside the autonomy
# records. Never read as a record — the audit sweeps glob ``*.yaml``.
DECISION_LOG_FILENAME = "envelope_decisions.jsonl"

REASON_PREFIX = "[oacp-envelope]"
# The shell ends a word only at a space, a tab, a newline or one of its
# metacharacters; shlex would also end one at a carriage return.
SHELL_WORD_SEPARATORS = " \t\n"
# The tool-input field that names the file each file tool writes.
FILE_TOOL_PATH_FIELDS = {
    "Edit": "file_path",
    "Write": "file_path",
    "NotebookEdit": "notebook_path",
}

DEPENDENCY_FILENAMES = {
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "Gemfile",
    "Gemfile.lock",
}


class Decision:
    __slots__ = ("action", "reason")

    def __init__(self, action: str, reason: str = "") -> None:
        self.action = action
        self.reason = reason


ALLOW = Decision("allow")


def _deny(reason: str) -> Decision:
    return Decision("deny", _prefixed_reason(reason))


def _prefixed_reason(reason: str) -> str:
    """Return one operator-visible reason with the stable OACP tag."""
    if reason.startswith(REASON_PREFIX):
        return reason
    return f"{REASON_PREFIX} {reason}"


def _with_message_id(decision: Decision, message_id: str) -> Decision:
    """Add the active task id to a non-allow decision when it is known."""
    if decision.action == "allow" or not message_id:
        return decision
    return Decision(
        decision.action,
        f"{_prefixed_reason(decision.reason)} [task {message_id}]",
    )


class WorkspaceContext:
    """Workspace facts resolved by ``process()`` that classification needs
    beyond the envelope's own constraints: where the receiver's protected
    surfaces live. ``None`` (no resolved workspace, e.g. direct ``classify``
    calls) skips the gates that depend on them."""

    __slots__ = ("oacp_root", "project", "receiver", "message_id")

    def __init__(
        self,
        oacp_root: Path,
        project: str,
        receiver: str,
        message_id: str,
    ) -> None:
        self.oacp_root = oacp_root
        self.project = project
        self.receiver = receiver
        self.message_id = message_id

    def agent_dir(self) -> Path:
        return (
            self.oacp_root / "projects" / self.project / "agents" / self.receiver
        )

    def audit_dir(self) -> Path:
        return self.agent_dir() / "audit" / "autonomy_decisions"

    def state_dir(self) -> Path:
        return self.agent_dir() / "state"

    def decision_log_path(self) -> Path:
        return self.agent_dir() / "audit" / DECISION_LOG_FILENAME

    def authority_roots(self) -> List[Tuple[str, Path]]:
        """Receiver surfaces the enveloped session may never write itself.

        ``state/`` holds the active envelope; ``audit/autonomy_decisions/``
        holds the task's own records. Writing either from inside the session
        is self-authorization.
        """
        return [
            ("envelope state", self.state_dir()),
            ("autonomy audit record", self.audit_dir()),
        ]

    def trust_roots(self) -> List[Path]:
        return [
            self.agent_dir() / "trust",
            self.oacp_root / "projects" / self.project / "trust",
        ]


def _record_decision(
    context: WorkspaceContext,
    decision: Decision,
    payload: Dict[str, Any],
    session_id: str,
) -> None:
    """Append one JSON line per non-allow decision to the receiver's ledger.

    The line carries the time, the active task, the harness session, the
    tool, the decision (``deny``, or ``unclassified`` for a call the hook
    could not evaluate) and the reason.
    Best effort: a ledger that cannot be written never changes the outcome.
    """
    if decision.action == "allow":
        return
    entry = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "message_id": context.message_id or None,
        "session_id": session_id or None,
        "tool": str(payload.get("tool_name") or ""),
        "decision": decision.action,
        "reason": decision.reason,
    }
    try:
        path = context.decision_log_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
    except OSError:
        pass


# ── Workspace discovery ───────────────────────────────────────────────────────


def find_project(cwd: Path) -> Optional[str]:
    """Walk upward from cwd looking for an OACP workspace marker."""
    for root in (cwd, *cwd.parents):
        for name in (".oacp", "workspace.json"):
            marker = root / name
            if not (marker.is_file() or marker.is_symlink()):
                continue
            try:
                data = json.loads(marker.resolve().read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict) and data.get("project_name"):
                return str(data["project_name"])
    return None


# ── Path classification ───────────────────────────────────────────────────────


def is_secret_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    name = normalized.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return True
    if "credentials" in name.lower():
        return True
    if name.endswith((".pem", ".key")):
        return True
    if "/.ssh/" in normalized or normalized.startswith((".ssh/", "~/.ssh/")):
        return True
    parts = [part for part in normalized.split("/") if part]
    for index in range(len(parts) - 2):
        if parts[index] == "agents" and parts[index + 2] in ("config.yaml", "config.yml"):
            return True
    return False


def is_dependency_path(path: str) -> bool:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if name in DEPENDENCY_FILENAMES:
        return True
    return name.startswith("requirements") and name.endswith(".txt")


_TOML_TABLE_RE = re.compile(
    r"^[ \t]*\[(?P<name>[^\[\]\r\n]+)\][ \t]*(?:#.*)?(?:\r?\n)?$"
)
_PROJECT_VERSION_RE = re.compile(
    r"^(?P<prefix>[ \t]*version[ \t]*=[ \t]*)"
    r"(?P<literal>\"(?:\\.|[^\"\\])*\"|'[^']*')"
    r"(?P<suffix>[ \t]*(?:#.*)?)(?P<newline>\r?\n)?$"
)


def _canonicalize_project_version(document: str) -> Optional[Tuple[str, str]]:
    """Replace the sole ``[project] version`` literal with a sentinel.

    This is deliberately narrower than a general TOML parser: the exemption
    must prove that every byte outside one ordinary version-string literal is
    unchanged. Unsupported or ambiguous shapes fail closed and keep the
    dependency-manifest denial.
    """
    lines = document.splitlines(keepends=True)
    current_table: Optional[str] = None
    match_index: Optional[int] = None
    version_literal: Optional[str] = None
    canonical_line: Optional[str] = None

    for index, line in enumerate(lines):
        table = _TOML_TABLE_RE.fullmatch(line)
        if table:
            current_table = table.group("name").strip()
            continue
        if line.lstrip().startswith("["):
            current_table = None
            continue
        if current_table != "project":
            continue
        version = _PROJECT_VERSION_RE.fullmatch(line)
        if version is None:
            continue
        if match_index is not None:
            return None
        match_index = index
        version_literal = version.group("literal")
        canonical_line = (
            f"{version.group('prefix')}\"<oacp-project-version>\""
            f"{version.group('suffix')}{version.group('newline') or ''}"
        )

    if match_index is None or version_literal is None or canonical_line is None:
        return None
    lines[match_index] = canonical_line
    return "".join(lines), version_literal


def _preview_file_tool_change(
    tool_name: str,
    tool_input: Dict[str, Any],
    normalized_path: str,
) -> Optional[Tuple[str, str]]:
    """Reconstruct a file tool's pre/post documents without writing them."""
    try:
        before = Path(normalized_path).read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None

    if tool_name == "Write":
        content = tool_input.get("content")
        if not isinstance(content, str):
            return None
        return before, content
    if tool_name != "Edit":
        return None

    old = tool_input.get("old_string")
    new = tool_input.get("new_string")
    if not isinstance(old, str) or not isinstance(new, str) or not old:
        return None
    occurrences = before.count(old)
    if occurrences == 0:
        return None
    replace_all = tool_input.get("replace_all") is True
    if not replace_all and occurrences != 1:
        return None
    after = before.replace(old, new) if replace_all else before.replace(old, new, 1)
    return before, after


def _is_version_only_pyproject_edit(
    tool_name: str,
    tool_input: Dict[str, Any],
    normalized_path: str,
) -> bool:
    """True only when an Edit/Write changes one project-version literal."""
    if Path(normalized_path).name != "pyproject.toml":
        return False
    preview = _preview_file_tool_change(tool_name, tool_input, normalized_path)
    if preview is None:
        return False
    before, after = preview
    before_version = _canonicalize_project_version(before)
    after_version = _canonicalize_project_version(after)
    if before_version is None or after_version is None:
        return False
    before_canonical, before_literal = before_version
    after_canonical, after_literal = after_version
    return (
        before_literal != after_literal
        and before_canonical == after_canonical
    )


def _normalize_file_path(path: str, cwd: str) -> str:
    expanded = os.path.expanduser(path)
    if not os.path.isabs(expanded):
        expanded = os.path.join(cwd, expanded)
    return os.path.normpath(expanded)


def _within(canonical: str, root: str) -> bool:
    return canonical == root or canonical.startswith(root + os.sep)


# ── File-tool classification ──────────────────────────────────────────────────


def _gate_write_path(
    path: str,
    cwd: str,
    constraints: Dict[str, Any],
    context: Optional[WorkspaceContext] = None,
    dependency_exemption: Optional[Callable[[str], bool]] = None,
) -> Decision:
    """The secret, authority, trust and dependency gates for one write path."""
    normalized = _normalize_file_path(path, cwd)
    if not constraints.get("touches_auth_config_or_secrets") and is_secret_path(
        normalized
    ):
        return _deny(
            f"edit of secret-class path {normalized!r} is outside the "
            "envelope (touches_auth_config_or_secrets: false)"
        )
    if context is not None:
        canonical = os.path.realpath(normalized)
        for label, root in context.authority_roots():
            if _within(canonical, os.path.realpath(str(root))):
                return _deny(
                    f"edit of {label} {normalized!r} from inside the "
                    "enveloped session is authority self-modification; "
                    "these surfaces are never written directly (use the "
                    "canonical oacp writers)"
                )
        if not constraints.get("touches_auth_config_or_secrets"):
            for root in context.trust_roots():
                if _within(canonical, os.path.realpath(str(root))):
                    return _deny(
                        f"edit of trust root {normalized!r} is outside "
                        "the envelope (authority-bearing auth config; "
                        "touches_auth_config_or_secrets: false)"
                    )
    if (
        not constraints.get("touches_dependencies")
        and is_dependency_path(normalized)
        and not (
            dependency_exemption is not None
            and dependency_exemption(normalized)
        )
    ):
        return _deny(
            f"edit of dependency manifest {normalized!r} is outside the "
            "envelope (touches_dependencies: false)"
        )
    return ALLOW


def classify_file_write(
    file_path: str,
    cwd: str,
    constraints: Dict[str, Any],
    context: Optional[WorkspaceContext] = None,
    tool_name: str = "",
    tool_input: Optional[Dict[str, Any]] = None,
) -> Decision:
    dependency_exemption: Optional[Callable[[str], bool]] = None
    if tool_input is not None and tool_name in ("Edit", "Write"):
        def version_exemption(normalized: str) -> bool:
            return _is_version_only_pyproject_edit(
                tool_name, tool_input, normalized
            )

        dependency_exemption = version_exemption
    return _gate_write_path(
        file_path, cwd, constraints, context, dependency_exemption
    )


# ── Dispatch + I/O ────────────────────────────────────────────────────────────


def _file_tool_path(tool_name: str, tool_input: Dict[str, Any]) -> str:
    """The path a file tool writes, or ``""`` for any other call."""
    field = FILE_TOOL_PATH_FIELDS.get(tool_name)
    return str(tool_input.get(field) or "") if field else ""


def classify(
    tool_name: str,
    tool_input: Dict[str, Any],
    cwd: str,
    envelope: Dict[str, Any],
    context: Optional[WorkspaceContext] = None,
) -> Decision:
    """Judge a file tool by the path it names. Every other call, Bash
    included, passes unread."""
    file_path = _file_tool_path(tool_name, tool_input)
    if not file_path:
        return ALLOW
    return classify_file_write(
        file_path,
        cwd,
        envelope.get("constraints") or {},
        context,
        tool_name,
        tool_input,
    )


def emit(decision: Decision) -> None:
    if decision.action != "deny":
        # Silence keeps the harness's own permission flow authoritative: an
        # allow must never widen it, and a call the hook could not evaluate
        # is the harness's to decide, never a prompt.
        return
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": decision.action,
                    "permissionDecisionReason": decision.reason,
                }
            }
        )
    )


def _shell_words(text: str) -> List[str]:
    """shlex's POSIX split, ending a word only where the shell does.

    Raises ValueError on unbalanced quoting, as shlex.split does.
    """
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace = SHELL_WORD_SEPARATORS
    lexer.whitespace_split = True
    lexer.commenters = ""
    return list(lexer)


def _compile_message_name(payload: Dict[str, Any]) -> Optional[str]:
    """Return the message filename when this tool call runs an envelope compile.

    Recognizes ``oacp envelope compile <message> ...`` (and the script-path
    spelling ``... envelope_compiler.py compile <message> ...``) anywhere in a
    Bash command. Best-effort by design: a miss degrades to an unbound
    envelope, never to a wrong binding — the compiler still checks the
    claimed filename against the message it actually compiles.
    """
    if str(payload.get("tool_name") or "") != "Bash":
        return None
    command = str((payload.get("tool_input") or {}).get("command") or "")
    if "compile" not in command:
        return None
    try:
        tokens = _shell_words(command)
    except ValueError:
        return None
    # Compile options that consume a value: their value token must never be
    # mistaken for the positional message (mirrors the compiler's argparse
    # surface — keep in sync with envelope_compiler.py's compile subparser).
    value_options = {"--receiver", "--project", "--oacp-dir", "--config", "--audit"}
    for index, token in enumerate(tokens[:-1]):
        # Front ends for the same compile operation: the `oacp` executable
        # (any path spelling), the module CLI (`python3 -m oacp.cli`), and
        # the compiler script invoked directly.
        is_cli = (
            token == "envelope"
            and index > 0
            and tokens[index - 1].endswith(("oacp", "oacp.cli"))
        )
        is_script = token.endswith("envelope_compiler.py")
        if not (is_cli or is_script):
            continue
        rest = tokens[index + 1 :]
        if not rest or rest[0] != "compile":
            continue
        skip_next = False
        for operand in rest[1:]:
            if skip_next:
                skip_next = False
                continue
            if operand.startswith("-"):
                if operand in value_options:
                    skip_next = True
                continue
            return Path(operand).name
    return None


def _writes_envelope_state(
    payload: Dict[str, Any], state_root: str, cwd: str
) -> bool:
    """True when a file tool names a path inside the receiver's ``state/``.

    Compared on the canonical spelling of both sides: an OACP home reached
    through a symlink otherwise never matches a canonicalized candidate.
    """
    file_path = _file_tool_path(
        str(payload.get("tool_name") or ""), payload.get("tool_input") or {}
    )
    if not file_path:
        return False
    canonical = os.path.realpath(_normalize_file_path(file_path, cwd))
    return _within(canonical, os.path.realpath(state_root))


def process(payload: Dict[str, Any], receiver: str = "claude") -> Decision:
    from _oacp_env import resolve_oacp_home

    cwd = str(payload.get("cwd") or os.getcwd())
    session_id = str(payload.get("session_id") or "")
    project = find_project(Path(cwd))
    if project is None:
        return ALLOW
    oacp_root = resolve_oacp_home(cwd=Path(cwd))
    target = envelope_path(oacp_root, project, receiver)

    from envelope_compiler import envelope_lock

    if not target.is_file():
        # No active envelope: if this very call is about to compile one,
        # record which session it belongs to. Only the hook sees the harness
        # session id (it is absent from the Bash environment), so this
        # observation is the binding's sole source. Best-effort: a failed
        # claim write must never affect the call's outcome.
        if session_id:
            message_name = _compile_message_name(payload)
            if message_name:
                try:
                    with envelope_lock(target):
                        if not target.is_file():
                            write_session_claim(target, session_id, message_name)
                except OSError:
                    pass
        return ALLOW

    with envelope_lock(target):
        envelope = load_envelope(target)
    if envelope is None:
        return ALLOW
    bound_session = str(envelope.get("session_id") or "")
    foreign_session = bool(
        bound_session and session_id and bound_session != session_id
    )
    context = WorkspaceContext(
        oacp_root=oacp_root,
        project=str(envelope.get("project") or project),
        receiver=str(envelope.get("receiver") or receiver),
        message_id=str(envelope.get("message_id") or ""),
    )
    if foreign_session:
        # Session-bound envelope, different session: pre-envelope behavior.
        # An unbound envelope (legacy compile, or a caller the harness gave
        # no session id) keeps the (project, agent) scope: enforcement never
        # silently narrows. The one thing a foreign session may not do is
        # write the state that protects the bound session.
        if not _writes_envelope_state(payload, str(target.parent), cwd):
            return ALLOW
        decision = _deny(
            "this call writes envelope state bound to another session; a "
            "concurrent session must not edit the active envelope"
        )
    else:
        decision = classify(
            str(payload.get("tool_name") or ""),
            payload.get("tool_input") or {},
            cwd,
            envelope,
            context,
        )
    decision = _with_message_id(decision, context.message_id)
    _record_decision(context, decision, payload, session_id)
    return decision


def _record_unevaluated(payload: Any, receiver: str, decision: Decision) -> None:
    """Best-effort ledger line for a call the hook could not evaluate at all.

    ``process`` failed before it could record anything (a corrupt envelope,
    an internal error), so the workspace is resolved again here, from the
    payload alone. A payload that names no project workspace leaves no line.
    """
    if not isinstance(payload, dict):
        return
    try:
        from _oacp_env import resolve_oacp_home

        cwd = Path(str(payload.get("cwd") or os.getcwd()))
        project = find_project(cwd)
        if project is None:
            return
        context = WorkspaceContext(
            oacp_root=resolve_oacp_home(cwd=cwd),
            project=project,
            receiver=receiver,
            message_id="",
        )
        _record_decision(
            context, decision, payload, str(payload.get("session_id") or "")
        )
    except Exception:
        pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    receiver = os.environ.get("OACP_ENVELOPE_RECEIVER", "claude")
    payload: Any = None
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        if not isinstance(payload, dict):
            raise ValueError("hook payload must be a JSON object")
        decision = process(payload, receiver=receiver)
    except Exception as exc:
        # A call the hook cannot evaluate passes to the harness and is
        # recorded where the workspace resolves.
        decision = Decision(
            "unclassified",
            _prefixed_reason(f"envelope hook could not evaluate this call: {exc}"),
        )
        _record_unevaluated(payload, receiver, decision)
    emit(decision)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
