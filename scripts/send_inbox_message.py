#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""send_inbox_message.py — Compose and send protocol-compliant inbox messages.

Builds a valid OACP inbox YAML message, validates it against the schema
(via validate_message.py), and writes it to the recipient's inbox and sender's
outbox directories.

Usage:
    send_inbox_message.py <project> [--from <sender>] --to <recipient> \\
        --type <type> --subject <subject> --body <body> [options]

Options:
    --from <agent>              Sender agent name (optional if inferred)
    --to <agent>                Recipient agent name
    --type <type>               Message type (task_request|question|notification|handoff|handoff_complete)
    --subject <text>            Message subject line
    --body <text>               Message body (inline)
    --body-file <path|->        Read body from file or stdin (overrides --body)
    --priority <P0-P3>          Priority level (default: P2)
    --related-pr <number>       Related PR number
    --related-packet <id>       Related packet ID
    --conversation-id <id>      Conversation thread ID
    --parent-message-id <id>    Parent message for threading
    --context-keys <text>       Context keys (inline)
    --context-keys-file <path>  Read context keys from file
    --autonomy-hint <value>     Advisory receiver autonomy hint (valid: auto_proceed)
    --sign                      Sign the message (detached-JWS auth trailer);
                                default follows signing.sign_messages config
    --suffix <text>             Filename disambiguator suffix
    --oacp-dir <path>           Override OACP home directory (default: $OACP_HOME or ~/oacp)
    --dry-run                   Print YAML to stdout, don't write files
    --json                      Output result as JSON
    --quiet                     Suppress success output

Exit codes:
    0 — message sent successfully (or dry-run completed)
    1 — validation error
    2 — usage error or fatal failure

Reference: docs/protocol/inbox_outbox.md
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import json
import os
import re
import secrets
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from _oacp_constants import is_agent_dir, utc_now_iso

# Import validation from sibling script
_scripts_dir = Path(__file__).resolve().parent
sys.path.insert(0, str(_scripts_dir))

from message_signing import SigningUnavailableError  # noqa: E402
from validate_message import (  # noqa: E402
    ALLOWED_AUTONOMY_HINTS,
    ALLOWED_PRIORITIES,
    ALLOWED_TYPES,
    parse_duration_to_expires,
    validate_message_dict,
)

# Canonical field order matching templates/inbox_message.template.yaml
FIELD_ORDER = [
    "id",
    "from",
    "to",
    "type",
    "priority",
    "created_at_utc",
    "expires_at",
    "channel",
    "autonomy_hint",
    "related_packet",
    "related_pr",
    "conversation_id",
    "parent_message_id",
    "context_keys",
    "subject",
    "body",
]

# Fields that use YAML block scalars (|) when multi-line
BLOCK_SCALAR_FIELDS = {"body", "context_keys"}


def generate_message_id(sender: str) -> str:
    """Generate a unique message ID: msg-<compact_ts>-<sender>-<rand4>."""
    now = dt.datetime.now(dt.timezone.utc)
    compact_ts = now.strftime("%Y%m%d%H%M%S")
    rand4 = secrets.token_hex(2)
    return f"msg-{compact_ts}-{sender}-{rand4}"


def unused_message_id(project_dir: Path, sender: str) -> str:
    """A message ID that *sender* has not given to another message.

    The random part is short, and a receiver holds the second message of an ID
    as a copy. Only messages of the same second can clash, so it reads no others.
    It looks into the inboxes too: the copy in the outbox may be missing.
    """
    from message_verify import read_message_bounded

    folders = [
        project_dir / "agents" / sender / "outbox",
        *project_dir.glob("agents/*/inbox"), *project_dir.glob("agents/*/inbox/archive"),
    ]
    while True:
        message_id = generate_message_id(sender)
        since, recent = message_id.split("-")[1], b""
        for path in (path for folder in folders for path in folder.glob("*.yaml")):
            if path.name[:len(since)] >= since:
                with contextlib.suppress(OSError):
                    recent += read_message_bounded(path)
        if message_id.encode() not in recent:
            return message_id


def generate_conversation_id(sender: str) -> str:
    """Generate a thread ID with a random six-digit sequence."""
    now = dt.datetime.now(dt.timezone.utc)
    sequence = secrets.randbelow(1_000_000)
    return f"conv-{now.strftime('%Y%m%d')}-{sender}-{sequence:06d}"


def generate_timestamp() -> str:
    """Generate a UTC RFC3339 timestamp (seconds precision)."""
    return utc_now_iso()


_SAFE_SUFFIX_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_VALID_RUNTIMES = frozenset({"claude", "codex", "cursor", "gemini", "human"})
_RUNTIME_MARKERS = (
    ("CODEX_CI", "codex"),
    ("CODEX_SHELL", "codex"),
    ("CODEX_THREAD_ID", "codex"),
    ("CLAUDECODE", "claude"),
    ("CLAUDE_CODE", "claude"),
    ("GEMINI_CLI", "gemini"),
    ("GEMINI_AGENT", "gemini"),
)


def generate_filename(
    sender: str, msg_type: str, suffix: Optional[str] = None
) -> str:
    """Generate filename: <ts>_<sender>_<type>_<rand4>[_<suffix>].yaml.

    Includes a 4-char random component to prevent collisions when
    multiple messages are sent in the same second.
    """
    now = dt.datetime.now(dt.timezone.utc)
    ts = now.strftime("%Y%m%d%H%M%S")
    rand4 = secrets.token_hex(2)
    parts = [ts, sender, msg_type, rand4]
    if suffix:
        parts.append(suffix)
    return "_".join(parts) + ".yaml"


def infer_current_runtime(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Best-effort runtime detection for sender inference."""
    env_map = os.environ if env is None else env
    value = str(env_map.get("OACP_RUNTIME", "")).strip().lower()
    if value in _VALID_RUNTIMES:
        return value
    for key, runtime in _RUNTIME_MARKERS:
        if str(env_map.get(key, "")).strip():
            return runtime
    return None


def _matching_agent_cards(project_dir: Path, runtime: str) -> List[str]:
    """Return project agent names whose agent_card.yaml runtime matches *runtime*."""
    from validate_message import _parse_simple_yaml

    agents_dir = project_dir / "agents"
    if not agents_dir.is_dir():
        return []

    matches: List[str] = []
    for agent_dir in sorted(agents_dir.iterdir()):
        if not is_agent_dir(agent_dir):
            continue
        card_path = agent_dir / "agent_card.yaml"
        if not card_path.is_file():
            continue
        try:
            card = _parse_simple_yaml(card_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        card_runtime = str(card.get("runtime", "")).strip().lower()
        if card_runtime == runtime:
            agent_name = str(card.get("name", "")).strip() or agent_dir.name
            matches.append(agent_name)
    return matches


def infer_sender(
    project: str,
    explicit_sender: Optional[str] = None,
    *,
    oacp_dir: Optional[Path] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Infer the sender using CLI/env/project-card precedence."""
    if explicit_sender:
        return explicit_sender

    env_map = os.environ if env is None else env
    env_sender = str(env_map.get("OACP_AGENT", "")).strip()
    if env_sender:
        return env_sender
    agent_name = str(env_map.get("AGENT_NAME", "")).strip()
    if agent_name:
        return agent_name

    if oacp_dir is None:
        from _oacp_env import resolve_oacp_home

        oacp_dir = resolve_oacp_home()

    current_runtime = infer_current_runtime(env_map)
    if current_runtime:
        matches = _matching_agent_cards(oacp_dir / "projects" / project, current_runtime)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            match_list = ", ".join(matches)
            raise ValueError(
                "Cannot infer sender — multiple agent cards match current runtime "
                f"{current_runtime!r}: {match_list}. Use --from, OACP_AGENT, or AGENT_NAME."
            )

    raise ValueError("Cannot infer sender — use --from, OACP_AGENT, or AGENT_NAME.")


def _emit_error(message: str, *, json_output: bool) -> None:
    """Emit a CLI error in human-readable or JSON form."""
    if json_output:
        print(json.dumps({"error": message}))
    else:
        print(f"ERROR: {message}", file=sys.stderr)


def resolve_body(
    inline: Optional[str], body_file: Optional[str]
) -> str:
    """Resolve body content from --body-file, --body, or piped stdin.

    Priority: --body-file > --body > stdin (if piped).
    Raises ValueError if no body source is available.
    """
    if body_file is not None:
        if body_file == "-":
            if sys.stdin.isatty():
                raise ValueError("--body-file - specified but stdin is a terminal (no piped input)")
            return sys.stdin.read().lstrip("\ufeff")
        path = Path(body_file)
        if not path.is_file():
            raise ValueError(f"body file not found: {body_file}")
        return path.read_text(encoding="utf-8-sig")

    if inline is not None:
        return inline

    # Check for piped stdin as last resort
    if not sys.stdin.isatty():
        return sys.stdin.read().lstrip("\ufeff")  # PowerShell can put a BOM first

    raise ValueError(
        "no message body provided — use --body, --body-file, or pipe to stdin"
    )


def find_parent_message(
    project_dir: Path, sender: str, parent_id: str
) -> Optional[Dict[str, str]]:
    """Search sender's inbox, its archive and outbox for the given message ID.

    A processed message sits in ``inbox/archive/``, so answering one there is
    the normal case. Archives only grow; a file is verified and parsed only
    when its bytes contain the ID.

    Returns dict with 'conversation_id' if found, else None.

    The inbox side is untrusted input, so it goes through the shared
    receive boundary: under the sender's own ``enforce`` mode an
    unverified message is held and can never donate thread identity
    (``conversation_id``) to an outgoing reply. Outbox artifacts are
    self-authored and read directly.
    """
    from message_verify import (
        read_verified_inbox_message,
        receiver_intake_context,
    )
    from validate_message import _parse_simple_yaml

    def _parse(raw: bytes, path: Path) -> Dict[str, Any]:
        return _parse_simple_yaml(raw.decode("utf-8"))

    context = receiver_intake_context(
        project_dir / "agents" / sender,
        receiver=sender,
        project=project_dir.name,
        oacp_dir=str(project_dir.parent.parent),
    )
    needle = parent_id.encode("utf-8", "surrogateescape")
    for subdir in ("inbox", "inbox/archive", "outbox"):
        search_dir = project_dir / "agents" / sender / subdir
        if not search_dir.is_dir():
            continue
        for yaml_file in search_dir.glob("*.yaml"):
            try:
                if not yaml_file.is_file():
                    continue  # reading a named pipe would not end
                if subdir != "outbox":
                    read = read_verified_inbox_message(
                        yaml_file, context, _parse,
                        containing=needle if subdir == "inbox/archive" else b"",
                    )
                    if read["held"] or read["data"] is None:
                        continue
                    data = read["data"]
                else:
                    data = _parse_simple_yaml(
                        yaml_file.read_text(encoding="utf-8")
                    )
                if str(data.get("id", "")).strip() == parent_id:
                    result: Dict[str, str] = {}
                    conv_id = str(data.get("conversation_id", "")).strip()
                    if conv_id:
                        result["conversation_id"] = conv_id
                    return result
            except Exception:
                continue
    return None


def build_message_dict(
    sender: str,
    recipient: Any,  # str or list of str
    msg_type: str,
    subject: str,
    body: str,
    priority: str = "P2",
    related_pr: Optional[str] = None,
    related_packet: Optional[str] = None,
    conversation_id: Optional[str] = None,
    parent_message_id: Optional[str] = None,
    context_keys: Optional[str] = None,
    expires_at: Optional[str] = None,
    channel: Optional[str] = None,
    autonomy_hint: Optional[str] = None,
) -> Dict[str, Any]:
    """Build a complete message dict with auto-generated ID and timestamp."""
    msg: Dict[str, Any] = {
        "id": generate_message_id(sender),
        "from": sender,
        "to": recipient,
        "type": msg_type,
        "priority": priority,
        "created_at_utc": generate_timestamp(),
        "subject": subject,
        "body": body.rstrip("\n"),
    }

    # Optional fields — only include if provided (non-empty)
    if expires_at:
        msg["expires_at"] = expires_at
    if channel:
        msg["channel"] = channel
    if autonomy_hint:
        msg["autonomy_hint"] = autonomy_hint
    if related_packet:
        msg["related_packet"] = related_packet
    if related_pr:
        msg["related_pr"] = related_pr
    if conversation_id:
        msg["conversation_id"] = conversation_id
    if parent_message_id:
        msg["parent_message_id"] = parent_message_id
    if context_keys:
        msg["context_keys"] = context_keys.rstrip("\n")

    return msg


_YAML_RESERVED_WORDS = frozenset({
    "true", "false", "yes", "no", "on", "off", "null", "~",
    "True", "False", "Yes", "No", "On", "Off", "Null", "NULL",
    "TRUE", "FALSE", "YES", "NO", "ON", "OFF",
    "y", "Y", "n", "N",  # booleans to some YAML 1.1 readers, though not to PyYAML
})

# What somebody typed freely stays text only if no YAML reader can take it for a
# number, a date or a merge key.
_FREE_TEXT_FIELDS = frozenset({"subject", "body", "context_keys"})
_PLAIN_TEXT_RE = re.compile(r"[A-Za-z][^\t]*")


# What a plain or block scalar cannot carry: YAML readers take some of these for
# line breaks, which would let quoted text add fields of its own to a message,
# and refuse the rest.
_UNPRINTABLE_RE = re.compile(
    "[^\\t\\n\\x20-\\x7e\\xa0-\\u2027\\u202a-\\ud7ff\\ue000-\\ufefe\\uff00-\\ufffd"
    "\\U00010000-\\U0010ffff]"
)


def _yaml_quoted(value: str) -> str:
    """*value* as one double-quoted line that reads back as the same text."""
    text = json.dumps(value, ensure_ascii=False)
    return _UNPRINTABLE_RE.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def _fits_block(value: str) -> bool:
    """True when a `|` block reads back as *value* (but for final newlines)."""
    if _UNPRINTABLE_RE.search(value):
        return False
    # The first line with text sets the indentation of the whole block.
    first = next((line for line in value.split("\n") if line.strip(" ")), "")
    return bool(first) and not first.startswith((" ", "\t")) and not any(
        line and not line.strip(" ") for line in value.split(first, 1)[0].split("\n")
    )


def _yaml_escape_scalar(value: str, *, free: bool = False) -> str:
    """Quote a scalar value if it contains YAML-special characters."""
    if not value:
        return '""'
    if "\t" in value or (free and not _PLAIN_TEXT_RE.fullmatch(value)):
        return _yaml_quoted(value)
    if _UNPRINTABLE_RE.search(value) or value[0] in "!=~\t" or value.startswith("..."):
        return _yaml_quoted(value)
    # Newlines in scalar fields must be escaped
    if "\n" in value:
        escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
        return f'"{escaped}"'
    # YAML reserved bare words need quoting
    if value in _YAML_RESERVED_WORDS:
        return f'"{value}"'
    # Quote if contains characters that need escaping
    needs_quoting = any(
        c in value for c in (":", "#", "{", "}", "[", "]", ",", "&", "*", "?", "|", ">", "'", '"', "%", "@", "`")
    )
    if needs_quoting or value.startswith(("-", " ")) or value != value.strip():
        # Use double quotes with minimal escaping
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def render_yaml(data: Dict[str, Any]) -> str:
    """Render message dict as YAML string with canonical field order.

    Uses block scalars (|) for multi-line body and context_keys fields.
    Supports list values for 'to' field (broadcast).
    Stdlib-only — no PyYAML dependency.

    Refuses authentication fields: a signed message is produced by rendering
    the unsigned payload once and appending the auth trailer to those exact
    bytes (message_signing.append_auth_trailer). Re-rendering signed content
    would silently strip or corrupt the signature, so it fails loudly here.
    """
    auth_keys = sorted(k for k in data if k == "auth" or k.startswith("sig_"))
    if auth_keys:
        raise ValueError(
            "render_yaml() cannot render authentication field(s) "
            f"{', '.join(auth_keys)} — sign by appending to the rendered "
            "bytes (see scripts/message_signing.py), never re-render"
        )

    lines: List[str] = []

    for key in FIELD_ORDER:
        if key not in data:
            continue
        value = data[key]

        # Handle list values (e.g., broadcast 'to' field)
        if isinstance(value, list):
            items = ", ".join(_yaml_escape_scalar(str(v)) for v in value)
            lines.append(f"{key}: [{items}]")
        elif (
            key in BLOCK_SCALAR_FIELDS and isinstance(value, str) and "\n" in value
            and _fits_block(value)
        ):
            # Block scalar for multi-line content
            lines.append(f"{key}: |")
            for content_line in value.split("\n"):
                lines.append(f"  {content_line}")
        else:
            str_value = str(value) if value is not None else ""
            free = key in _FREE_TEXT_FIELDS
            lines.append(f"{key}: {_yaml_escape_scalar(str_value, free=free)}")

    # Trailing newline
    return "\n".join(lines) + "\n"


def _check_reads_back(message: Dict[str, Any], rendered: str) -> None:
    """Refuse to sign or send YAML that says something else than *message*.

    The recipient acts on what the file parses to, under the sender's name.
    """
    from validate_message import MessageValidationError, _load_message

    for key, value in message.items():
        try:  # half a surrogate pair is how Python passes on a byte that is no text
            "".join(map(str, value if isinstance(value, list) else [value])).encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError(f"this text cannot be sent: field {key!r} is not valid UTF-8") from exc
    try:
        found = _load_message(rendered)
    except (MessageValidationError, ValueError) as exc:
        raise ValueError("this text cannot be sent: it does not form a readable message") from exc
    for key in sorted(set(message) | set(found)):
        meant, read = message.get(key), found.get(key)
        if (key in message) != (key in found):
            same = False
        elif isinstance(meant, list):
            same = isinstance(read, list) and [str(v) for v in read] == [str(v) for v in meant]
        else:
            meant = "" if meant is None else str(meant)
            read = "" if read is None else str(read)
            if key in BLOCK_SCALAR_FIELDS:  # a block ends with one newline
                meant, read = meant.rstrip("\n"), read.rstrip("\n")
            same = meant == read
        if not same:
            raise ValueError(f"this text cannot be sent: field {key!r} would not read back the same")


class OutboxNotWritten(OSError):
    """The message has arrived; only the sender's own copy is missing."""

    def __init__(self, inbox_path: Path, cause: OSError) -> None:
        super().__init__(f"the message was delivered, but its outbox copy was not kept: {cause}")
        self.inbox_path = inbox_path


def _unused_filename(
    directories: Iterable[Path], sender: str, msg_type: str, suffix: Optional[str]
) -> str:
    """A file name that overwrites no message: the random part is short."""
    places = [place for path in directories for place in (path, path / "archive")]
    while True:
        filename = generate_filename(sender, msg_type, suffix)
        if not any(os.path.lexists(place / filename) for place in places):
            return filename


def write_message_files(
    project_dir: Path,
    sender: str,
    recipient: str,
    msg_type: str,
    yaml_content: str,
    suffix: Optional[str] = None,
) -> Tuple[Path, Path]:
    """Write YAML to recipient's inbox and sender's outbox.

    Creates directories if they don't exist. Returns (inbox_path, outbox_path).
    """
    inbox_dir = project_dir / "agents" / recipient / "inbox"
    outbox_dir = project_dir / "agents" / sender / "outbox"

    inbox_dir.mkdir(parents=True, exist_ok=True)
    outbox_dir.mkdir(parents=True, exist_ok=True)

    filename = _unused_filename((inbox_dir, outbox_dir), sender, msg_type, suffix)
    inbox_path = inbox_dir / filename
    outbox_path = outbox_dir / filename

    _atomic_write_text(inbox_path, yaml_content)
    try:
        _atomic_write_text(outbox_path, yaml_content)
    except OSError as exc:
        raise OutboxNotWritten(inbox_path, exc) from exc

    return inbox_path, outbox_path


def write_broadcast_files(
    project_dir: Path,
    sender: str,
    recipients: List[str],
    msg_type: str,
    yaml_content: str,
    suffix: Optional[str] = None,
) -> Tuple[List[Path], Path]:
    """Write YAML to each recipient's inbox and a single sender outbox copy.

    Returns (list_of_inbox_paths, outbox_path). An error after the first
    delivery names who has the message: sent to all again, they get it twice.
    """
    inboxes = [project_dir / "agents" / recipient / "inbox" for recipient in recipients]
    outbox_dir = project_dir / "agents" / sender / "outbox"
    filename = _unused_filename((outbox_dir, *inboxes), sender, msg_type, suffix)
    outbox_dir.mkdir(parents=True, exist_ok=True)
    outbox_path = outbox_dir / filename
    _atomic_write_text(outbox_path, yaml_content)

    inbox_paths: List[Path] = []

    def reached(inbox_dir: Path) -> bool:
        # Two names can lead to one inbox. The message itself proves nothing:
        # its receiver may have archived it by now.
        return any(_same_folder(inbox_dir, path.parent) for path in inbox_paths)

    for inbox_dir in inboxes:
        inbox_path = inbox_dir / filename
        try:
            if not reached(inbox_dir):
                inbox_dir.mkdir(parents=True, exist_ok=True)
                _atomic_write_text(inbox_path, yaml_content)
        except OSError as exc:
            if not inbox_paths:
                raise
            names: Dict[bool, List[str]] = {True: [], False: []}
            for name, inbox in zip(recipients, inboxes):
                names[reached(inbox)].append(name)
            raise OSError(
                f"delivered to {', '.join(names[True])}, but not to "
                f"{', '.join(names[False])}: {exc}; send it again only to "
                "those it did not reach"
            ) from exc
        inbox_paths.append(inbox_path)

    return inbox_paths, outbox_path


def _same_folder(one: Path, other: Path) -> bool:
    try:
        return one == other or os.path.samefile(one, other)
    except OSError:
        return False


def _atomic_write_text(path: Path, content: str) -> None:
    """Write content via a same-directory temp file, then atomically replace.

    Writes in binary mode: signed messages are byte artifacts, and text-mode
    newline translation (e.g. LF -> CRLF on Windows) after the signature was
    computed would invalidate it (byte covenant).
    """
    temp_name = f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(3)}"
    temp_path = path.with_name(temp_name)
    try:
        temp_path.write_bytes(content.encode("utf-8"))
        os.replace(temp_path, path)
    finally:
        try:
            if temp_path.exists():
                temp_path.unlink()
        except OSError:
            pass


def _parse_status_yaml(raw: str) -> Optional[str]:
    """Extract the 'status' field value from a status.yaml file.

    Uses PyYAML if available, falls back to regex extraction.
    Returns the status field value (lowercased) or None if not found.
    """
    try:
        import yaml  # type: ignore

        from _oacp_yaml import bounded, too_much

        # The recipient wrote it, and must not be able to hold up who writes to them.
        loaded = yaml.load(raw, Loader=bounded(yaml.SafeLoader))
        if isinstance(loaded, dict):
            val = loaded.get("status")
            if val is not None:
                return str(val).strip().lower()
        return None
    except ImportError:
        pass
    except Exception as exc:
        if too_much(exc):
            return None

    # Regex fallback: match top-level "status: <value>" line
    m = re.match(r"^status:\s*(.+)$", raw, re.MULTILINE)
    if m:
        value = m.group(1).strip()
        # Strip surrounding quotes
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        return value.strip().lower()
    return None


def _check_recipient_status(project_dir: Path, recipient: str, priority: str) -> Optional[str]:
    """Check if recipient has a status.yaml indicating offline. Returns warning string or None."""
    status_path = project_dir / "agents" / recipient / "status.yaml"
    if not status_path.is_file():
        return None
    try:
        from message_verify import read_status_bounded

        status_value = _parse_status_yaml(read_status_bounded(status_path))
        if status_value == "offline":
            if priority == "P0":
                return f"WARNING: P0 message to OFFLINE agent '{recipient}' — consider out-of-band notification!"
            return f"Note: agent '{recipient}' appears offline"
    except Exception:
        pass
    return None


def _load_signing_config(project_dir: Path, sender: str) -> Dict[str, Any]:
    """Read the sender's `signing:` config block from agents/<sender>/config.yaml.

    Returns {} when the config file or the block is absent — senders without
    the knob behave exactly as before (sign_messages defaults off). A config
    that EXISTS but cannot be read/parsed, or a signing block with wrong
    types, fails loudly: signing intent must never silently downgrade to
    unsigned, and a stray quoted "false" must never enable signing.
    """
    config_path = project_dir / "agents" / sender / "config.yaml"
    if not config_path.is_file():
        return {}
    try:
        import yaml  # type: ignore # noqa: F401 - availability probe only
    except ImportError:  # pragma: no cover - PyYAML is an install dependency
        return {}
    # Authorized policy read: whether a send signs is policy, so the config
    # that decides it must itself be authorized (a tampered or
    # stripped-when-enrolled config fails the send, it never silently
    # downgrades signing intent).
    import policy_signing

    try:
        loaded, _policy_auth, _raw = policy_signing.load_authorized_policy(
            config_path,
            project_dir.parent.parent,
            receiver=sender,
            kind=policy_signing.POLICY_KIND_RECEIVER_CONFIG,
            project=project_dir.name,
        )
    except policy_signing.PolicyAuthError as exc:
        raise ValueError(
            f"cannot read sender config {config_path}: {exc} — refusing to "
            "guess signing intent"
        ) from exc
    if not loaded:
        return {}
    signing = loaded.get("signing")
    if signing is None:
        return {}
    if not isinstance(signing, dict):
        raise ValueError(f"{config_path}: signing block must be a mapping")
    sign_messages = signing.get("sign_messages", False)
    if not isinstance(sign_messages, bool):
        raise ValueError(
            f"{config_path}: signing.sign_messages must be a boolean, "
            f"got {sign_messages!r}"
        )
    kid = signing.get("kid")
    if kid is not None and (not isinstance(kid, str) or not kid):
        raise ValueError(
            f"{config_path}: signing.kid must be a non-empty string, got {kid!r}"
        )
    return signing


def _sign_rendered_message(
    yaml_content: str, sender: str, oacp_dir: Path, kid: Optional[str] = None
) -> Tuple[str, List[str]]:
    """Sign the exact rendered bytes and return (signed_content, kids).

    Render-unsigned once → append the auth trailer once → the caller performs
    the same atomic write as unsigned messages. Raises on missing keys or a
    missing crypto backend — a send that requested signing never silently
    falls back to unsigned.
    """
    from message_signing import load_signers, sign_and_append

    signers = load_signers(sender, oacp_dir, kid=kid)
    payload = yaml_content.encode("utf-8")
    signed = sign_and_append(payload, signers)
    return signed.decode("utf-8"), [s.kid for s in signers]


def _unknown_name_warnings(project_dir: Path, recipients: Iterable[str]) -> List[str]:
    """What to say about a project or recipients that do not exist yet.

    A mistyped name creates a workspace or an inbox that nobody reads. In a
    home without any project there is no name to mistype.
    """
    projects, project = project_dir.parent, project_dir.name
    if not projects.is_dir():
        return []
    if not project_dir.is_dir():
        return [
            f"WARNING: project {project!r} did not exist under {projects} and was created "
            "without agents, so nobody reads this message. If the name is right, move "
            f"{project_dir} away and set the project up with `oacp init` before you send again."
        ]
    return [
        f"WARNING: {name!r} is not an agent of {project!r} here; "
        f"add it with: oacp agent add {project} {name}"
        for name in recipients if not (project_dir / "agents" / name).is_dir()
    ]


def send_message(
    project: str,
    sender: str,
    recipient: str,
    msg_type: str,
    subject: str,
    body: str,
    priority: str = "P2",
    related_pr: Optional[str] = None,
    related_packet: Optional[str] = None,
    conversation_id: Optional[str] = None,
    parent_message_id: Optional[str] = None,
    context_keys: Optional[str] = None,
    suffix: Optional[str] = None,
    oacp_dir: Optional[Path] = None,
    dry_run: bool = False,
    expires_at: Optional[str] = None,
    channel: Optional[str] = None,
    in_reply_to: Optional[str] = None,
    autonomy_hint: Optional[str] = None,
    sign: Optional[bool] = None,
) -> Dict[str, Any]:
    """Orchestrate message building, validation, rendering, and writing.

    recipient can be a single name or comma-separated list for broadcast.
    Returns a report dict with message details and file paths (or dry-run info).
    Raises ValueError for validation errors.

    sign=None defers to the sender's `signing.sign_messages` config knob
    (default off — v0.4.0 ships sender signing config-gated until the trust
    root lands); sign=True forces signing for this send.
    """
    if oacp_dir is None:
        from _oacp_env import resolve_oacp_home

        oacp_dir = resolve_oacp_home()
    else:
        oacp_dir = Path(oacp_dir).expanduser()

    # Parse recipient(s)
    recipients_list = list(dict.fromkeys(r.strip() for r in recipient.split(",") if r.strip()))
    is_broadcast = len(recipients_list) > 1

    # Validate agent names don't contain path traversal components
    for name, label in [(sender, "sender")] + [(r, "recipient") for r in recipients_list]:
        if name in (".", "..") or "/" in name or "\\" in name:
            raise ValueError(f"{label} name must not be a path component: {name!r}")

    # Validate suffix is safe for filenames
    if suffix and not _SAFE_SUFFIX_RE.fullmatch(suffix):
        raise ValueError(
            f"suffix must match [A-Za-z0-9._-]{{1,64}}, got: {suffix!r}"
        )

    project_dir = oacp_dir / "projects" / project

    # Handle --in-reply-to: search for parent message to inherit conversation_id
    warnings: List[str] = []
    if in_reply_to:
        parent_message_id = in_reply_to
        parent_info = find_parent_message(project_dir, sender, in_reply_to)
        if parent_info is not None:
            if not conversation_id and parent_info.get("conversation_id"):
                conversation_id = parent_info["conversation_id"]
        else:
            warnings.append(
                f"WARNING: parent message '{in_reply_to}' not found in {sender}'s inbox, archive or outbox "
                f"— thread may be broken! A new conversation_id will be generated."
            )
            if not conversation_id:
                conversation_id = generate_conversation_id(sender)

    if not parent_message_id and not conversation_id:
        conversation_id = generate_conversation_id(sender)

    # Determine the 'to' value for the message dict
    to_value: Any = recipients_list if is_broadcast else recipients_list[0]

    # Build the message dict
    msg = build_message_dict(
        sender=sender,
        recipient=to_value,
        msg_type=msg_type,
        subject=subject,
        body=body,
        priority=priority,
        related_pr=related_pr,
        related_packet=related_packet,
        conversation_id=conversation_id,
        parent_message_id=parent_message_id,
        context_keys=context_keys,
        expires_at=expires_at,
        channel=channel,
        autonomy_hint=autonomy_hint,
    )
    msg["id"] = unused_message_id(project_dir, sender)

    # Validate
    errors = validate_message_dict(msg)
    if errors:
        raise ValueError("; ".join(errors))

    # Render YAML
    yaml_content = render_yaml(msg)

    _check_reads_back(msg, yaml_content)

    # Sign-on-send: render-unsigned once → append auth trailer once → the
    # atomic write below ships those exact bytes (byte covenant).
    signing_cfg = _load_signing_config(project_dir, sender)
    sign_enabled = (
        signing_cfg.get("sign_messages", False) if sign is None else sign
    )
    signed_kids: List[str] = []
    if sign_enabled:
        yaml_content, signed_kids = _sign_rendered_message(
            yaml_content, sender, oacp_dir, kid=signing_cfg.get("kid")
        )

    # Check recipient status for P0 warnings
    for r in recipients_list:
        status_warning = _check_recipient_status(project_dir, r, priority)
        if status_warning:
            warnings.append(status_warning)
    if not dry_run:
        warnings += _unknown_name_warnings(project_dir, recipients_list)

    report: Dict[str, Any] = {
        "message_id": msg["id"],
        "from": sender,
        "to": recipients_list if is_broadcast else recipients_list[0],
        "type": msg_type,
        "priority": priority,
        "subject": subject,
        "created_at_utc": msg["created_at_utc"],
        "dry_run": dry_run,
    }
    if signed_kids:
        report["signed"] = True
        report["kids"] = signed_kids
    if warnings:
        report["warnings"] = warnings

    if dry_run:
        report["yaml"] = yaml_content
        return report

    # Write files
    if is_broadcast:
        inbox_paths, outbox_path = write_broadcast_files(
            project_dir=project_dir,
            sender=sender,
            recipients=recipients_list,
            msg_type=msg_type,
            yaml_content=yaml_content,
            suffix=suffix,
        )
        report["inbox_paths"] = [str(p) for p in inbox_paths]
        report["outbox_path"] = str(outbox_path)
    else:
        try:
            inbox_path, outbox_path = write_message_files(
                project_dir=project_dir,
                sender=sender,
                recipient=recipients_list[0],
                msg_type=msg_type,
                yaml_content=yaml_content,
                suffix=suffix,
            )
            report["outbox_path"] = str(outbox_path)
        except OutboxNotWritten as exc:
            # Reported as a failure, it would be sent a second time.
            inbox_path = exc.inbox_path
            report["outbox_path"] = None
            report.setdefault("warnings", []).append(f"WARNING: {exc}; do not send it again")
        report["inbox_path"] = str(inbox_path)

    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compose and send a protocol-compliant agent inbox message.",
        epilog=(
            "Reference: docs/protocol/inbox_outbox.md\n\n"
            "Sender resolution order: --from, OACP_AGENT, AGENT_NAME, project agent card runtime match.\n"
            "Card runtime fallback checks OACP_RUNTIME and runtime-specific environment markers.\n"
            "Suggested channels: brainstorm, review, deploy, incident\n"
            "(Channels are free-text — these are hints, not enforced.)\n\n"
            "Handoff bodies are validated by their owning workflow before side effects.\n"
            "Use --body-file with the handoff format supplied by the owning workflow."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("project", help="Agent hub project name")
    parser.add_argument(
        "--from",
        dest="sender",
        default=None,
        help="Sender agent name (optional if inferred from OACP_AGENT, AGENT_NAME, or agent cards)",
    )
    parser.add_argument(
        "--to",
        dest="recipient",
        required=True,
        help="Recipient agent name (comma-separated for broadcast, e.g. 'claude,gemini')",
    )
    parser.add_argument(
        "--type",
        dest="msg_type",
        required=True,
        choices=sorted(ALLOWED_TYPES),
        help="Message type",
    )
    parser.add_argument("--subject", required=True, help="Message subject line")
    parser.add_argument("--body", default=None, help="Message body (inline)")
    parser.add_argument(
        "--body-file",
        default=None,
        help="Read body from file (use '-' for stdin)",
    )
    parser.add_argument(
        "--priority",
        default="P2",
        choices=sorted(ALLOWED_PRIORITIES),
        help="Priority level (default: P2)",
    )
    parser.add_argument("--related-pr", default=None, help="Related PR number")
    parser.add_argument("--related-packet", default=None, help="Related packet ID")
    parser.add_argument("--conversation-id", default=None, help="Conversation thread ID")
    parser.add_argument("--parent-message-id", default=None, help="Parent message ID for threading")
    parser.add_argument(
        "--in-reply-to",
        default=None,
        help="Parent message ID — auto-inherits conversation_id from parent (searches sender inbox, archive and outbox)",
    )
    parser.add_argument("--context-keys", default=None, help="Context keys (inline)")
    parser.add_argument(
        "--context-keys-file",
        default=None,
        help="Read context keys from file",
    )
    parser.add_argument(
        "--expires",
        default=None,
        help="Message expiry duration (e.g. '1h', '2d', '30m') — sets expires_at field",
    )
    parser.add_argument(
        "--channel",
        default=None,
        help="Channel tag (free-text, e.g. 'review', 'deploy', 'brainstorm', 'incident')",
    )
    parser.add_argument(
        "--autonomy-hint",
        default=None,
        help=(
            "Advisory receiver autonomy hint "
            f"(valid: {', '.join(sorted(ALLOWED_AUTONOMY_HINTS))})"
        ),
    )
    parser.add_argument(
        "--sign",
        action="store_true",
        default=None,
        help=(
            "Sign this message (detached-JWS auth trailer). Default follows the "
            "sender's signing.sign_messages config knob (off). Requires a key "
            "from `oacp trust keygen` and the 'oacp-cli[crypto]' extra."
        ),
    )
    parser.add_argument("--suffix", default=None, help="Filename disambiguator suffix")
    parser.add_argument(
        "--oacp-dir",
        default=None,
        help="Override OACP home directory (default: $OACP_HOME or ~/oacp)",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print YAML, don't write files")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Output result as JSON")
    parser.add_argument("--quiet", action="store_true", help="Suppress success output")

    args = parser.parse_args()
    if args.oacp_dir:
        from _oacp_env import resolve_oacp_home

        oacp_dir = resolve_oacp_home(args.oacp_dir)
    else:
        oacp_dir = None

    try:
        sender = infer_sender(args.project, args.sender, oacp_dir=oacp_dir)
    except ValueError as exc:
        _emit_error(str(exc), json_output=args.json_output)
        return 2

    # Resolve body
    try:
        body = resolve_body(args.body, args.body_file)
    except ValueError as exc:
        _emit_error(str(exc), json_output=args.json_output)
        return 2

    # Resolve context keys from file if provided
    context_keys = args.context_keys
    if args.context_keys_file:
        ck_path = Path(args.context_keys_file)
        if not ck_path.is_file():
            _emit_error(
                f"context-keys file not found: {args.context_keys_file}",
                json_output=args.json_output,
            )
            return 2
        try:
            context_keys = ck_path.read_text(encoding="utf-8-sig").rstrip("\n")
        except (OSError, UnicodeDecodeError) as exc:
            _emit_error(
                f"cannot read context-keys file {args.context_keys_file}: {exc}",
                json_output=args.json_output,
            )
            return 2

    # Parse --expires into ISO 8601 expires_at
    expires_at = None
    if args.expires:
        try:
            expires_at = parse_duration_to_expires(args.expires)
        except ValueError as exc:
            _emit_error(str(exc), json_output=args.json_output)
            return 2

    # Send
    try:
        report = send_message(
            project=args.project,
            sender=sender,
            recipient=args.recipient,
            msg_type=args.msg_type,
            subject=args.subject,
            body=body,
            priority=args.priority,
            related_pr=args.related_pr,
            related_packet=args.related_packet,
            conversation_id=args.conversation_id,
            parent_message_id=args.parent_message_id,
            context_keys=context_keys,
            suffix=args.suffix,
            oacp_dir=oacp_dir,
            dry_run=args.dry_run,
            expires_at=expires_at,
            channel=args.channel,
            in_reply_to=args.in_reply_to,
            autonomy_hint=args.autonomy_hint,
            sign=args.sign,
        )
    except (OSError, ValueError, SigningUnavailableError) as exc:
        _emit_error(str(exc), json_output=args.json_output)
        return 1

    # Print warnings
    for warning in report.get("warnings", []):
        print(warning, file=sys.stderr)

    # Output
    if args.json_output:
        print(json.dumps(report, indent=2))
    elif args.dry_run:
        print(report["yaml"], end="")
    elif not args.quiet:
        print(f"OK: {report['message_id']}")
        if "inbox_paths" in report:
            for p in report["inbox_paths"]:
                print(f"  inbox:  {p}")
        elif "inbox_path" in report:
            print(f"  inbox:  {report['inbox_path']}")
        print(f"  outbox: {report['outbox_path']}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
