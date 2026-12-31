#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""oacp_watch.py — Emit inbox delta events, once or as messages land.

Usage:
    oacp_watch.py --agent <name> --project <project> [--project <project> ...] [--json]
    oacp_watch.py --agent <name> --all-projects [--json]
    oacp_watch.py --agent <name> --project <project> --follow [--json]

Without --follow, one scan and exit. With --follow, a foreground process that
prints each event when the message lands and ends with whatever started it.

Exit codes:
    0 — scan completed successfully, or --follow was stopped or lost its reader
    1 — validation, scan or output failure
    2 — command-line usage error (argparse)
"""

from __future__ import annotations

import argparse
import errno
import glob
import json
import os
import re
import select
import signal
import stat
import sys
import time
from contextlib import (
    contextmanager, nullcontext, redirect_stderr, redirect_stdout, suppress,
)
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence

from _oacp_env import resolve_oacp_home
from _oacp_notify import BACKSTOP_INTERVAL, InboxWatcher, OwnerGuard
from oacp_inbox import _parse_yaml_mapping_bytes, _preview_fields, sanitize_text


STATE_VERSION = 1

# How long one run waits for other watchers that use the same position files.
LOCK_TIMEOUT = 10.0

# --follow scans when a message lands. It also scans this often regardless, which
# bounds a missed event and applies config changes such as a new verify mode.
RESCAN_INTERVAL = 60.0

# What a --follow that has to end still waits for its reader or for another watcher.
STOP_GRACE = 0.5

_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_STATE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


def _parse_since(spec: str, *, now: float) -> float:
    """Parse a --since spec to an epoch timestamp.

    Accepts: 'now', 'epoch', duration like '30s' / '5m' / '2h' / '7d',
    or an ISO 8601 timestamp (trailing 'Z' allowed; naive timestamps treated as UTC).
    """
    if spec == "now":
        return now
    if spec == "epoch":
        return 0.0
    if (
        len(spec) >= 2
        and spec[-1] in _DURATION_UNITS
        and spec[:-1].isdigit()
    ):
        return now - int(spec[:-1]) * _DURATION_UNITS[spec[-1]]
    try:
        normalized = spec[:-1] + "+00:00" if spec.endswith("Z") else spec
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"--since: cannot parse {spec!r} "
            "(use 'now', 'epoch', a duration like '30s'/'5m'/'2h'/'7d', or an ISO 8601 timestamp)"
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


@dataclass(frozen=True)
class WatchTarget:
    project: str
    agent: str
    inbox_dir: Path
    state_file: Path
    state_id: Optional[str] = None


def _message_metadata(
    path: Path,
    verification: Dict[str, Any],
) -> Dict[str, str]:
    """State for one inbox message, verify-before-parse.

    The watcher surfaces from/type/subject/priority into events consumed
    by agent runtimes, so it honors the same receive contract as the
    lister: under ``enforce`` an unverified message becomes a HELD event
    built from the filename only — none of its (attacker-controlled)
    fields are parsed or surfaced.
    """
    from message_verify import read_verified_inbox_message

    read = read_verified_inbox_message(
        path, verification, _parse_yaml_mapping_bytes
    )
    if read["raw"] is None or (read["data"] is None and not read["held"]):
        raise ValueError(read["error"] or f"unreadable message: {path}")
    if read["held"]:
        return {
            "file": path.name,
            "from": "?",
            "type": "?",
            "subject": "(held: unverified under enforce)",
            "priority": "?",
            "auth": read["auth"]["status"],
        }
    metadata = {"file": path.name, **_preview_fields(read["data"])}
    if read["auth"] is not None:
        metadata["auth"] = read["auth"]["status"]
    return metadata


def _error_event(
    project: Optional[str],
    agent: str,
    *,
    error: str,
    file: Optional[str] = None,
    path: Optional[Path] = None,
) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
        "event": "error",
        "project": project,
        "agent": agent,
        "error": error,
    }
    if file is not None:
        payload["file"] = file
    if path is not None:
        payload["path"] = str(path)
    return payload


class _OutputClosed(Exception):
    """Nobody can read what this command prints any more."""


def _print_line(text: str) -> None:
    if sys.stdout is None:  # started with stdout closed, where print() does nothing
        raise _OutputClosed("stdout is closed")
    try:
        try:
            print(text)
        except UnicodeEncodeError:
            encoding = sys.stdout.encoding or "ascii"
            print(text.encode(encoding, "backslashreplace").decode(encoding))
    except OSError as exc:
        raise _OutputClosed(str(exc)) from exc


def _flush_output() -> None:
    if sys.stdout is None:
        return
    try:
        sys.stdout.flush()
    except OSError as exc:
        raise _OutputClosed(str(exc)) from exc


def _discard_output() -> None:
    """Keep the interpreter's own flush at exit from failing again."""
    if sys.stdout is not None:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def _emit_event(event: Dict[str, Any], *, json_output: bool) -> None:
    if json_output:
        _print_line(json.dumps(event, sort_keys=True))
    else:
        def field(value: Any, *, filename: bool = False) -> str:
            text = sanitize_text(value)
            pattern = r"[A-Za-z0-9._-]+\.yaml" if filename else r"[A-Za-z0-9._-]+"
            return text if re.fullmatch(pattern, text) else json.dumps(text)

        subject = sanitize_text(event.get("subject", ""))
        _print_line(
            " ".join(
                str(part)
                for part in (
                    sanitize_text(event["event"].upper()),
                    f"project={field(event.get('project'))}",
                    f"agent={field(event.get('agent'))}",
                    f"file={field(event.get('file', '-'), filename=True)}",
                    f"type={field(event.get('type', '-'))}",
                    f"priority={field(event.get('priority', '-'))}",
                    subject,
                )
                if part
            )
        )


def _emit_error(event: Dict[str, Any], *, json_output: bool) -> None:
    location = event.get("path") or event.get("file") or "(unknown)"
    print(f"ERROR: {sanitize_text(location)}: {sanitize_text(event['error'])}", file=sys.stderr)
    if json_output:
        with suppress(_OutputClosed):  # it is on stderr
            _print_line(json.dumps(event, sort_keys=True))


def _discover_all_projects(oacp_root: Path, agent: str) -> List[str]:
    projects_dir = oacp_root / "projects"
    if not projects_dir.is_dir():
        return []
    return sorted(
        project_dir.name
        for project_dir in projects_dir.iterdir()
        if (
            project_dir.is_dir()
            and (project_dir / "agents" / agent / "inbox").is_dir()
        )
    )


def _watch_state_file(project_dir: Path, agent: str, state_id: Optional[str]) -> Path:
    state_name = f"{agent}.json" if state_id is None else f"{agent}.{state_id}.json"
    return project_dir / "state" / "watch" / state_name


def _resolve_targets(
    *,
    projects: Optional[List[str]],
    all_projects: bool,
    agent: str,
    oacp_root: Path,
    state_id: Optional[str] = None,
) -> tuple[List[WatchTarget], List[Dict[str, Any]]]:
    errors: List[Dict[str, Any]] = []
    if all_projects:
        project_names = _discover_all_projects(oacp_root, agent)
        if not project_names:
            errors.append(
                _error_event(
                    None,
                    agent,
                    error=(
                        f"no projects found with inbox path "
                        f"{oacp_root / 'projects' / '*' / 'agents' / agent / 'inbox'}"
                    ),
                )
            )
            return [], errors
    else:
        project_names = list(dict.fromkeys(projects or ()))

    targets: List[WatchTarget] = []
    for project in project_names:
        project_dir = oacp_root / "projects" / project
        agent_dir = project_dir / "agents" / agent
        inbox_dir = agent_dir / "inbox"
        if not project_dir.is_dir():
            missing = project_dir
            error = f"project '{project}' not found under {oacp_root / 'projects'}"
        elif not agent_dir.is_dir():
            missing = agent_dir
            error = f"agent '{agent}' not found in project '{project}'"
        elif not inbox_dir.is_dir():
            missing = inbox_dir
            error = f"inbox directory not found: {inbox_dir}"
        else:
            targets.append(WatchTarget(
                project=project,
                agent=agent,
                inbox_dir=inbox_dir,
                state_file=_watch_state_file(project_dir, agent, state_id),
                state_id=state_id,
            ))
            continue
        errors.append(_error_event(project, agent, error=error, path=missing))
    return targets, errors


def _load_state(state_file: Path) -> tuple[Dict[str, Any], bool]:
    """Return (state, existed). `existed` is False for first-run targets."""
    if not state_file.is_file():
        return {"version": STATE_VERSION, "messages": {}}, False
    data = json.loads(state_file.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("state file root must be a JSON object")
    messages = data.get("messages", {})
    if not isinstance(messages, dict):
        raise ValueError("state file 'messages' must be a JSON object")
    normalized: Dict[str, Dict[str, str]] = {}
    for file_name, metadata in messages.items():
        if isinstance(metadata, dict):
            normalized[str(file_name)] = {
                key: str(value) for key, value in metadata.items()
            }
    return (
        {"version": int(data.get("version", STATE_VERSION)), "messages": normalized},
        True,
    )


def _write_state(
    state_file: Path,
    payload: Dict[str, Any],
    announce: Callable[[], None] = lambda: None,
) -> None:
    """Save the position, with *announce* run just before it takes effect.

    The new position is on disk before anything is announced, so a full disk
    announces nothing. It counts only after the announcement got out, so a
    watcher that is stopped in between repeats a message and never loses one.
    """
    state_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = state_file.with_suffix(".json.tmp")
    tmp_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    announce()
    tmp_path.replace(state_file)


def _lock_path(state_file: Path) -> Path:
    return state_file.with_name(state_file.name + ".lock")


def _lease_path(state_file: Path) -> Path:
    return state_file.with_name(state_file.name + ".follow")


@contextmanager
def _locked_state(
    state_file: Path,
    *,
    timeout: float,
    required: bool = False,
    give_up: Callable[[], bool] = lambda: False,
) -> Iterator[bool]:
    """Keep other watchers off this position file; TimeoutError if one stays on it.

    Where no lock can be taken (no flock on this system or file system, or a
    lock file of another user), a scan goes on without one and gets False. With
    *required*, as for deleting the file, that is an OSError.
    """
    lock_path = _lock_path(state_file)
    deadline = time.monotonic() + timeout
    fd: Optional[int] = None
    locked = False
    try:
        while not locked:
            try:
                import fcntl

                state_file.parent.mkdir(parents=True, exist_ok=True)
                fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o666)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if not os.path.samestat(os.fstat(fd), os.stat(lock_path)):
                    raise FileNotFoundError(lock_path)  # pruned while we opened it
                locked = True
            except (BlockingIOError, FileNotFoundError) as exc:
                if fd is not None:
                    os.close(fd)
                    fd = None
                if give_up() or time.monotonic() >= deadline:
                    raise TimeoutError(
                        "another watcher is using this position file; give each "
                        "watcher its own --state-id"
                    ) from exc
                time.sleep(0.05)
            except (ImportError, OSError) as exc:
                if required:
                    raise OSError(f"no lock on it: {exc}") from exc
                break
        yield locked
    finally:
        if fd is not None:
            os.close(fd)


class _Leases:
    """Marks positions as in use for as long as this process follows them.

    Taken while the position is locked, as pruning checks them. A position that
    could not be marked yet is kept by looking recently used.
    """

    def __init__(self) -> None:
        self._held: Dict[Path, int] = {}
        self._unmarked: set[Path] = set()

    def take(self, state_file: Path, *, locked: bool) -> bool:
        """True once it is marked; OSError if that fails on a *locked* position.

        False when neither can be locked. There are no locks here then, and so
        nothing is pruned either, or it was a passing fault.
        """
        path = _lease_path(state_file)
        held = self._held.get(state_file)
        if held is not None:
            with suppress(OSError):
                if os.path.samestat(os.fstat(held), os.stat(path)):
                    return True  # and not a new file after someone deleted ours
        fd: Optional[int] = None
        try:
            import fcntl

            fd = os.open(path, os.O_RDONLY | os.O_CREAT, 0o666)
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except (ImportError, OSError) as exc:
            if fd is not None:
                os.close(fd)
            self._unmarked.add(state_file)
            if locked:
                raise OSError(f"cannot mark this position file as in use: {exc}") from exc
            return False
        self._held[state_file] = fd
        self._unmarked.discard(state_file)
        if held is not None:
            os.close(held)
        return True

    def keep(self) -> None:
        """To be called at least once a minute, also while a scan waits."""
        for state_file in self._unmarked:
            with suppress(OSError):
                os.utime(state_file)

    def close(self) -> None:
        while self._held:
            os.close(self._held.popitem()[1])


def _is_followed(state_file: Path) -> bool:
    try:
        import fcntl

        fd = os.open(_lease_path(state_file), os.O_RDWR)
    except ImportError:
        return True  # cannot tell
    except FileNotFoundError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return True
    finally:
        os.close(fd)
    return False


def _last_used(state_file: Path) -> float:
    """When a scan last used this position, also one that could not announce."""
    used = state_file.stat().st_mtime
    try:
        return max(used, state_file.with_suffix(".json.tmp").stat().st_mtime)
    except FileNotFoundError:
        return used


def _prune_states(target: WatchTarget, *, older_than: float) -> List[Dict[str, Any]]:
    """Delete this agent's --state-id positions that no scan used since *older_than*.

    One that a --follow process waits on is in use, however long ago it scanned.
    """
    # While it cannot mark its position, it touches it far more often than this.
    older_than = min(older_than, time.time() - RESCAN_INTERVAL)
    errors: List[Dict[str, Any]] = []
    for path in sorted(target.state_file.parent.glob(f"{glob.escape(target.agent)}.*.json")):
        try:
            if path == target.state_file or _last_used(path) >= older_than:
                continue
            with _locked_state(path, timeout=0, required=True):
                data = json.loads(path.read_text(encoding="utf-8"))
                # "bob.x.json" is bob's position x or the shared one of "bob.x".
                if (
                    not isinstance(data, dict)
                    or data.get("agent") != target.agent
                    or path.name != f"{target.agent}.{data.get('state_id')}.json"
                    or _last_used(path) >= older_than
                    or _is_followed(path)
                ):
                    continue
                path.unlink()
                path.with_suffix(".json.tmp").unlink(missing_ok=True)
                _lease_path(path).unlink(missing_ok=True)
                _lock_path(path).unlink(missing_ok=True)
        except (TimeoutError, FileNotFoundError, ValueError):
            continue  # in use, already gone, or not a position file
        except OSError as exc:
            errors.append(
                _error_event(
                    target.project,
                    target.agent,
                    error=f"failed to prune state file: {exc}",
                    path=path,
                )
            )
    return errors


def _is_gone(path: Path) -> bool:
    """True when there is no file any more, not when it can't be looked at."""
    try:
        path.stat()
    except OSError as exc:
        return exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)
    return False


def _scan_target(
    target: WatchTarget,
    oacp_dir: Optional[str] = None,
) -> tuple[Dict[str, Dict[str, str]], Dict[str, float], List[Dict[str, Any]]]:
    from message_verify import receiver_intake_context

    errors: List[Dict[str, Any]] = []
    current_messages: Dict[str, Dict[str, str]] = {}
    mtimes: Dict[str, float] = {}
    # Per-scan context: config edits (mode flips, re-signs) apply on the
    # next cycle, and an unauthorized config fails the scan closed to
    # enforce (held events) rather than parsing anything.
    verification = receiver_intake_context(
        target.inbox_dir.parent,
        receiver=target.agent,
        project=target.project,
        oacp_dir=oacp_dir,
    )
    for path in sorted(
        candidate
        for candidate in target.inbox_dir.iterdir()
        if candidate.suffix == ".yaml"
    ):
        try:
            info = path.stat()
            if not stat.S_ISREG(info.st_mode):
                continue
            metadata = _message_metadata(path, verification)
        except Exception as exc:
            if _is_gone(path):
                continue  # archived since the folder was listed
            errors.append(
                _error_event(
                    target.project,
                    target.agent,
                    error=str(exc),
                    file=path.name,
                    path=path,
                )
            )
            continue
        current_messages[path.name] = metadata
        mtimes[path.name] = info.st_mtime
    return current_messages, mtimes, errors


def _build_delta_events(
    target: WatchTarget,
    previous_messages: Dict[str, Dict[str, str]],
    current_messages: Dict[str, Dict[str, str]],
    *,
    show_archived: bool,
) -> List[Dict[str, Any]]:
    header = {"project": target.project, "agent": target.agent}
    events = [
        {"event": "new_message", **header, **current_messages[name]}
        for name in sorted(current_messages.keys() - previous_messages.keys())
    ]
    if show_archived:
        events.extend(
            {"event": "message_archived", **header, **previous_messages[name]}
            for name in sorted(previous_messages.keys() - current_messages.keys())
        )
    return events


def _process_target(
    target: WatchTarget,
    *,
    since_epoch: float,
    show_archived: bool,
    oacp_dir: Optional[str],
    json_output: bool,
    report: Callable[[Dict[str, Any]], None],
) -> bool:
    """Announce what changed in one inbox and save the position; False on an error."""
    step, path = "invalid state file", target.state_file
    try:
        previous_state, state_existed = _load_state(target.state_file)
        if state_existed:
            with suppress(OSError):  # in use, even if this scan fails later
                os.utime(target.state_file)
        step, path = "failed to read inbox", target.inbox_dir
        current_messages, mtimes, scan_errors = _scan_target(target, oacp_dir)
        for event in scan_errors:
            report(event)
        previous_messages = previous_state["messages"]
        # A file that can't be read is still in the inbox: keep what is known of it.
        for event in scan_errors:
            if event["file"] in previous_messages:
                current_messages[event["file"]] = previous_messages[event["file"]]
        payload: Dict[str, Any] = {
            "version": STATE_VERSION,
            "project": target.project,
            "agent": target.agent,
        }
        if target.state_id is not None:
            payload["state_id"] = target.state_id
        step, path = "failed to write state file", target.state_file
        if not state_existed:
            # First run for this target: seed baseline with messages whose mtime <= since.
            # NEW_MESSAGE events fire only for files newer than the cutoff.
            previous_messages = {
                file_name: current_messages[file_name]
                for file_name in current_messages
                if mtimes.get(file_name, 0.0) <= since_epoch
            }
            # Later runs must start from this baseline even if this one is stopped.
            _write_state(target.state_file, {**payload, "messages": previous_messages})
        events = _build_delta_events(
            target,
            previous_messages,
            current_messages,
            show_archived=show_archived,
        )

        def announce() -> None:
            for event in events:
                _emit_event(event, json_output=json_output)
            _flush_output()

        _write_state(
            target.state_file, {**payload, "messages": current_messages}, announce
        )
    except _OutputClosed:
        raise
    except Exception as exc:
        report(_error_event(target.project, target.agent, error=f"{step}: {exc}", path=path))
        return False
    return not scan_errors


@dataclass
class _Pass:
    """How one scan of all targets went."""

    clean: bool = True
    again: bool = False  # a position could not be locked or marked: scan soon
    lost: Optional[_OutputClosed] = None


def _process_targets(
    targets: Sequence[WatchTarget],
    *,
    since_epoch: float,
    show_archived: bool,
    oacp_dir: Optional[str],
    json_output: bool,
    report: Callable[[Dict[str, Any]], None],
    give_up: Callable[[], bool] = lambda: False,
    leases: Optional[_Leases] = None,
) -> _Pass:
    """Process one target after the other, also those after a failure."""
    result = _Pass()
    deadline = time.monotonic() + LOCK_TIMEOUT
    for target in targets:
        if leases is not None:
            leases.keep()
        try:
            # Without output the other projects still get the baseline of a first run.
            with redirect_stdout(None) if result.lost else nullcontext(), _locked_state(
                target.state_file, timeout=deadline - time.monotonic(), give_up=give_up
            ) as locked:
                # Only a --state-id position is ever pruned.
                if leases is not None and target.state_id is not None and not result.lost:
                    result.again |= not leases.take(target.state_file, locked=locked)
                result.clean &= _process_target(
                    target,
                    since_epoch=since_epoch,
                    show_archived=show_archived,
                    oacp_dir=oacp_dir,
                    json_output=json_output,
                    report=report,
                )
        except OSError as exc:  # another watcher stays on it, or no mark on it
            result.clean = False
            result.again = True  # its inbox was not read
            if not give_up():
                report(_error_event(
                    target.project, target.agent, error=str(exc), path=target.state_file
                ))
        except _OutputClosed as exc:
            result.clean = False
            result.lost = result.lost or exc
    return result


class _ErrorLog:
    """Reports an error when it appears, not on every scan that still has it."""

    def __init__(self, *, json_output: bool) -> None:
        self._json_output = json_output
        self._known: set[str] = set()

    def report(self, errors: Iterable[Dict[str, Any]]) -> None:
        current = {json.dumps(event, sort_keys=True): event for event in errors}
        for key, event in current.items():
            if key not in self._known:
                _emit_error(event, json_output=self._json_output)
        self._known = set(current)


class _StopSignal:
    """SIGINT and SIGTERM end the wait at once but never cut a scan short.

    A scan saves its position after its events are printed, so stopping in
    between would print them again on the next run.
    """

    def __init__(self) -> None:
        self.requested = False
        self.waiting = False

    def __call__(self, signum: int, frame: Any) -> None:
        self.requested = True
        if self.waiting:
            raise KeyboardInterrupt

    def install(self) -> Dict[int, Any]:
        previous = {}
        for signum in (signal.SIGINT, signal.SIGTERM):
            try:
                previous[signum] = signal.signal(signum, self)
            except ValueError:  # Not the main thread: the caller owns signals.
                break
        return previous


class _Patience:
    """Tells the waits inside a scan when to give up.

    A scan is never cut short, but once this process has to end it must not
    wait for a reader that does not read, nor for another watcher.
    """

    def __init__(self, ended: Callable[[], bool]) -> None:
        self._ended = ended
        self._next_check = 0.0
        self._limit: Optional[float] = None

    def is_over(self) -> bool:
        now = time.monotonic()
        if self._limit is None and now >= self._next_check:
            self._next_check = now + 0.1
            if self._ended():
                self._limit = now + STOP_GRACE
        return self._limit is not None and now >= self._limit


class _NotRead(OSError):
    """The reader left the pipe full until this process had to end."""


class _PatientStream:
    """Text output that waits for its reader only as long as *give_up* allows.

    A plain write to a full pipe blocks until somebody reads, whatever happens
    to this process meanwhile, and it does so with the position file locked.
    """

    def __init__(self, stream: Any, give_up: Callable[[], bool]) -> None:
        self.encoding = stream.encoding
        self.errors = stream.errors
        self._fd = stream.fileno()
        self._give_up = give_up
        self._pending = bytearray()
        self._poll = select.poll()
        self._poll.register(self._fd, select.POLLOUT)

    def fileno(self) -> int:
        return self._fd

    def write(self, text: str) -> int:
        self._pending += text.encode(self.encoding, self.errors)
        return len(text)

    def flush(self) -> None:
        while self._pending:
            if self._give_up():
                raise _NotRead("nobody reads them")
            self._send(timeout=0.1)

    def _send(self, *, timeout: float) -> bool:
        """Write one piece if the reader makes room in time."""
        # Whatever the answer, also that it cannot be polled, the write tells.
        if not self._poll.poll(timeout * 1000):
            return False
        # Room for this much is what makes a pipe count as ready. It ends with a
        # line where it can, as the other stream may write to the same pipe next.
        piece = self._pending[:select.PIPE_BUF]
        try:
            sent = os.write(self._fd, piece[:piece.rfind(b"\n") + 1] or piece)
        except BlockingIOError:  # non-blocking, and another writer was faster
            time.sleep(0.01)
            return False
        del self._pending[:sent]
        return True


class _ErrorStream(_PatientStream):
    """Diagnostics never wait: what does not fit is kept for the next flush."""

    LIMIT = 1 << 20  # nobody reads them: drop the rest

    def write(self, text: str) -> int:
        if len(self._pending) < self.LIMIT or not self._pending.endswith(b"\n"):
            super().write(text)
        if text.endswith("\n"):
            self.flush()
        return len(text)

    def flush(self) -> None:
        try:
            while self._pending and self._send(timeout=0):
                pass
        except OSError:
            self._pending.clear()

    def finish(self) -> None:
        """Give a reader that is only slow a moment to take what is left."""
        limit = time.monotonic() + STOP_GRACE
        with suppress(OSError):
            while self._pending and time.monotonic() < limit:
                self._send(timeout=0.1)


@contextmanager
def _patient_output(give_up: Callable[[], bool]) -> Iterator[Callable[[], None]]:
    """Let neither stdout nor stderr block for good; yields a flush for stderr."""
    try:
        errors: Any = _ErrorStream(sys.stderr, give_up)
    except (AttributeError, OSError, ValueError):  # no stream, no file, or no poll()
        errors = None
    try:
        output: Any = _PatientStream(sys.stdout, give_up)
    except (AttributeError, OSError, ValueError):
        output = sys.stdout
    with redirect_stdout(output), redirect_stderr(errors or sys.stderr):
        try:
            yield errors.flush if errors else lambda: None
        finally:
            if errors:
                errors.finish()


def _reader_is_gone() -> bool:
    """True when nobody can read stdout any more (closed pipe or terminal)."""
    try:
        poll = select.poll()
        # Linux reports these two unasked; macOS says nothing of a closed pipe then.
        gone = select.POLLHUP | select.POLLERR
        poll.register(sys.stdout.fileno(), gone)
        # macOS cannot poll /dev/null and answers POLLNVAL, which is neither.
        return any(event & gone for _, event in poll.poll(0))
    except (AttributeError, OSError, ValueError):
        return False


def _follow(
    args: argparse.Namespace,
    oacp_root: Path,
    since_epoch: float,
    errors: Sequence[Dict[str, Any]],
) -> int:
    """Print *errors*, then events as messages land, until stopped or orphaned."""
    owner = OwnerGuard()
    stop = _StopSignal()
    leases = _Leases()

    def ended() -> bool:
        leases.keep()  # this is what every wait inside a scan keeps asking
        return stop.requested or not owner.alive() or _reader_is_gone()

    give_up = _Patience(ended).is_over
    previous_handlers = stop.install()
    try:
        with _patient_output(give_up) as flush_errors:
            try:
                for event in errors:
                    _emit_error(event, json_output=args.json_output)
                return _follow_inboxes(
                    args, oacp_root, since_epoch, owner, stop, give_up, leases, flush_errors
                )
            except _OutputClosed as exc:
                # A reader that left is a normal end; a full disk is not.
                left = isinstance(exc.__cause__, (BrokenPipeError, _NotRead)) or (
                    exc.__cause__ is not None and _reader_is_gone()
                )
                if not left:
                    print(f"ERROR: cannot write events: {exc}", file=sys.stderr)
                _discard_output()
                return 0 if left else 1
    except KeyboardInterrupt:
        return 0
    finally:
        stop.waiting = False
        leases.close()
        for signum, handler in previous_handlers.items():
            if handler is not None:  # None: it was not installed from Python.
                signal.signal(signum, handler)


def _follow_inboxes(
    args: argparse.Namespace,
    oacp_root: Path,
    since_epoch: float,
    owner: OwnerGuard,
    stop: _StopSignal,
    give_up: Callable[[], bool],
    leases: _Leases,
    flush_errors: Callable[[], None],
) -> int:
    target_log = _ErrorLog(json_output=args.json_output)
    scan_log = _ErrorLog(json_output=args.json_output)
    watcher: Optional[InboxWatcher] = None
    watched: Optional[List[Path]] = None
    changed = False
    next_rescan = 0.0
    try:
        while not stop.requested:
            targets, target_errors = _resolve_targets(
                projects=args.projects,
                all_projects=args.all_projects,
                agent=args.agent,
                oacp_root=oacp_root,
                state_id=args.state_id,
            )
            target_log.report(target_errors)
            if watcher is None and not targets and not args.all_projects:
                with suppress(_OutputClosed):
                    _flush_output()
                return 1  # A misspelled name should fail, not wait forever.

            inbox_dirs = [target.inbox_dir for target in targets]
            if inbox_dirs != watched:
                # Watch before scanning, so that no message falls in between.
                replacement = InboxWatcher(inbox_dirs, removals=args.show_archived)
                if watcher is not None:
                    watcher.close()
                watcher, watched, changed = replacement, inbox_dirs, True

            if changed or time.monotonic() >= next_rescan:
                next_rescan = time.monotonic() + RESCAN_INTERVAL
                errors: List[Dict[str, Any]] = []
                result = _process_targets(
                    targets,
                    since_epoch=since_epoch,
                    show_archived=args.show_archived,
                    oacp_dir=args.oacp_dir,
                    json_output=args.json_output,
                    report=errors.append,
                    give_up=give_up,
                    leases=leases,
                )
                if result.again:
                    next_rescan = 0.0  # after the next wait
                scan_log.report(errors)
                if result.lost is not None:
                    raise result.lost
                _flush_output()
            if sys.stdout is None:
                raise _OutputClosed("stdout is closed")

            stop.waiting = True
            if stop.requested:
                break
            changed = watcher.wait(BACKSTOP_INTERVAL, owner=owner)
            stop.waiting = False
            flush_errors()
            if _reader_is_gone() or not owner.alive():
                break
        return 0
    finally:
        stop.waiting = False
        if watcher is not None:
            watcher.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Emit inbox delta events for a single agent: one scan by default, or "
            "as messages land with --follow."
        ),
    )
    selector = parser.add_mutually_exclusive_group(required=True)
    selector.add_argument(
        "--project",
        action="append",
        dest="projects",
        help="Project to scan (repeatable)",
    )
    selector.add_argument(
        "--all-projects",
        action="store_true",
        help="Auto-discover all projects that contain this agent inbox",
    )
    parser.add_argument("--agent", required=True, help="Agent inbox name to watch")
    parser.add_argument("--oacp-dir", default=None, help="Override OACP home directory")
    parser.add_argument("--json", action="store_true", dest="json_output", help="Emit JSON Lines")
    parser.add_argument(
        "--follow",
        action="store_true",
        help=(
            "Stay in the foreground and print each event as the message lands. "
            "Ends on SIGINT or SIGTERM, when stdout is closed, and when the "
            "runtime that started it exits."
        ),
    )
    parser.add_argument(
        "--state-id",
        default=None,
        help=(
            "Use a per-subscriber cursor file state/watch/<agent>.<state-id>.json. "
            "Omit for the legacy shared state/watch/<agent>.json cursor."
        ),
    )
    parser.add_argument(
        "--drop-unused-state",
        metavar="AGE",
        default=None,
        help=(
            "First delete this agent's --state-id cursor files that no scan has "
            "used for AGE ('12h', '30d'; at least a minute) and no --follow waits "
            "on. A watcher that comes back later starts like a new one."
        ),
    )
    parser.add_argument(
        "--since",
        default="now",
        help=(
            "Cutoff for first-run baseline: 'now' (default) suppresses replay of "
            "existing inbox messages; 'epoch' replays everything; '30s'/'5m'/'2h'/'7d' "
            "for relative windows; ISO 8601 ('2026-04-26T00:00:00Z') for absolute. "
            "Only applies on first run for a target (no state file yet)."
        ),
    )
    parser.add_argument(
        "--show-archived",
        action="store_true",
        help=(
            "Emit 'message_archived' events when messages disappear from the inbox. "
            "Off by default — when the watching agent is also the inbox owner, "
            "these events are self-loops (the agent already knows it deleted them)."
        ),
    )

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.state_id is not None and not _STATE_ID_RE.fullmatch(args.state_id):
        parser.error("--state-id must match [A-Za-z0-9._-]{1,64}")
    try:
        since_epoch = _parse_since(args.since, now=time.time())
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    prune_epoch: Optional[float] = None
    if args.drop_unused_state is not None:
        if not re.fullmatch(r"[0-9]{1,6}[smhd]", args.drop_unused_state) or not int(
            args.drop_unused_state[:-1]
        ):
            parser.error("--drop-unused-state must be a duration such as '12h' or '30d'")
        prune_epoch = _parse_since(args.drop_unused_state, now=time.time())
    oacp_root = resolve_oacp_home(args.oacp_dir, missing_ok=True)

    targets, target_errors = _resolve_targets(
        projects=args.projects,
        all_projects=args.all_projects,
        agent=args.agent,
        oacp_root=oacp_root,
        state_id=args.state_id,
    )
    resolved = len(target_errors)  # --follow reports these itself
    if prune_epoch is not None:
        for target in targets:
            target_errors.extend(_prune_states(target, older_than=prune_epoch))
    if args.follow:
        return _follow(args, oacp_root, since_epoch, target_errors[resolved:])

    def report(event: Dict[str, Any]) -> None:
        _emit_error(event, json_output=args.json_output)

    for event in target_errors:
        report(event)
    result = _process_targets(
        targets,
        since_epoch=since_epoch,
        show_archived=args.show_archived,
        oacp_dir=args.oacp_dir,
        json_output=args.json_output,
        report=report,
    )
    lost = result.lost
    try:
        _flush_output()
    except _OutputClosed as exc:
        lost = lost or exc
    if lost is not None:
        print(f"ERROR: cannot write events: {lost}", file=sys.stderr)
        _discard_output()
    return 0 if result.clean and lost is None and not target_errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
