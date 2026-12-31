# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Tests for oacp_inbox.py."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import datetime as dt
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from oacp_inbox import list_inbox, main, render_report  # noqa: E402


def _write_message(
    root: Path, *, filename="20260319120000_codex_task_request.yaml",
    msg_type="task_request", priority="P1", subject="Implement feature",
) -> None:
    # Realistic inbox path and message with synthetic data.
    inbox = root / "projects" / "demo" / "agents" / "claude" / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    (inbox / filename).write_text(
        'id: "msg-1"\n'
        'from: "codex"\n'
        'to: "claude"\n'
        f'type: "{msg_type}"\n'
        f'priority: "{priority}"\n'
        'created_at_utc: "2026-03-19T12:00:00Z"\n'
        f'subject: "{subject}"\n'
        'body: "Body"\n',
        encoding="utf-8",
    )


class TestListInbox(unittest.TestCase):
    def test_lists_single_agent_inbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _write_message(root)
            report = list_inbox(
                "demo",
                agent="claude",
                oacp_dir=root,
                now=dt.datetime(2026, 3, 19, 14, 0, 0, tzinfo=dt.timezone.utc),
            )
        self.assertEqual(report["project"], "demo")
        self.assertEqual(report["agents"][0]["agent"], "claude")
        self.assertEqual(report["agents"][0]["message_count"], 1)
        self.assertEqual(report["agents"][0]["messages"][0]["from"], "codex")
        self.assertEqual(report["agents"][0]["messages"][0]["age"], "2h")

    def test_lists_all_agents(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _write_message(root, subject="One")
            (root / "projects" / "demo" / "agents" / "codex" / "inbox").mkdir(parents=True)
            report = list_inbox("demo", list_all=True, oacp_dir=root)
        self.assertEqual([agent["agent"] for agent in report["agents"]], ["claude", "codex"])
        self.assertEqual(report["agents"][0]["message_count"], 1)
        self.assertEqual(report["agents"][1]["message_count"], 0)

    def test_render_report_empty_inbox_is_clean(self) -> None:
        report = {
            "project": "demo",
            "mode": "agent",
            "agents": [{"agent": "claude", "message_count": 0, "messages": []}],
        }
        rendered = render_report(report)
        self.assertIn("INBOX: claude (demo) — 0 messages", rendered)
        self.assertIn("No pending messages.", rendered)

    def test_malformed_yaml_is_reported_without_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            inbox_dir = root / "projects" / "demo" / "agents" / "claude" / "inbox"
            inbox_dir.mkdir(parents=True, exist_ok=True)
            (inbox_dir / "broken.yaml").write_text("subject: [unterminated\n", encoding="utf-8")
            report = list_inbox("demo", agent="claude", oacp_dir=root)
        self.assertEqual(report["agents"][0]["message_count"], 1)
        message = report["agents"][0]["messages"][0]
        self.assertEqual(message["subject"], "(invalid YAML)")
        self.assertIn("load_error", message)

    def test_message_archived_while_listing_is_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            for name in ("a.yaml", "b.yaml"):
                _write_message(
                    root,
                    filename=name,
                    msg_type="notification",
                    priority="P2",
                    subject=name,
                )

            def listed_then_archived(inbox_dir: Path) -> list:
                paths = sorted(inbox_dir.glob("*.yaml"))
                (inbox_dir / "a.yaml").unlink()
                return paths

            with mock.patch("oacp_inbox._list_inbox_files", listed_then_archived):
                report = list_inbox("demo", agent="claude", oacp_dir=root)
        entry = report["agents"][0]
        self.assertEqual([message["subject"] for message in entry["messages"]], ["b.yaml"])
        self.assertEqual(entry["message_count"], 1)

    def test_inbox_folder_moved_while_listing_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            inbox = root / "projects" / "demo" / "agents" / "claude" / "inbox"
            inbox.mkdir(parents=True)
            iterdir = Path.iterdir

            def moved_then_listed(folder: Path):
                if folder == inbox and inbox.exists():
                    inbox.rename(inbox.with_name("moved"))
                return iterdir(folder)

            with mock.patch.object(Path, "iterdir", moved_then_listed):
                report = list_inbox("demo", agent="claude", oacp_dir=root)
            self.assertFalse(inbox.exists())
        self.assertEqual(report["agents"][0]["message_count"], 0)


class TestMainCli(unittest.TestCase):
    def _run_main(self, args):
        with (
            redirect_stdout(io.StringIO()) as out,
            redirect_stderr(io.StringIO()) as err,
        ):
            code = main(args)
        return code, out.getvalue(), err.getvalue()

    def test_json_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            _write_message(root)
            code, stdout, stderr = self._run_main(
                ["demo", "--agent", "claude", "--oacp-dir", tmpdir, "--json"]
            )
        self.assertEqual(code, 0)
        payload = json.loads(stdout)
        self.assertEqual(payload["project"], "demo")
        self.assertEqual(payload["agents"][0]["messages"][0]["type"], "task_request")

    def test_cli_oacp_dir_expands_tilde(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            home = Path(tmpdir) / "home"
            cwd = Path(tmpdir) / "cwd"
            root = home / "oacp-tilde-test"
            home.mkdir()
            cwd.mkdir()
            _write_message(root)
            old_cwd = Path.cwd()
            try:
                os.chdir(cwd)
                with mock.patch.dict(os.environ, {"HOME": str(home)}, clear=False):
                    code, stdout, stderr = self._run_main(
                        ["demo", "--agent", "claude", "--oacp-dir", "~/oacp-tilde-test", "--json"]
                    )
            finally:
                os.chdir(old_cwd)

        self.assertEqual(code, 0)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["agents"][0]["message_count"], 1)
        self.assertTrue(payload["agents"][0]["inbox_path"].startswith(str(home)))
        self.assertFalse((cwd / "~").exists())

    def test_missing_project_returns_error(self) -> None:
        code, stdout, stderr = self._run_main(["missing", "--all"])
        self.assertEqual(code, 1)
        self.assertIn("project 'missing' not found", stderr)


if __name__ == "__main__":
    unittest.main()
