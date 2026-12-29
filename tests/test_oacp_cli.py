# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Tests for the installable oacp CLI."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from oacp import __version__, _checkout_version
from oacp import cli


class TestOacpCli(unittest.TestCase):
    def _run(self, argv):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            code = cli.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def test_help(self) -> None:
        code, stdout, stderr = self._run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("Usage: oacp", stdout)
        self.assertEqual(stderr, "")

    def test_version(self) -> None:
        code, stdout, stderr = self._run(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(stdout.strip(), __version__)
        self.assertEqual(stderr, "")

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_command(self, run_script) -> None:
        code, stdout, stderr = self._run(["doctor", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with("oacp_doctor.py", ["--json"])

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_add_agent(self, run_script) -> None:
        code, stdout, stderr = self._run(["agent", "add", "demo", "alice", "--runtime", "claude"])
        self.assertEqual(code, 0)
        run_script.assert_called_once_with(
            "add_agent.py", ["demo", "alice", "--runtime", "claude"]
        )

    @mock.patch("os.execvp")
    @mock.patch("subprocess.run")
    @mock.patch("oacp.cli._run_script")
    def test_removed_commands_fail_without_dispatch_or_exec(self, run_script, run, execvp) -> None:
        for command in ("memory", "org-memory", "write-event", "retention", "add-agent", "key", "autonomy-outcome", "autonomy-finalize"):
            for argv in ([command, "--help"], ["help", command], [command, "demo"]):
                with self.subTest(argv=argv):
                    code, stdout, stderr = self._run(argv)
                    self.assertEqual(code, 2)
                    self.assertEqual(stdout, "")
                    self.assertIn(f"unknown command '{command}'", stderr)
                    self.assertNotIn(command, cli.SCRIPT_NAMES)
        run_script.assert_not_called()
        run.assert_not_called()
        execvp.assert_not_called()

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_session_init(self, run_script) -> None:
        code, stdout, stderr = self._run(
            ["session-init", "--hook", "--project", "demo"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with(
            "codex_session_init.py",
            ["--hook", "--project", "demo"],
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_inbox(self, run_script) -> None:
        code, stdout, stderr = self._run(["inbox", "demo", "--agent", "codex"])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with(
            "oacp_inbox.py", ["demo", "--agent", "codex"]
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_watch(self, run_script) -> None:
        code, stdout, stderr = self._run(
            ["watch", "--agent", "codex", "--project", "demo", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with(
            "oacp_watch.py", ["--agent", "codex", "--project", "demo", "--json"]
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_setup(self, run_script) -> None:
        code, stdout, stderr = self._run(["setup", "claude", "--project", "demo"])
        self.assertEqual(code, 0)
        run_script.assert_called_once_with(
            "setup_runtime.py", ["claude", "--project", "demo"]
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_autonomy_outcome(self, run_script) -> None:
        code, stdout, stderr = self._run([
            "autonomy", "outcome",
            "/tmp/audit.yaml",
            "--decision",
            "approved",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with(
            "record_autonomy_outcome.py",
            ["/tmp/audit.yaml", "--decision", "approved"],
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_envelope(self, run_script) -> None:
        code, stdout, stderr = self._run([
            "envelope",
            "compile",
            "/tmp/msg.yaml",
            "--receiver",
            "claude",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with(
            "envelope_compiler.py",
            ["compile", "/tmp/msg.yaml", "--receiver", "claude"],
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_dispatches_trust_pin_script(self, run_script) -> None:
        code, stdout, stderr = self._run([
            "trust", "pin-script", "/opt/tools/tidy.sh",
            "--project", "demo", "--agent", "claude", "--env", "OACP_DONE_TYPE",
        ])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with(
            "trust_cli.py",
            ["pin-script", "/opt/tools/tidy.sh", "--project", "demo",
             "--agent", "claude", "--env", "OACP_DONE_TYPE"],
        )

    @mock.patch("oacp.cli._run_script", return_value=0)
    def test_help_for_subcommand(self, run_script) -> None:
        code, stdout, stderr = self._run(["help", "send"])
        self.assertEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertEqual(stderr, "")
        run_script.assert_called_once_with("send_inbox_message.py", ["--help"])

    def test_unknown_command(self) -> None:
        code, stdout, stderr = self._run(["unknown"])
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("unknown command", stderr)

    def test_help_text_includes_new_commands(self) -> None:
        code, stdout, stderr = self._run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("agent", stdout)
        self.assertIn("inbox", stdout)
        self.assertIn("watch", stdout)
        self.assertIn("setup", stdout)
        self.assertIn("autonomy", stdout)
        self.assertIn("envelope", stdout)
        self.assertIn("key", stdout)
        self.assertIn("verify", stdout)
        self.assertIn("trust", stdout)

    @mock.patch("oacp.cli._run_script", return_value=7)
    def test_remaining_commands_keep_their_dispatch(self, run_script) -> None:
        expected = {
            "init": "init_project_workspace.py",
            "inbox": "oacp_inbox.py",
            "watch": "oacp_watch.py",
            "session-init": "codex_session_init.py",
            "setup": "setup_runtime.py",
            "send": "send_inbox_message.py",
            "envelope": "envelope_compiler.py",
            "doctor": "oacp_doctor.py",
            "validate": "validate_message.py",
            "verify": "message_verify.py",
        }
        self.assertEqual(cli.SCRIPT_NAMES, expected)
        for command, script in expected.items():
            with self.subTest(command=command):
                run_script.reset_mock()
                code, stdout, stderr = self._run([command, "--help"])
                self.assertEqual((code, stdout, stderr), (7, "", ""))
                run_script.assert_called_once_with(script, ["--help"])

    def test_run_script_restores_sys_path_after_nested_mutation(self) -> None:
        script_path = "/tmp/send_inbox_message.py"
        original_sys_path = list(cli.sys.path)

        def mutate_sys_path(path: str, run_name: str) -> None:
            self.assertEqual(path, script_path)
            self.assertEqual(run_name, "__main__")
            cli.sys.path.insert(0, "/nested")
            cli.sys.path.insert(0, "/tmp")

        with (
            mock.patch("oacp.cli._script_path", return_value=cli.nullcontext(script_path)),
            mock.patch("oacp.cli.runpy.run_path", side_effect=mutate_sys_path),
        ):
            code = cli._run_script("send_inbox_message.py", ["demo"])

        self.assertEqual(code, 0)
        self.assertEqual(cli.sys.path, original_sys_path)


class StreamTests(unittest.TestCase):
    def test_a_pipe_in_the_code_page_of_windows_carries_utf8(self) -> None:
        sent, printed = io.BytesIO("Café ✓\n".encode()), io.BytesIO()
        stdin = io.TextIOWrapper(sent, encoding="cp1252")
        stdout = io.TextIOWrapper(printed, encoding="cp1252")
        cli._use_utf8(stdin, stdout, None)
        stdout.write(stdin.read())
        stdout.flush()
        self.assertEqual("Café ✓\n", printed.getvalue().decode().replace("\r\n", "\n"))
        stderr = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", errors="backslashreplace")
        cli._use_utf8(stderr)
        self.assertEqual("backslashreplace", stderr.errors)


class TestMissingHome(unittest.TestCase):
    def test_commands_stop_and_create_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            workspace = root / "gone" / "projects" / "demo" / "workspace.json"
            (root / "repo").mkdir()
            (root / "repo" / ".oacp").symlink_to(workspace)
            env = {**os.environ, "HOME": str(root / "user")}
            env.pop("OACP_HOME", None)
            env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)

            def run(*args: str) -> subprocess.CompletedProcess:
                return subprocess.run(
                    [sys.executable, "-m", "oacp.cli", *args],
                    cwd=root / "repo", env=env, capture_output=True, text=True,
                )

            for args in (
                ["send", "demo", "--from", "a", "--to", "b", "--type", "notification",
                 "--subject", "s", "--body", "x"],
                ["agent", "add", "demo", "a"],
                ["agent", "init", "a", "--runtime", "codex"],
                ["trust", "keygen", "--agent", "a"],
                ["inbox", "demo", "--all"],
            ):
                with self.subTest(command=args[0]):
                    result = run(*args)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("which is not there", result.stderr)
                    self.assertNotIn("Traceback", result.stderr)
            # The watcher and doctor report it as before, and init creates it.
            event = json.loads(
                run("watch", "--project", "demo", "--agent", "a", "--json").stdout
            )
            self.assertEqual(event["event"], "error")
            self.assertIn("categories", run("doctor", "--json").stdout)
            # Tools that doctor starts may write in $HOME; OACP may not.
            self.assertFalse((root / "gone").exists())
            self.assertFalse((root / "user" / "oacp").exists())
            self.assertEqual(run("init", "demo").returncode, 0)
            self.assertTrue(workspace.is_file())


class TestVersion(unittest.TestCase):
    def test_checkout_reports_its_own_version(self) -> None:
        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        self.assertIn(f'version = "{__version__}"', pyproject.read_text(encoding="utf-8"))

    def test_other_projects_and_odd_files_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "pyproject.toml")
            self.assertIsNone(_checkout_version(path))
            for text, version in (
                ('[project]\nname = "other"\nversion = "9"\n', None),
                ('[project]\nname = "oacp-cli"\n[tool.x]\nversion = "9"\n', None),
                ('[tool.x]\nversion = "9"\n[project]\nname = "oacp-cli"\nversion = "1.2"\n', "1.2"),
            ):
                with self.subTest(text=text):
                    path.write_text(text, encoding="utf-8")
                    self.assertEqual(_checkout_version(path), version)


if __name__ == "__main__":
    unittest.main()
