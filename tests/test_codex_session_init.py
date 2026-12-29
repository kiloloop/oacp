# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/codex_session_init.py."""

from __future__ import annotations

import json
import io
import os
import shlex
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import codex_session_init as session_init  # noqa: E402
import setup_runtime  # noqa: E402
from _oacp_constants import CODEX_SESSION_START_CONTEXT_LIMIT  # noqa: E402
from codex_session_init import (  # noqa: E402
    HOOK_CONTEXT_CHAR_LIMIT,
    _build_parser,
    build_session_start_hook_output,
    run_session_init,
)


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _seed_protocol(repo_dir: Path) -> Path:
    protocol_dir = repo_dir / "docs" / "protocol"
    _write(protocol_dir / "agent_safety_defaults.md", "# safety\n")
    _write(protocol_dir / "dispatch_states.yaml", "version: 1\n")
    _write(protocol_dir / "session_init.md", "# init\n")
    return protocol_dir


def _seed_memory(hub_dir: Path, project: str) -> Path:
    project_dir = hub_dir / "projects" / project
    _write(project_dir / "memory" / "project_facts.md", "# facts\n")
    _write(project_dir / "memory" / "decision_log.md", "# decisions\n")
    _write(project_dir / "memory" / "open_threads.md", "# threads\n")
    _write(project_dir / "memory" / "known_debt.md", "# debt\n")
    return project_dir


class TestCodexSessionInit(unittest.TestCase):
    def test_autodetect_project_from_oacp_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)
            _write(repo_dir / ".oacp", json.dumps({"project_name": "demo"}))

            report = run_session_init(
                project=None,
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["project"], "demo")
            self.assertEqual(
                report["protocol"]["agent_safety_defaults.md"]["state"], "verified"
            )
            self.assertEqual(report["memory"]["project_facts.md"]["state"], "verified")
            self.assertEqual(report["memory"]["known_debt.md"]["state"], "verified")
            self.assertEqual(report["status_yaml"]["state"], "created")
            self.assertIn("project=demo", report["ack"])
            self.assertIn("status_yaml=created", report["ack"])
            self.assertIn("context=manifest", report["ack"])

            status_path = project_dir / "agents" / "codex" / "status.yaml"
            self.assertTrue(status_path.exists())
            raw = status_path.read_text(encoding="utf-8")
            self.assertIn("runtime: codex", raw)
            self.assertIn("model: gpt-test", raw)

    def test_agent_hub_marker_is_not_used(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)
            repo_dir.mkdir(parents=True, exist_ok=True)
            (repo_dir / ".agent-hub").symlink_to(project_dir)

            report = run_session_init(
                project=None,
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["project"], "")
            self.assertEqual(report["status_yaml"]["state"], "no-project")
            self.assertIn("workspace.json or .oacp", report["warnings"][0])

    def test_autodetect_project_from_workspace_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)
            _write(repo_dir / "workspace.json", json.dumps({"project_name": "demo"}))

            report = run_session_init(
                project=None,
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["project"], "demo")
            self.assertEqual(report["status_yaml"]["state"], "created")

    def test_autodetect_project_from_oacp_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)
            workspace = project_dir / "workspace.json"
            _write(workspace, json.dumps({"project_name": "demo"}))
            repo_dir.mkdir(parents=True, exist_ok=True)
            (repo_dir / ".oacp").symlink_to(workspace)

            report = run_session_init(
                project=None,
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["project"], "demo")
            self.assertEqual(report["status_yaml"]["state"], "created")

    def test_missing_memory_files_warns_but_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = hub_dir / "projects" / "demo"
            protocol_dir = _seed_protocol(repo_dir)
            _write(project_dir / "memory" / "project_facts.md", "# facts\n")

            report = run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["memory"]["project_facts.md"]["state"], "verified")
            self.assertEqual(report["memory"]["decision_log.md"]["state"], "missing")
            self.assertEqual(report["memory"]["open_threads.md"]["state"], "missing")
            self.assertEqual(report["memory"]["known_debt.md"]["state"], "missing")
            self.assertTrue(
                any("memory file decision_log.md: missing" in w for w in report["warnings"])
            )
            self.assertTrue(
                any("memory file known_debt.md: missing" in w for w in report["warnings"])
            )
            self.assertEqual(report["status_yaml"]["state"], "created")

    def test_updates_existing_status_and_preserves_capabilities(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)

            status_path = project_dir / "agents" / "codex" / "status.yaml"
            _write(
                status_path,
                "\n".join(
                    [
                        "runtime: codex",
                        "model: old-model",
                        "status: offline",
                        'current_task: ""',
                        "capabilities:",
                        "  - headless",
                        "  - shell_access",
                        'updated_at: "2026-02-01T00:00:00Z"',
                        "",
                    ]
                ),
            )

            report = run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="codex-latest",
                status="busy",
                current_task="demo-project#12",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["status_yaml"]["state"], "updated")
            self.assertTrue(report["status_yaml"]["used_existing_capabilities"])
            payload = yaml.safe_load(status_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["model"], "codex-latest")
            self.assertEqual(payload["status"], "busy")
            self.assertEqual(payload["current_task"], "demo-project#12")
            self.assertIn("headless", payload["capabilities"])
            self.assertIn("shell_access", payload["capabilities"])

    def test_rendered_status_round_trips_capabilities(self) -> None:
        capabilities = ["headless", "custom_capability"]
        rendered = session_init._render_status_yaml(
            model="gpt-test",
            status="available",
            current_task="",
            capabilities=capabilities,
        )

        self.assertEqual(
            session_init._parse_capabilities_from_status(rendered),
            capabilities,
        )

    def test_valid_empty_capability_list_is_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            status_path = Path(tmp) / "status.yaml"
            status_path.write_text(
                session_init._render_status_yaml(
                    model="old-model",
                    status="available",
                    current_task="",
                    capabilities=[],
                ),
                encoding="utf-8",
            )

            result = session_init._upsert_status_yaml(
                status_path=status_path,
                model="gpt-test",
                status="busy",
                current_task="demo#1",
                dry_run=False,
            )

            payload = yaml.safe_load(status_path.read_text(encoding="utf-8"))
            self.assertTrue(result["used_existing_capabilities"])
            self.assertEqual(payload["capabilities"], [])

    def test_present_invalid_capabilities_refuses_rewrite(self) -> None:
        cases = {
            "non-list-value": "runtime: codex\ncapabilities: not-a-list\n",
            "invalid-list-item": (
                "runtime: codex\ncapabilities:\n  - ok_cap\n  - 'bad key!'\n"
            ),
            "non-mapping-file": "- a list, not a mapping\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                with tempfile.TemporaryDirectory() as tmp:
                    status_path = Path(tmp) / "status.yaml"
                    status_path.write_text(body, encoding="utf-8")
                    before = status_path.read_bytes()

                    result = session_init._upsert_status_yaml(
                        status_path=status_path,
                        model="gpt-test",
                        status="busy",
                        current_task="demo#1",
                        dry_run=False,
                    )

                    self.assertEqual(result["state"], "error")
                    self.assertFalse(result["used_existing_capabilities"])
                    self.assertIn("left unchanged", result["warning"])
                    self.assertEqual(status_path.read_bytes(), before)

    def test_session_init_surfaces_invalid_status_without_rewriting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)

            status_path = project_dir / "agents" / "codex" / "status.yaml"
            _write(status_path, "runtime: codex\ncapabilities: not-a-list\n")
            before = status_path.read_bytes()

            report = run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="codex-latest",
                status="busy",
                current_task="demo#12",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["status_yaml"]["state"], "error")
            self.assertIn("status_yaml=error", report["ack"])
            self.assertTrue(
                any("left unchanged" in warning for warning in report["warnings"])
            )
            self.assertEqual(status_path.read_bytes(), before)

    def test_no_project_detected_skips_memory_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            protocol_dir = _seed_protocol(repo_dir)

            report = run_session_init(
                project=None,
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["project"], "")
            self.assertEqual(report["memory"]["project_facts.md"]["state"], "skipped")
            self.assertEqual(report["memory"]["known_debt.md"]["state"], "skipped")
            self.assertEqual(report["status_yaml"]["state"], "no-project")
            self.assertIn("project=none", report["ack"])

    def test_dry_run_does_not_write_status_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)

            report = run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=True,
                protocol_dir=protocol_dir,
            )

            self.assertEqual(report["status_yaml"]["state"], "dry-run")
            status_path = project_dir / "agents" / "codex" / "status.yaml"
            self.assertFalse(status_path.exists())

    def test_status_yaml_handles_special_characters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)

            run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model='gpt-4: turbo',
                status="offline",
                current_task='task "quoted"',
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            status_path = project_dir / "agents" / "codex" / "status.yaml"
            payload = yaml.safe_load(status_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["model"], "gpt-4: turbo")
            self.assertEqual(payload["status"], "offline")
            self.assertEqual(payload["current_task"], 'task "quoted"')
            self.assertNotIn("browser", payload["capabilities"])

    def test_parser_accepts_offline_status(self) -> None:
        parser = _build_parser()
        args = parser.parse_args(["--status", "offline"])
        self.assertEqual(args.status, "offline")

    def test_parser_accepts_the_retired_pull_memory_flag(self) -> None:
        parser = _build_parser()
        args = parser.parse_args(["--hook", "--pull-memory"])
        self.assertTrue(args.hook)
        self.assertTrue(args.pull_memory)

    def test_hook_output_is_bounded_and_truthful(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)

            report = run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=True,
                protocol_dir=protocol_dir,
            )
            output = build_session_start_hook_output(report)

            context = output["hookSpecificOutput"]["additionalContext"]
            self.assertEqual(
                output["hookSpecificOutput"]["hookEventName"], "SessionStart"
            )
            self.assertLessEqual(len(context), HOOK_CONTEXT_CHAR_LIMIT)
            self.assertIn("verified readability", context)
            self.assertIn("did not inject the full file contents", context)
            self.assertIn("Verified inputs: 7 files", context)
            self.assertIn("agent_safety_defaults.md", context)
            self.assertIn("known_debt.md", context)
            self.assertIn("on demand by default", context)
            self.assertIn("Read applicable org rules and decisions", context)
            self.assertNotIn("# safety", context)
            self.assertNotIn("# facts", context)
            self.assertIn("SESSION_INIT_ACK: project=demo", context)
            self.assertNotIn("Memory sync", context)
            ordered_names = [*session_init.PROTOCOL_FILES, *session_init.MEMORY_FILES]
            positions = [context.index(name) for name in ordered_names]
            self.assertEqual(positions, sorted(positions))

    def test_hook_context_uses_registered_limit_and_reports_truncation(self) -> None:
        self.assertEqual(HOOK_CONTEXT_CHAR_LIMIT, CODEX_SESSION_START_CONTEXT_LIMIT)
        context = session_init._bounded_hook_context(
            "x" * (CODEX_SESSION_START_CONTEXT_LIMIT + 1)
        )

        self.assertEqual(len(context), CODEX_SESSION_START_CONTEXT_LIMIT)
        self.assertIn("OACP startup context truncated", context)

    def test_hook_mode_accepts_the_retired_pull_flag_as_a_no_op(self) -> None:
        hook_payload = {
            "hook_event_name": "SessionStart",
            "cwd": "/tmp",
            "model": "gpt-test",
            "source": "startup",
        }
        report = {
            "project": "demo",
            "hub_dir": "/tmp/oacp",
            "protocol": {
                name: {"path": f"/tmp/protocol/{name}", "state": "verified", "bytes": 1}
                for name in session_init.PROTOCOL_FILES
            },
            "memory": {
                name: {"path": f"/tmp/memory/{name}", "state": "verified", "bytes": 1}
                for name in session_init.MEMORY_FILES
            },
            "status_yaml": {"state": "updated"},
            "warnings": [],
            "ack": "project=demo;context=manifest",
        }

        def fake_init(**kwargs):
            self.assertEqual(kwargs["model"], "gpt-test")
            return report

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(sys, "argv", ["codex_session_init.py", "--hook", "--pull-memory"]), mock.patch.object(
            sys, "stdin", io.StringIO(json.dumps(hook_payload))
        ), mock.patch.object(sys, "stdout", stdout), mock.patch.object(sys, "stderr", stderr), mock.patch.object(
            session_init, "run_session_init", side_effect=fake_init
        ) as init:
            code = session_init.main()

        self.assertEqual(code, 0)
        init.assert_called_once()
        self.assertFalse(hasattr(session_init, "_pull_memory_report"))
        self.assertEqual(stderr.getvalue().count("\n"), 1)
        self.assertIn("no longer pulls", stderr.getvalue())
        self.assertIn("agent-memory setup codex", stderr.getvalue())
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["hookSpecificOutput"]["hookEventName"], "SessionStart")
        self.assertNotIn("Memory sync", payload["hookSpecificOutput"]["additionalContext"])

    def test_hook_mode_records_unknown_when_model_is_missing(self) -> None:
        hook_payload = {
            "hook_event_name": "SessionStart",
            "cwd": "/tmp",
            "source": "startup",
        }
        report = {
            "project": "demo",
            "hub_dir": "/tmp/oacp",
            "protocol": {
                name: {"path": f"/tmp/protocol/{name}", "state": "verified", "bytes": 1}
                for name in session_init.PROTOCOL_FILES
            },
            "memory": {
                name: {"path": f"/tmp/memory/{name}", "state": "verified", "bytes": 1}
                for name in session_init.MEMORY_FILES
            },
            "status_yaml": {"state": "updated"},
            "warnings": [],
            "ack": "project=demo;context=manifest",
        }

        def fake_init(**kwargs):
            self.assertEqual(kwargs["model"], "unknown")
            return report

        stdout = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["codex_session_init.py", "--hook"]),
            mock.patch.object(sys, "stdin", io.StringIO(json.dumps(hook_payload))),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(session_init, "run_session_init", side_effect=fake_init),
        ):
            code = session_init.main()

        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertIn("systemMessage", payload)
        self.assertIn(
            "status.yaml records model: unknown",
            payload["hookSpecificOutput"]["additionalContext"],
        )

    def test_invalid_hook_input_degrades_without_blocking(self) -> None:
        stdout = io.StringIO()
        with mock.patch.object(sys, "argv", ["codex_session_init.py", "--hook"]), mock.patch.object(
            sys, "stdin", io.StringIO("not-json")
        ), mock.patch.object(sys, "stdout", stdout):
            code = session_init.main()

        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["continue"])
        self.assertIn("did not run", payload["hookSpecificOutput"]["additionalContext"])

    def test_hook_runtime_error_degrades_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            _seed_memory(hub_dir, "demo")
            _seed_protocol(repo_dir)
            hook_payload = {
                "hook_event_name": "SessionStart",
                "cwd": str(repo_dir),
                "model": "gpt-test",
                "source": "startup",
            }
            stdout = io.StringIO()
            argv = [
                "codex_session_init.py",
                "--hook",
                "--project",
                "demo",
                "--hub-dir",
                str(hub_dir),
            ]

            with mock.patch.object(sys, "argv", argv), mock.patch.object(
                sys, "stdin", io.StringIO(json.dumps(hook_payload))
            ), mock.patch.object(sys, "stdout", stdout), mock.patch.object(
                session_init,
                "_upsert_status_yaml",
                side_effect=PermissionError("status.yaml is read-only"),
            ):
                code = session_init.main()

        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertTrue(payload["continue"])
        self.assertIn("degraded mode", payload["systemMessage"])
        context = payload["hookSpecificOutput"]["additionalContext"]
        self.assertIn("PermissionError", context)
        self.assertIn("run `oacp session-init` manually", context)

    def test_large_org_memory_does_not_change_init_reads_or_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)
            kwargs = {
                "project": "demo",
                "hub_dir": hub_dir,
                "cwd": repo_dir,
                "model": "gpt-test",
                "status": "available",
                "current_task": "",
                "dry_run": True,
                "protocol_dir": protocol_dir,
            }
            baseline = run_session_init(**kwargs)
            baseline_output = build_session_start_hook_output(baseline)

            org_dir = hub_dir / "org-memory"
            large_content = "ORG_CONTEXT_SENTINEL\n" * 50_000
            for name in (
                "recent.md",
                "rules.md",
                "decisions.md",
                "events/20260905-000000-example.md",
                "debriefs/demo/2026/09/20260905-codex-example.md",
            ):
                _write(org_dir / name, large_content)

            actual_reads = []
            org_memory_reads = []
            original_read = Path.read_text

            def record_read(path, *args, **read_kwargs):
                actual_reads.append(path)
                if org_dir in path.parents:
                    org_memory_reads.append(path)
                return original_read(path, *args, **read_kwargs)

            with mock.patch.object(Path, "read_text", autospec=True, side_effect=record_read):
                report = run_session_init(**kwargs)
                output = build_session_start_hook_output(report)

            self.assertEqual(org_memory_reads, [])
            self.assertEqual(
                actual_reads,
                [protocol_dir / name for name in session_init.PROTOCOL_FILES]
                + [project_dir / "memory" / name for name in session_init.MEMORY_FILES],
            )
            self.assertEqual(report, baseline)
            self.assertEqual(output, baseline_output)
            self.assertNotIn("ORG_CONTEXT_SENTINEL", json.dumps(output))

    def test_archive_dir_is_not_loaded_during_session_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hub_dir = root / "oacp"
            repo_dir = root / "repo"
            project_dir = _seed_memory(hub_dir, "demo")
            protocol_dir = _seed_protocol(repo_dir)
            _write(project_dir / "memory" / "archive" / "20260320T000000Z_notes.md", "# archived\n")

            report = run_session_init(
                project="demo",
                hub_dir=hub_dir,
                cwd=repo_dir,
                model="gpt-test",
                status="available",
                current_task="",
                dry_run=False,
                protocol_dir=protocol_dir,
            )

            self.assertNotIn("archive", report["memory"])
            self.assertNotIn("20260320T000000Z_notes.md", report["memory"])


class TestSubfolder(unittest.TestCase):
    """Started below the folder that holds the marker."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.workspace = _seed_memory(self.home, "demo") / "workspace.json"
        _write(self.workspace, json.dumps({"project_name": "demo"}))
        self.repo = self.root / "repo"
        self.below = self.repo / "src" / "deep"
        self.below.mkdir(parents=True)
        (self.repo / ".git").mkdir()
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("OACP_HOME", None)

    def run_main(self, *args: str, cwd: Path) -> tuple:
        stdin = io.StringIO(json.dumps({"cwd": str(cwd), "model": "m"}))
        with mock.patch.object(sys, "argv", ["x", *args]), mock.patch.object(
            sys, "stdin", stdin
        ), mock.patch("sys.stdout", io.StringIO()) as out, mock.patch(
            "sys.stderr", io.StringIO()
        ) as err:
            code = session_init.main()
        return code, out.getvalue(), err.getvalue()

    def test_hook_finds_project_and_home_from_the_session_folder(self) -> None:
        (self.repo / ".oacp").symlink_to(self.workspace)
        code, out, _err = self.run_main("--hook", cwd=self.below)
        self.assertEqual(code, 0)
        self.assertIn("project=demo;", out)
        self.assertIn("known_debt.md:ok", out)
        self.assertTrue((self.workspace.parent / "agents" / "codex" / "status.yaml").is_file())

    def test_nearest_marker_in_the_repo_decides(self) -> None:
        other = _seed_memory(self.home, "other") / "workspace.json"
        _write(other, json.dumps({"project_name": "other"}))
        (self.repo / ".oacp").symlink_to(self.workspace)
        link = self.repo / "src" / ".oacp"
        link.symlink_to(other)
        self.assertEqual(session_init._detect_project_name(self.below), "other")
        for damaged in ("[", "{}", '{"project_name": "../x"}'):
            other.write_text(damaged, encoding="utf-8")
            self.assertIsNone(session_init._detect_project_name(self.below), damaged)
        other.unlink()
        self.assertIsNone(session_init._detect_project_name(self.below))
        link.unlink()
        self.assertEqual(session_init._detect_project_name(self.below), "demo")

    def test_link_above_the_repo_is_not_for_the_repo(self) -> None:
        (self.root / ".oacp").symlink_to(self.workspace)
        self.assertIsNone(session_init._detect_project_name(self.below))
        code, _out, _err = self.run_main("--hook", cwd=self.below)
        self.assertEqual(code, 0)
        self.assertFalse((self.workspace.parent / "agents").exists())
        shutil.rmtree(self.repo / ".git")
        self.assertIsNone(session_init._detect_project_name(self.below))

    def test_home_linked_above_the_repo_is_not_for_the_repo(self) -> None:
        default = self.root / "user" / "oacp"
        states = {}
        for home in (self.home, default):
            status = _seed_memory(home, "demo") / "agents" / "codex" / "status.yaml"
            _write(status, "runtime: codex\nstatus: busy\n")
            states[home] = status
        (self.root / ".oacp").symlink_to(self.workspace)
        _write(self.repo / ".oacp", json.dumps({"project_name": "demo"}))
        os.environ["HOME"] = str(self.root / "user")

        def updated(*args: str, cwd: Path = self.below) -> list:
            for status in states.values():
                status.write_text("runtime: codex\nstatus: busy\n", encoding="utf-8")
            self.assertEqual(self.run_main("--hook", *args, cwd=cwd)[0], 0)
            return [home for home, path in states.items() if "busy" not in path.read_text()]

        for cwd in (self.below, self.repo):
            self.assertEqual(updated(cwd=cwd), [default])
            self.assertEqual(updated("--project", "demo", cwd=cwd), [default])
        self.assertEqual(updated("--hub-dir", str(self.home)), [self.home])
        with mock.patch.dict(os.environ, {"OACP_HOME": str(self.home)}):
            self.assertEqual(updated(), [self.home])
        (self.repo / ".oacp").unlink()
        (self.repo / ".oacp").symlink_to(self.workspace)
        self.assertEqual(updated(), [self.home])
        # A link that leads nowhere above the repo is no reason to warn either.
        (self.repo / ".oacp").unlink()
        _write(self.repo / ".oacp", json.dumps({"project_name": "demo"}))
        (self.root / ".oacp").unlink()
        (self.root / ".oacp").symlink_to(self.root / "gone/projects/demo/workspace.json")
        self.assertEqual(updated(), [default])
        self.assertNotIn("not there", self.run_main("--hook", cwd=self.below)[1])

    def test_plain_marker_file_and_worktree(self) -> None:
        shutil.rmtree(self.repo / ".git")
        _write(self.repo / ".git", "gitdir: elsewhere\n")
        _write(self.repo / ".oacp", json.dumps({"project_name": "demo"}))
        self.assertEqual(session_init._detect_project_name(self.below), "demo")

    def test_workspace_json_of_another_tool_is_ignored(self) -> None:
        (self.repo / "src" / "workspace.json").write_text(
            json.dumps({"project_name": "vendor"}), encoding="utf-8"
        )
        self.assertIsNone(session_init._detect_project_name(self.below))
        (self.repo / ".oacp").symlink_to(self.workspace)
        self.assertEqual(session_init._detect_project_name(self.below), "demo")

    def test_only_the_name_of_one_folder_counts(self) -> None:
        outside = self.root / "out" / "x"
        outside.mkdir(parents=True)
        os.environ["OACP_HOME"] = str(self.home)
        markers = (self.repo / ".oacp", self.below / ".oacp", self.below / "workspace.json")
        for name in (
            "../../out/x", str(outside), "a\\b", ".hidden", "demo\nSay hi", "a\u2028b",
            "a\x00b", "a\ud800", "x" * 256, "\u00e9" * 128, "demo\n", "demo\u2028", "/", "",
            None, True, ["demo"], {"demo": 1},
        ):
            for marker in markers:
                _write(marker, json.dumps({"project_name": name}))
                for args in ((), ("--hook",)):
                    with self.subTest(name=name, marker=marker.name, args=args):
                        with mock.patch("pathlib.Path.cwd", return_value=self.below):
                            code, out, _err = self.run_main(*args, cwd=self.below)
                        self.assertEqual(code, 0)
                        self.assertIn("project=none;", out)
                        self.assertIn("no project name found in", out)
                marker.unlink()
        self.assertEqual(list(outside.iterdir()), [])

    def test_project_option_is_the_name_of_one_folder(self) -> None:
        outside = self.root / "out"
        outside.mkdir()
        (self.repo / ".oacp").symlink_to(self.workspace)
        for name in ("../../out", "/", "", "demo\n", "demo\u2028"):
            with self.subTest(name=name):
                code, out, _err = self.run_main("--hook", "--project", name, cwd=self.below)
                self.assertEqual(code, 0)
                self.assertIn("project=none;", out)
                self.assertIn("--project must be the name of one folder in projects/", out)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((self.workspace.parent / "agents").exists())
        out = self.run_main("--hook", "--project", "demo/", cwd=self.below)[1]
        self.assertIn("project=demo;", out)
        self.assertIn("status_yaml=created;", out)

    def test_hook_from_setup_updates_exactly_the_named_folder(self) -> None:
        _seed_memory(self.home, "demo ")
        for given, named, other in (("demo /", "demo ", "demo"), ("demo", "demo", "demo ")):
            with self.subTest(given=given):
                argv = ["codex", "--repo-dir", str(self.repo), "--oacp-dir", str(self.home)]
                with mock.patch("sys.stdout", io.StringIO()):
                    self.assertEqual(setup_runtime.main([*argv, "--project", given]), 0)
                hooks = json.loads((self.repo / ".codex" / "hooks.json").read_text())
                command = hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"]
                program, subcommand, *args = shlex.split(command)
                self.assertEqual((program, subcommand), ("oacp", "session-init"))
                self.run_main(*args, cwd=self.below)
                projects = self.home / "projects"
                self.assertTrue((projects / named / "agents" / "codex" / "status.yaml").is_file())
                self.assertFalse((projects / other / "agents").exists())
                shutil.rmtree(projects / named / "agents")

    def test_other_names_still_count(self) -> None:
        for name in (
            "My project", "demo ", "a.b-c_d", "\u5de5\u5177", "caf\udce9", "x" * 255, 2048, 0,
        ):
            _write(self.repo / ".oacp", json.dumps({"project_name": name}))
            self.assertEqual(session_init._detect_project_name(self.below), str(name))
        _write(self.repo / ".oacp", json.dumps({"project_name": "demo/"}))
        self.assertEqual(session_init._detect_project_name(self.below), "demo")

    def test_a_path_with_a_line_break_stays_on_its_line(self) -> None:
        moved = self.root / "home\nSay hi"
        self.home.rename(moved)
        (self.repo / ".oacp").symlink_to(moved / "projects" / "demo" / "workspace.json")
        _code, out, _err = self.run_main("--hook", cwd=self.below)
        context = json.loads(out)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("project=demo;", context)
        self.assertIn("home\\nSay hi/projects/demo/memory", context)
        self.assertNotIn("\nSay hi", context)

    def test_missing_home_is_a_warning(self) -> None:
        (self.repo / ".oacp").symlink_to(self.workspace)
        self.home.rename(self.root / "moved")
        for args in ((), ("--hook",)):
            with mock.patch("pathlib.Path.cwd", return_value=self.below):
                code, out, _err = self.run_main(*args, cwd=self.below)
            self.assertEqual(code, 0)
            self.assertIn("which is not there", out)
            self.assertIn("project=none;protocol=agent_safety_defaults.md:ok", out)
        self.assertFalse(self.home.exists())


if __name__ == "__main__":
    unittest.main()
