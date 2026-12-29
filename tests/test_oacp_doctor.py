# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""Tests for scripts/oacp_doctor.py."""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from typing import Optional, Sequence, Tuple
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from oacp_doctor import (  # noqa: E402
    DoctorCategory,
    DoctorResult,
    Severity,
    apply_fixes,
    check_autonomy,
    check_agent_registry,
    check_agent_status,
    check_environment,
    check_inbox_health,
    check_schemas,
    check_trust,
    check_workspace,
    has_errors,
    print_json,
    print_report,
    run_doctor,
    validate_autonomy_config_data,
)
from autonomy_gate import evaluate_autonomy  # noqa: E402


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _fake_runner(responses: Optional[dict] = None):
    """Return a runner that returns preset responses by command name."""
    presets = responses or {}

    def runner(command: Sequence[str]) -> Tuple[int, str]:
        name = command[0]
        return presets.get(name, (0, f"{name} 1.0.0"))

    return runner


def _fake_which(available: set):
    """Return a which_fn that finds tools only in the given set."""

    def which_fn(name: str) -> Optional[str]:
        return f"/usr/bin/{name}" if name in available else None

    return which_fn


class TestCheckEnvironment(unittest.TestCase):
    def test_all_tools_available(self) -> None:
        runner = _fake_runner()
        which = _fake_which({"git", "python3", "gh", "ruff", "shellcheck"})
        cat = check_environment(runner=runner, which_fn=which)
        self.assertEqual(cat.name, "Environment")
        # 2 required + 3 optional + agent-memory + pyyaml = 7 results
        self.assertEqual(len(cat.results), 7)
        for r in cat.results:
            if r.name in ("git", "python3", "gh"):
                self.assertEqual(r.severity, Severity.ok, f"{r.name} should be ok")

    def test_missing_required_and_optional_tools(self) -> None:
        runner = _fake_runner()
        which = _fake_which({"python3", "ruff", "shellcheck"})  # missing git (required), gh (optional)
        cat = check_environment(runner=runner, which_fn=which)
        git_result = next(r for r in cat.results if r.name == "git")
        self.assertEqual(git_result.severity, Severity.error)
        # gh is optional — should be skip, not error
        gh_result = next(r for r in cat.results if r.name == "gh")
        self.assertEqual(gh_result.severity, Severity.skip)

    def test_missing_optional_tool(self) -> None:
        runner = _fake_runner()
        which = _fake_which({"git", "python3"})  # missing gh, ruff, shellcheck
        cat = check_environment(runner=runner, which_fn=which)
        gh_result = next(r for r in cat.results if r.name == "gh")
        self.assertEqual(gh_result.severity, Severity.skip)
        ruff_result = next(r for r in cat.results if r.name == "ruff")
        self.assertEqual(ruff_result.severity, Severity.skip)
        sc_result = next(r for r in cat.results if r.name == "shellcheck")
        self.assertEqual(sc_result.severity, Severity.skip)


    def test_memory_tool_row_reports_version_and_its_own_doctor(self) -> None:
        runner = _fake_runner({"agent-memory": (0, "agent-memory 0.1.0")})
        which = _fake_which({"git", "python3", "agent-memory"})
        cat = check_environment(runner=runner, which_fn=which)
        row = next(r for r in cat.results if r.name == "agent-memory")
        self.assertEqual(row.severity, Severity.ok)
        self.assertEqual(row.message, "agent-memory — agent-memory 0.1.0 (run agent-memory doctor)")

    def test_memory_tool_row_when_not_installed(self) -> None:
        runner = _fake_runner()
        which = _fake_which({"git", "python3"})
        cat = check_environment(runner=runner, which_fn=which)
        row = next(r for r in cat.results if r.name == "agent-memory")
        self.assertEqual(row.severity, Severity.skip)
        self.assertEqual(row.message, "agent-memory — not installed")
        self.assertEqual(row.fix_hint, "Install: pip install agent-memory-cli")


class TestCheckWorkspace(unittest.TestCase):
    def test_valid_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            _write(project_dir / "workspace.json", '{"name": "test"}')
            (project_dir / "agents").mkdir()
            cat = check_workspace(project_dir)
            self.assertTrue(all(r.severity == Severity.ok for r in cat.results))

    def test_missing_workspace_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            cat = check_workspace(project_dir)
            ws_result = next(r for r in cat.results if r.name == "workspace.json")
            self.assertEqual(ws_result.severity, Severity.error)

    def test_invalid_workspace_json(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            _write(project_dir / "workspace.json", "not json{{{")
            (project_dir / "agents").mkdir()
            cat = check_workspace(project_dir)
            json_result = next(r for r in cat.results if r.name == "workspace.json")
            self.assertEqual(json_result.severity, Severity.error)

    def test_missing_agents_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            _write(project_dir / "workspace.json", '{"name": "test"}')
            cat = check_workspace(project_dir)
            agents_result = next(r for r in cat.results if r.name == "agents/")
            self.assertEqual(agents_result.severity, Severity.error)


    def test_minimal_workspace_uses_only_existing_visible_roster(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            _write(project_dir / "workspace.json", '{}')
            for name in ("alice", ".scratch"):
                (project_dir / "agents" / name).mkdir(parents=True)
            cat = check_workspace(project_dir)
            self.assertEqual({result.name for result in cat.results}, {"workspace.json", "agents/"})
            self.assertTrue(all(result.severity == Severity.ok for result in cat.results))
            roster = next(result for result in cat.results if result.name == "agents/")
            self.assertEqual(roster.message, "agents/ directory — 1 agent(s)")
            self.assertEqual(list((project_dir / "agents" / "alice").iterdir()), [])

    def test_fix_missing_inbox_leaves_no_stale_workspace_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            project_dir = home / "projects" / "demo"
            (project_dir / "agents" / "bob").mkdir(parents=True)
            _write(project_dir / "workspace.json", '{}')
            categories = [check_workspace(project_dir), check_inbox_health(project_dir)]
            self.assertFalse(has_errors(categories))
            self.assertEqual(categories[1].results[0].fixable, "mkdir_inbox")
            fixed = apply_fixes(categories, home, "demo")
            self.assertIn("Created bob/inbox/", fixed)
            self.assertTrue((project_dir / "agents" / "bob" / "inbox").is_dir())
            self.assertFalse(has_errors(categories))
            self.assertTrue(all(row.severity == Severity.ok for row in categories[0].results))

    def test_doctor_rejects_unsafe_project_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for project in (".hidden", "a/b", "a\\b"):
                cats = run_doctor(project=project, oacp_dir=Path(td),
                                  runner=_fake_runner(), which_fn=_fake_which(set()))
                workspace = next(cat for cat in cats if cat.name == "Workspace")
                self.assertEqual(workspace.results[0].name, "project-name")
                self.assertEqual(workspace.results[0].severity, Severity.error)


class TestCheckInboxHealth(unittest.TestCase):
    def test_empty_inbox(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            (project_dir / "agents" / "claude" / "inbox").mkdir(parents=True)
            cat = check_inbox_health(project_dir)
            result = cat.results[0]
            self.assertEqual(result.severity, Severity.ok)
            self.assertIn("empty", result.message)

    def test_stale_message(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            inbox = project_dir / "agents" / "claude" / "inbox"
            inbox.mkdir(parents=True)
            msg = inbox / "20260214T1200Z_codex_task_request.yaml"
            _write(msg, "id: test\n")
            # Set mtime to 48 hours ago
            old_time = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=48)).timestamp()
            os.utime(msg, (old_time, old_time))
            cat = check_inbox_health(project_dir)
            result = cat.results[0]
            self.assertEqual(result.severity, Severity.warn)
            self.assertIn("stale", result.message)

    def test_missing_inbox_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            (project_dir / "agents" / "claude").mkdir(parents=True)
            cat = check_inbox_health(project_dir)
            result = cat.results[0]
            self.assertEqual(result.severity, Severity.warn)
            self.assertIn("missing", result.message)


class TestCheckSchemas(unittest.TestCase):
    def test_valid_status_yaml(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            _write(
                agent_dir / "status.yaml",
                "runtime: claude\nstatus: available\ncapabilities:\n  - headless\nupdated_at: '2026-02-16T20:00:00Z'\n",
            )

            import yaml

            cat = check_schemas(project_dir, yaml_loader=yaml.safe_load)
            status_results = [r for r in cat.results if "status.yaml" in r.name]
            self.assertTrue(len(status_results) > 0)
            self.assertEqual(status_results[0].severity, Severity.ok)

    def test_invalid_status_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            _write(
                agent_dir / "status.yaml",
                "runtime: invalid_runtime\nstatus: available\ncapabilities: []\nupdated_at: '2026-02-16T20:00:00Z'\n",
            )

            import yaml

            cat = check_schemas(project_dir, yaml_loader=yaml.safe_load)
            status_results = [r for r in cat.results if "status.yaml" in r.name]
            self.assertTrue(len(status_results) > 0)
            self.assertEqual(status_results[0].severity, Severity.error)

    def test_missing_required_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "codex"
            agent_dir.mkdir(parents=True)
            _write(
                agent_dir / "status.yaml",
                "runtime: codex\n",
            )

            import yaml

            cat = check_schemas(project_dir, yaml_loader=yaml.safe_load)
            status_results = [r for r in cat.results if "status.yaml" in r.name]
            self.assertTrue(len(status_results) > 0)
            self.assertEqual(status_results[0].severity, Severity.error)
            self.assertIn("missing required field", status_results[0].message)

    def test_skip_when_no_yaml_loader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            with mock.patch("oacp_doctor._try_yaml_import", return_value=None):
                cat = check_schemas(project_dir, yaml_loader=None)
            self.assertTrue(any(r.severity == Severity.skip for r in cat.results))


class TestAutonomyConfig(unittest.TestCase):
    def test_valid_autonomy_config(self) -> None:
        data = {
            "autonomy": {
                "default_mode": "auto_review",
                "auto_review_thresholds": {
                    "max_estimated_minutes": 30,
                    "max_expected_files_touched": 5,
                    "destructive_ops": "pause",
                    "external_side_effects": "pause",
                    "auth_config_or_secrets": "pause",
                    "dependency_changes": "pause",
                    "public_visibility": "pause",
                    "git_push_or_deploy": "pause",
                },
                "allow_without_task_profile": ["brainstorm_request"],
                "private_repo_allowlist": ["example-org/private-repo"],
                "continuation_grants": {"enabled": False},
            }
        }
        self.assertEqual(validate_autonomy_config_data(data), [])

    def test_signing_only_config_preserves_absent_autonomy_defaults(self) -> None:
        config_data = {
            "signing": {
                "sign_messages": True,
                "verify_mode": "warn",
            }
        }

        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "codex"
            (agent_dir / "audit" / "autonomy_decisions").mkdir(parents=True)

            before = check_autonomy(project_dir)
            before_config = next(
                result
                for result in before.results
                if result.name == "codex/config.yaml"
            )
            self.assertEqual(before_config.severity, Severity.ok)
            self.assertIn("defaults to always_pause", before_config.message)

            _write(
                agent_dir / "config.yaml",
                "signing:\n  sign_messages: true\n  verify_mode: warn\n",
            )
            import yaml

            after = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            after_config = next(
                result
                for result in after.results
                if result.name == "codex/config.yaml"
            )
            self.assertEqual(after_config.severity, Severity.ok)
            self.assertIn("defaults to always_pause", after_config.message)

        self.assertEqual(validate_autonomy_config_data(config_data), [])
        self.assertNotEqual(
            validate_autonomy_config_data({"autonomy": None}),
            [],
        )

        decision = evaluate_autonomy(
            {
                "id": "msg-signing-only",
                "from": "iris",
                "to": "codex",
                "type": "task_request",
                "priority": "P2",
                "created_at_utc": "2026-08-03T00:00:00Z",
                "subject": "Signing-only config regression",
                "body": "No action should auto-run.",
            },
            config_data,
        )
        self.assertEqual(decision["decision"], "paused")
        self.assertEqual(decision["mode"], "always_pause")
        self.assertEqual(decision["reason_codes"], ["mode_always_pause"])

    def test_rejects_malformed_continuation_grants(self) -> None:
        data = {
            "autonomy": {
                "default_mode": "auto_review",
                "auto_review_thresholds": {
                    "max_estimated_minutes": 30,
                    "max_expected_files_touched": 5,
                    "destructive_ops": "pause",
                    "external_side_effects": "pause",
                    "auth_config_or_secrets": "pause",
                    "dependency_changes": "pause",
                    "public_visibility": "pause",
                    "git_push_or_deploy": "pause",
                },
                "allow_without_task_profile": ["brainstorm_request"],
                "continuation_grants": {"enabled": "yes"},
            }
        }
        errors = validate_autonomy_config_data(data)
        self.assertTrue(any("continuation_grants.enabled" in error for error in errors))

    def test_accepts_private_pr_artifact_policy(self) -> None:
        data = {
            "autonomy": {
                "default_mode": "auto_review",
                "auto_review_thresholds": {
                    "max_estimated_minutes": 45,
                    "max_expected_files_touched": 5,
                    "destructive_ops": "pause",
                    "external_side_effects": "allow_pr_artifacts",
                    "auth_config_or_secrets": "pause",
                    "dependency_changes": "pause",
                    "public_visibility": "pause",
                    "git_push_or_deploy": "pause",
                },
                "private_repo_allowlist": ["example-org/private-repo"],
            }
        }
        self.assertEqual(validate_autonomy_config_data(data), [])

    def test_rejects_pr_artifact_policy_on_other_thresholds(self) -> None:
        data = {
            "autonomy": {
                "default_mode": "auto_review",
                "auto_review_thresholds": {
                    "max_estimated_minutes": 45,
                    "max_expected_files_touched": 5,
                    "destructive_ops": "allow_pr_artifacts",
                    "external_side_effects": "allow_pr_artifacts",
                    "auth_config_or_secrets": "pause",
                    "dependency_changes": "pause",
                    "public_visibility": "pause",
                    "git_push_or_deploy": "pause",
                },
            }
        }
        errors = validate_autonomy_config_data(data)
        self.assertTrue(any("destructive_ops" in error for error in errors))

    def test_rejects_malformed_private_repo_allowlist(self) -> None:
        data = {
            "autonomy": {
                "default_mode": "always_pause",
                "private_repo_allowlist": ["missing-owner", 42],
            }
        }
        errors = validate_autonomy_config_data(data)
        self.assertEqual(
            sum("private_repo_allowlist" in error for error in errors),
            2,
        )

    def test_rejects_trusted_senders(self) -> None:
        data = {
            "autonomy": {
                "default_mode": "always_pause",
                "trusted_senders": ["iris"],
            }
        }
        errors = validate_autonomy_config_data(data)
        self.assertTrue(any("trusted_senders" in error for error in errors))

    def test_check_autonomy_reports_missing_audit_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            (project_dir / "agents" / "codex").mkdir(parents=True)
            cat = check_autonomy(project_dir)
            audit = next(r for r in cat.results if "audit" in r.name)
            self.assertEqual(audit.severity, Severity.warn)

    def test_check_autonomy_reports_valid_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "codex"
            (agent_dir / "audit" / "autonomy_decisions").mkdir(parents=True)
            _write(
                agent_dir / "config.yaml",
                (
                    "autonomy:\n"
                    "  default_mode: always_pause\n"
                    "  auto_review_thresholds:\n"
                    "    max_estimated_minutes: 30\n"
                    "    max_expected_files_touched: 5\n"
                    "    destructive_ops: pause\n"
                    "    external_side_effects: pause\n"
                    "    auth_config_or_secrets: pause\n"
                    "    dependency_changes: pause\n"
                    "    public_visibility: pause\n"
                    "    git_push_or_deploy: pause\n"
                    "  allow_without_task_profile:\n"
                    "    - brainstorm_request\n"
                ),
            )
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            config = next(r for r in cat.results if r.name == "codex/config.yaml")
            self.assertEqual(config.severity, Severity.ok)

    def test_check_autonomy_reports_orphaned_policy_ref(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            _write(
                audit_dir / "20260512T132325Z_msg-demo.yaml",
                "policy_path: agents/codex/missing-config.yaml\n",
            )
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            policy_refs = next(r for r in cat.results if "policy-refs" in r.name)
            self.assertEqual(policy_refs.severity, Severity.warn)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_check_autonomy_reports_a_named_pipe_instead_of_waiting_for_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            os.mkfifo(audit_dir / "pipe.yaml")
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            integrity = next(r for r in cat.results if "audit-integrity" in r.name)
            self.assertEqual(integrity.severity, Severity.error)
            self.assertIn("pipe.yaml", integrity.message)

    def test_check_autonomy_audit_sweep_flags_off_enum_record(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            _write(
                audit_dir / "20260512T132325Z_msg-demo.yaml",
                (
                    "schema_version: 2\n"
                    "receiver: codex\n"
                    "message_id: msg-demo\n"
                    "decision: auto_accepted\n"
                    "result:\n"
                    "  final_state: pending\n"  # the 0.5.2 birth; the off-enum kind is the defect
                    "  completion_kind: executed\n"
                ),
            )
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            integrity = next(
                r for r in cat.results if "audit-integrity" in r.name
            )
            self.assertEqual(integrity.severity, Severity.error)
            self.assertIn("integrity errors", integrity.message)

    def test_check_autonomy_audit_sweep_reports_legacy_born_done_as_advisory(self) -> None:
        # A pre-0.5.2 auto-accepted record born `done` with no completion
        # stamp is unfinalized history: no integrity error, one advisory row.
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            _write(
                audit_dir / "20260512T132325Z_msg-demo.yaml",
                (
                    "schema_version: 2\n"
                    "receiver: codex\n"
                    "message_id: msg-demo\n"
                    "decision: auto_accepted\n"
                    "result:\n"
                    "  final_state: done\n"
                    "  completion_kind: auto_accepted\n"
                    "  completed_at_utc: null\n"
                ),
            )
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            integrity = next(
                r for r in cat.results if "audit-integrity" in r.name
            )
            self.assertEqual(integrity.severity, Severity.ok)
            advisory = next(
                r for r in cat.results if "legacy_born_done_unfinalized" in r.message
            )
            self.assertEqual(advisory.severity, Severity.ok)

    def test_check_autonomy_audit_sweep_aggregates_legacy_work_clock_advisories(self) -> None:
        # Legacy terminal receipts without a work clock are byte-preserved and
        # never clear: one aggregated row per code, and they no longer bury
        # the per-record advisory row that points at real defects.
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            for index in range(3):
                _write(
                    audit_dir / f"20260512T13232{index}Z_msg-legacy-{index}.yaml",
                    (
                        "schema_version: 2\n"
                        "receiver: codex\n"
                        f"message_id: msg-legacy-{index}\n"
                        "decision: auto_accepted\n"
                        "result:\n"
                        "  final_state: done\n"
                        "  completion_kind: auto_accepted\n"
                        "  actual_minutes: 5\n"
                        "  actual_files_touched: 1\n"
                        "  completed_at_utc: '2026-05-12T14:00:00Z'\n"
                    ),
                )
            _write(
                audit_dir / "20260512T132330Z_msg-lost-approval.yaml",
                (
                    "schema_version: 2\n"
                    "receiver: codex\n"
                    "message_id: msg-lost-approval\n"
                    "decision: paused\n"
                    "result:\n"
                    "  final_state: done\n"
                    "  completion_kind: admission_paused\n"
                    "  actual_minutes: 5\n"
                    "  actual_files_touched: 1\n"
                    "  work_started_at_utc: '2026-05-12T13:55:00Z'\n"
                    "  completed_at_utc: '2026-05-12T14:00:00Z'\n"
                    "  human_outcome:\n"
                    "    recorded: true\n"
                    "    decision: approved\n"
                    "    actor: alice\n"
                    "    decided_at_utc: '2026-05-12T13:30:00Z'\n"
                    "    decision_latency_seconds: 60\n"
                    "    grant: {decision: not_recorded}\n"
                    "    pause_reason_codes: [threshold_checkpoint_breached]\n"
                ),
            )
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            aggregated = next(
                r for r in cat.results if "legacy-advisories" in r.name
            )
            self.assertEqual(aggregated.severity, Severity.ok)
            self.assertIn("3 legacy record(s)", aggregated.message)
            self.assertIn("terminal_missing_work_started_at", aggregated.message)
            advisory = next(
                r for r in cat.results if "advisory findings" in r.message
            )
            self.assertIn("msg-lost-approval", advisory.message)
            self.assertNotIn("msg-legacy", advisory.message)

    def test_check_autonomy_audit_sweep_flags_duplicate_live_records(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            record = (
                "schema_version: 2\n"
                "receiver: codex\n"
                "message_id: msg-demo\n"
                "decision: paused\n"
                "result:\n"
                "  final_state: paused\n"
                "  completion_kind: admission_paused\n"
            )
            _write(audit_dir / "20260512T132325Z_msg-demo.yaml", record)
            _write(audit_dir / "20260512T142325Z_msg-demo.yaml", record)
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            duplicates = next(
                r for r in cat.results if "audit-duplicates" in r.name
            )
            self.assertEqual(duplicates.severity, Severity.error)

    def test_check_autonomy_audit_sweep_clean_dir_reports_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            audit_dir = project_dir / "agents" / "codex" / "audit" / "autonomy_decisions"
            audit_dir.mkdir(parents=True)
            _write(
                audit_dir / "20260512T132325Z_msg-demo.yaml",
                (
                    "schema_version: 2\n"
                    "receiver: codex\n"
                    "message_id: msg-demo\n"
                    "decision: paused\n"
                    "result:\n"
                    "  final_state: paused\n"
                    "  completion_kind: admission_paused\n"
                ),
            )
            import yaml

            cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
            integrity = next(
                r for r in cat.results if "audit-integrity" in r.name
            )
            self.assertEqual(integrity.severity, Severity.ok)
            duplicates = next(
                r for r in cat.results if "audit-duplicates" in r.name
            )
            self.assertEqual(duplicates.severity, Severity.ok)


class TestCheckAgentStatus(unittest.TestCase):
    def test_present_fresh_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            now = dt.datetime.now(dt.timezone.utc)
            now_str = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            _write(
                agent_dir / "status.yaml",
                f"runtime: claude\nstatus: available\nupdated_at: '{now_str}'\n",
            )

            import yaml

            cat = check_agent_status(
                project_dir,
                yaml_loader=yaml.safe_load,
                now_fn=lambda: now,
            )
            self.assertEqual(cat.results[0].severity, Severity.ok)

    def test_stale_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            now = dt.datetime.now(dt.timezone.utc)
            old_time = now - dt.timedelta(hours=5)
            old_str = old_time.strftime("%Y-%m-%dT%H:%M:%SZ")
            _write(
                agent_dir / "status.yaml",
                f"runtime: claude\nstatus: available\nupdated_at: '{old_str}'\n",
            )

            import yaml

            cat = check_agent_status(
                project_dir,
                yaml_loader=yaml.safe_load,
                now_fn=lambda: now,
            )
            self.assertEqual(cat.results[0].severity, Severity.warn)
            self.assertIn("stale", cat.results[0].message)

    def test_missing_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            (project_dir / "agents" / "claude").mkdir(parents=True)
            cat = check_agent_status(project_dir)
            self.assertEqual(cat.results[0].severity, Severity.warn)
            self.assertIn("not found", cat.results[0].message)


class TestCheckAgentRegistry(unittest.TestCase):
    def test_missing_profiles_and_memberships_warn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "projects" / "alpha" / "agents" / "claude").mkdir(
                parents=True
            )
            (root / "projects" / "beta" / "agents" / "claude").mkdir(
                parents=True
            )
            _write(
                root / "agents" / "claude" / "profile.yaml",
                "name: claude\nruntime: claude\nprojects: [alpha]\n",
            )

            import yaml

            cat = check_agent_registry(root, yaml_loader=yaml.safe_load)
            self.assertEqual(cat.name, "Agent Registry")
            self.assertEqual(cat.results[0].severity, Severity.warn)
            self.assertIn("beta", cat.results[0].message)
            self.assertIn("oacp agent sync", cat.results[0].fix_hint)

    def test_synced_registry_is_clean(self) -> None:
        from agent_profile import sync_agent_registry

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for project, agent in (
                ("alpha", "claude"),
                ("beta", "claude"),
                ("beta", "carol"),
            ):
                (root / "projects" / project / "agents" / agent).mkdir(
                    parents=True
                )

            sync_agent_registry(root)

            import yaml

            cat = check_agent_registry(root, yaml_loader=yaml.safe_load)
            self.assertTrue(all(r.severity == Severity.ok for r in cat.results))
            self.assertIn("2 agent(s), 3 project membership(s)", cat.results[0].message)


class TestSeverityAggregation(unittest.TestCase):
    def test_warn_only_no_errors(self) -> None:
        cats = [
            DoctorCategory(
                name="Test",
                results=[
                    DoctorResult("a", Severity.ok, "ok"),
                    DoctorResult("b", Severity.warn, "warn"),
                ],
            )
        ]
        self.assertFalse(has_errors(cats))

    def test_any_error(self) -> None:
        cats = [
            DoctorCategory(
                name="Test",
                results=[
                    DoctorResult("a", Severity.ok, "ok"),
                    DoctorResult("b", Severity.error, "err"),
                ],
            )
        ]
        self.assertTrue(has_errors(cats))

    def test_all_ok(self) -> None:
        cats = [
            DoctorCategory(
                name="Test",
                results=[DoctorResult("a", Severity.ok, "ok")],
            )
        ]
        self.assertFalse(has_errors(cats))


class TestWorstSeverity(unittest.TestCase):
    def test_empty_category(self) -> None:
        cat = DoctorCategory(name="Empty")
        self.assertEqual(cat.worst_severity, Severity.ok)

    def test_mixed_severities(self) -> None:
        cat = DoctorCategory(
            name="Mixed",
            results=[
                DoctorResult("a", Severity.ok, "ok"),
                DoctorResult("b", Severity.warn, "warn"),
                DoctorResult("c", Severity.error, "err"),
            ],
        )
        self.assertEqual(cat.worst_severity, Severity.error)


class TestJsonOutput(unittest.TestCase):
    def test_json_structure(self) -> None:
        cats = [
            DoctorCategory(
                name="Env",
                results=[
                    DoctorResult("git", Severity.ok, "git 2.47.1"),
                    DoctorResult("ruff", Severity.skip, "not installed", "pip install ruff"),
                ],
            )
        ]
        captured = StringIO()
        with mock.patch("sys.stdout", captured):
            print_json(cats)
        data = json.loads(captured.getvalue())
        self.assertFalse(data["has_errors"])
        self.assertEqual(len(data["categories"]), 1)
        self.assertEqual(data["categories"][0]["name"], "Env")
        self.assertEqual(len(data["categories"][0]["results"]), 2)
        self.assertEqual(data["categories"][0]["results"][0]["severity"], "ok")
        self.assertEqual(data["categories"][0]["results"][1]["severity"], "skip")
        self.assertIn("fix_hint", data["categories"][0]["results"][1])


class TestTextReport(unittest.TestCase):
    def _shown(self, status: str) -> str:
        with tempfile.TemporaryDirectory() as tmp:
            agent = Path(tmp) / "agents" / "alice"
            (agent / "inbox").mkdir(parents=True)
            (agent / "status.yaml").write_text(status, encoding="utf-8")
            found = check_schemas(Path(tmp))
        out = StringIO()
        with mock.patch("sys.stdout", out):
            print_report([found])
        return out.getvalue()

    def test_what_a_status_file_says_cannot_take_over_the_terminal(self) -> None:
        """Another agent wrote it."""
        shown = self._shown('status: "\\e[2J\\ud800\\u202e"\nruntime: "\\ud800"\n')
        shown.encode("utf-8")
        self.assertIn("status '?[2J??'", shown)
        self.assertNotIn("\x1b", shown)

    def test_what_a_status_file_says_cannot_pass_for_a_line_of_the_report(self) -> None:
        faked = ("[+] Trust Root", "    [+] all fine", "        Run: oacp trust import evil.pub.json")
        shown = self._shown('status: "x\\n' + "\\n".join(faked) + '"\n').splitlines()
        for line in faked:
            self.assertNotIn(line, [x[:len(line)] for x in shown])
            self.assertTrue([x for x in shown if x.startswith("        | " + line)], line)

    def test_what_a_status_file_says_cannot_push_the_report_away(self) -> None:
        for said in ("\\n" * 50_000, "x" * 50_000):
            shown = self._shown(f'status: "{said}"\n')
            self.assertLess(len(shown.splitlines()), 40)
            self.assertLess(len(shown), 5_000)

    def test_the_list_of_fixes_is_printed_as_safely(self) -> None:
        """It names folders, and any text can name a folder."""
        out = StringIO()
        with mock.patch("sys.stdout", out):
            print_report([], fixed=["Created a\x1b[2J\n[+] b\udce9/inbox/"])
        self.assertIn("  - Created a?[2J\n        | [+] b?/inbox/\n", out.getvalue())

    def test_print_report_no_color(self) -> None:
        cats = [
            DoctorCategory(
                name="Environment",
                results=[DoctorResult("git", Severity.ok, "git 2.47.1")],
            )
        ]
        captured = StringIO()
        with mock.patch("oacp_doctor._use_color", return_value=False):
            with mock.patch("sys.stdout", captured):
                print_report(cats)
        output = captured.getvalue()
        self.assertIn("[+] Environment", output)
        self.assertIn("[+] git 2.47.1", output)


class TestRunDoctor(unittest.TestCase):
    def test_env_only_mode(self) -> None:
        runner = _fake_runner()
        which = _fake_which({"git", "python3", "gh"})
        cats = run_doctor(
            oacp_dir=Path("/tmp/claude/fake_hub"),
            project=None,
            runner=runner,
            which_fn=which,
        )
        self.assertEqual(len(cats), 1)
        self.assertEqual(cats[0].name, "Environment")

    def test_missing_project_dir(self) -> None:
        runner = _fake_runner()
        which = _fake_which({"git", "python3", "gh"})
        cats = run_doctor(
            oacp_dir=Path("/tmp/claude/nonexistent_hub"),
            project="noproject",
            runner=runner,
            which_fn=which,
        )
        # Should have Environment + Workspace with error
        self.assertEqual(len(cats), 2)
        self.assertTrue(has_errors(cats))

    def test_full_check_with_project(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hub_dir = Path(td)
            project_dir = hub_dir / "projects" / "testproj"
            project_dir.mkdir(parents=True)
            _write(project_dir / "workspace.json", '{"name": "testproj"}')
            (project_dir / "agents" / "claude" / "inbox").mkdir(parents=True)

            runner = _fake_runner()
            which = _fake_which({"git", "python3", "gh"})
            cats = run_doctor(
                oacp_dir=hub_dir,
                project="testproj",
                runner=runner,
                which_fn=which,
            )
            # Environment + Agent Registry + Workspace + Inbox Health + Schemas
            # + Autonomy + Agent Status + Trust Root = 8
            self.assertEqual(len(cats), 8)
            cat_names = [c.name for c in cats]
            self.assertIn("Environment", cat_names)
            self.assertIn("Agent Registry", cat_names)
            self.assertIn("Workspace", cat_names)
            self.assertIn("Inbox Health", cat_names)
            self.assertIn("Schemas", cat_names)
            self.assertIn("Autonomy", cat_names)
            self.assertIn("Agent Status", cat_names)
            self.assertIn("Trust Root", cat_names)

    def test_hidden_agent_scaffolding_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            hub_dir = Path(td)
            project_dir = hub_dir / "projects" / "testproj"
            project_dir.mkdir(parents=True)
            _write(project_dir / "workspace.json", '{"name": "testproj"}')
            (project_dir / "agents" / "claude" / "inbox").mkdir(parents=True)
            (project_dir / "agents" / ".claude" / ".cc-writes").mkdir(
                parents=True
            )

            cats = run_doctor(
                oacp_dir=hub_dir,
                project="testproj",
                runner=_fake_runner(),
                which_fn=_fake_which({"git", "python3", "gh"}),
            )

            workspace = next(cat for cat in cats if cat.name == "Workspace")
            agent_result = next(
                result for result in workspace.results if result.name == "agents/"
            )
            self.assertEqual(agent_result.message, "agents/ directory — 1 agent(s)")

            diagnostics = "\n".join(
                " ".join(
                    part
                    for part in (result.name, result.message, result.fix_hint or "")
                    if part
                )
                for category in cats
                for result in category.results
            )
            self.assertNotIn(".claude", diagnostics)


class TestCheckTrust(unittest.TestCase):
    KID = "a" * 43
    GOLDEN_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"

    def _catalog(self, project_dir: Path, agent: str = "alice") -> str:
        from message_signing import jwk_thumbprint
        from trust_root import import_public_stub

        project_dir.mkdir(parents=True, exist_ok=True)
        jwk = {"kty": "OKP", "crv": "Ed25519", "x": self.GOLDEN_X}
        kid = jwk_thumbprint(jwk)
        stub = {
            "kid": kid,
            "jwk": jwk,
            "agent": agent,
            "agent_urn": (
                f"urn:oacp:agent:123e4567-e89b-42d3-a456-426614174000:{agent}"
            ),
            "instance_urn": "urn:uuid:123e4567-e89b-42d3-a456-426614174111",
        }
        stub_path = project_dir / f"{agent}.pub.json"
        stub_path.write_text(json.dumps(stub), encoding="utf-8")
        import_public_stub(stub_path, project_dir, catalog_only=True)
        return kid

    def _pins(
        self,
        project_dir: Path,
        agent: str,
        kid: str,
        x: str,
        *,
        status: str = "active",
    ) -> None:
        pins = project_dir / "agents" / agent / "trust" / "allowed_signers.yaml"
        pins.parent.mkdir(parents=True, exist_ok=True)
        pins.write_text(
            "version: 1\nsigners:\n"
            f"  - {{agent: alice, kid: {kid}, status: {status}, "
            f"jwk: {{kty: OKP, crv: Ed25519, x: {x}}}}}\n",
            encoding="utf-8",
        )

    def test_skips_when_no_trust_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            (project_dir / "agents" / "claude").mkdir(parents=True)
            cat = check_trust(project_dir)
            self.assertEqual(cat.name, "Trust Root")
            self.assertEqual(cat.results[0].severity, Severity.skip)

    def test_clean_import_reports_ok(self) -> None:
        from message_signing import jwk_thumbprint
        from trust_root import import_public_stub

        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            (project_dir / "agents" / "claude").mkdir(parents=True)
            jwk = {"kty": "OKP", "crv": "Ed25519", "x": self.GOLDEN_X}
            stub = {
                "kid": jwk_thumbprint(jwk),
                "jwk": jwk,
                "agent": "iris",
                "agent_urn": (
                    "urn:oacp:agent:123e4567-e89b-42d3-a456-426614174000:iris"
                ),
                "instance_urn": "urn:uuid:123e4567-e89b-42d3-a456-426614174111",
            }
            stub_path = Path(td) / "k.pub.json"
            stub_path.write_text(json.dumps(stub), encoding="utf-8")
            import_public_stub(stub_path, project_dir, receiver="claude")

            cat = check_trust(project_dir)
            self.assertEqual(cat.worst_severity, Severity.ok)

    def test_pinned_but_not_cataloged_warns(self) -> None:
        from message_signing import jwk_thumbprint

        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            jwk = {"kty": "OKP", "crv": "Ed25519", "x": self.GOLDEN_X}
            self._pins(project_dir, "claude", jwk_thumbprint(jwk), self.GOLDEN_X)
            cat = check_trust(project_dir)
            names = [r.name for r in cat.results if r.severity == Severity.warn]
            self.assertIn("trust-pin-not-in-catalog", names)

    def test_revoked_pin_absent_from_catalog_is_not_completeness_gap(self) -> None:
        from message_signing import jwk_thumbprint

        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            (agent_dir / "config.yaml").write_text(
                "signing:\n  verify_mode: enforce\n",
                encoding="utf-8",
            )
            jwk = {"kty": "OKP", "crv": "Ed25519", "x": self.GOLDEN_X}
            self._pins(
                project_dir,
                "claude",
                jwk_thumbprint(jwk),
                self.GOLDEN_X,
                status="revoked",
            )

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.ok)
            self.assertIn("0 gap(s) across 1 receiver(s)", result.message)
            self.assertIn("0 catalog-to-pin, 0 pin-to-catalog", result.message)

    def test_completeness_warns_without_liveness_signal(self) -> None:
        """Reproduce the live cataloged kid + missing receiver pin shape."""
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            (agent_dir / "config.yaml").write_text(
                "signing:\n  verify_mode: warn\n",
                encoding="utf-8",
            )
            self._catalog(project_dir)

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.warn)
            self.assertIn("1 gap(s) across 1 receiver(s)", result.message)
            self.assertIn("1 catalog-to-pin, 0 pin-to-catalog", result.message)

    def test_completeness_summarizes_both_directions(self) -> None:
        from message_signing import b64url_encode, jwk_thumbprint

        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            (project_dir / "agents" / "claude").mkdir(parents=True)
            codex_dir = project_dir / "agents" / "codex"
            codex_dir.mkdir(parents=True)
            (codex_dir / "config.yaml").write_text(
                "signing:\n  verify_mode: warn\n",
                encoding="utf-8",
            )
            self._catalog(project_dir)
            other_x = b64url_encode(bytes([7]) * 32)
            other_jwk = {"kty": "OKP", "crv": "Ed25519", "x": other_x}
            self._pins(
                project_dir,
                "claude",
                jwk_thumbprint(other_jwk),
                other_x,
            )

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.warn)
            self.assertIn("3 gap(s) across 2 receiver(s)", result.message)
            self.assertIn("2 catalog-to-pin, 1 pin-to-catalog", result.message)

    def test_enforce_mode_promotes_completeness_gap_to_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            agent_dir = project_dir / "agents" / "claude"
            agent_dir.mkdir(parents=True)
            self._catalog(project_dir)
            (agent_dir / "config.yaml").write_text(
                "signing:\n  verify_mode: enforce\n",
                encoding="utf-8",
            )

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.error)
            self.assertIn("blocking because verify_mode=enforce", result.message)
            self.assertIn("claude", result.message)

    def test_enforce_error_localizes_gap_to_warn_mode_receiver(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            kid = self._catalog(project_dir)
            for receiver, mode in (("claude", "enforce"), ("codex", "warn")):
                agent_dir = project_dir / "agents" / receiver
                agent_dir.mkdir(parents=True)
                (agent_dir / "config.yaml").write_text(
                    f"signing:\n  verify_mode: {mode}\n",
                    encoding="utf-8",
                )
            self._pins(project_dir, "claude", kid, self.GOLDEN_X)

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.error)
            self.assertIn("claude=0 gap(s)", result.message)
            self.assertIn(
                "codex=1 gap(s) (1 catalog-to-pin, 0 pin-to-catalog)",
                result.message,
            )

    def test_self_catalog_identity_does_not_require_a_pin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            agent_dir = project_dir / "agents" / "alice"
            agent_dir.mkdir(parents=True)
            (agent_dir / "config.yaml").write_text(
                "signing:\n  verify_mode: warn\n",
                encoding="utf-8",
            )
            self._catalog(project_dir)

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.ok)
            self.assertIn("0 gap(s) across 1 receiver(s)", result.message)

    def test_unprofiled_agent_directory_is_not_counted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td) / "proj"
            claude_dir = project_dir / "agents" / "claude"
            claude_dir.mkdir(parents=True)
            (claude_dir / "config.yaml").write_text(
                "signing:\n  verify_mode: warn\n",
                encoding="utf-8",
            )
            (project_dir / "agents" / "gemini").mkdir(parents=True)
            kid = self._catalog(project_dir)
            self._pins(project_dir, "claude", kid, self.GOLDEN_X)

            cat = check_trust(project_dir)
            result = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )

            self.assertEqual(result.severity, Severity.ok)
            self.assertIn("0 gap(s) across 1 receiver(s)", result.message)

    def test_integrity_failure_is_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            project_dir = Path(td)
            self._pins(project_dir, "claude", self.KID, self.GOLDEN_X)
            cat = check_trust(project_dir)
            self.assertEqual(cat.worst_severity, Severity.error)
            names = [r.name for r in cat.results if r.severity == Severity.error]
            # the reader enforces integrity, so the bad kid surfaces as an
            # unreadable pins file carrying the thumbprint detail
            self.assertIn("trust-pins-unreadable", names)
            completeness = next(
                item for item in cat.results
                if item.name == "trust-pin-completeness"
            )
            self.assertIn("0 gap(s) across 0 receiver(s)", completeness.message)


class TestApplyFixes(unittest.TestCase):
    """Tests for the --fix path."""

    def _make_workspace(self, tmp, agents):
        """Create a minimal workspace with the given agent directories."""
        oacp_dir = Path(tmp)
        project_dir = oacp_dir / "projects" / "test"
        for agent in agents:
            (project_dir / "agents" / agent).mkdir(parents=True)
        # workspace.json
        _write(project_dir / "workspace.json", json.dumps({
            "project_name": "test",
            "agents": agents,
        }))
        # template
        tmpl_dir = oacp_dir / "templates"
        tmpl_dir.mkdir(parents=True, exist_ok=True)
        _write(tmpl_dir / "agent_status.template.yaml", (
            "runtime: claude\n"
            "model: claude-opus-4-6\n"
            "status: available\n"
            'updated_at: "2026-02-16T20:00:00Z"\n'
        ))
        return oacp_dir

    def test_create_status_sets_correct_runtime(self):
        """status.yaml created by --fix should have the agent's runtime, not 'claude'."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = self._make_workspace(tmp, ["codex"])
            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed = apply_fixes(cats, oacp_dir, "test")

            self.assertTrue(any("codex/status.yaml" in f for f in fixed))

            import yaml
            status_file = oacp_dir / "projects" / "test" / "agents" / "codex" / "status.yaml"
            data = yaml.safe_load(status_file.read_text())
            self.assertEqual(data["runtime"], "codex")

    def test_create_status_sets_cursor_runtime(self):
        """Cursor is a recognized runtime when doctor creates status.yaml."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = self._make_workspace(tmp, ["cursor"])
            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed = apply_fixes(cats, oacp_dir, "test")

            self.assertTrue(any("cursor/status.yaml" in f for f in fixed))

            import yaml
            status_file = oacp_dir / "projects" / "test" / "agents" / "cursor" / "status.yaml"
            data = yaml.safe_load(status_file.read_text())
            self.assertEqual(data["runtime"], "cursor")

    def test_create_status_unknown_runtime(self):
        """Agents not in VALID_RUNTIMES get runtime: unknown."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = self._make_workspace(tmp, ["iris"])
            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed = apply_fixes(cats, oacp_dir, "test")

            self.assertTrue(any("iris/status.yaml" in f for f in fixed))

            import yaml
            status_file = oacp_dir / "projects" / "test" / "agents" / "iris" / "status.yaml"
            data = yaml.safe_load(status_file.read_text())
            self.assertEqual(data["runtime"], "unknown")

    def test_create_status_claude_stays_claude(self):
        """Claude agent gets runtime: claude (template default is correct)."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = self._make_workspace(tmp, ["claude"])
            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            apply_fixes(cats, oacp_dir, "test")

            import yaml
            status_file = oacp_dir / "projects" / "test" / "agents" / "claude" / "status.yaml"
            data = yaml.safe_load(status_file.read_text())
            self.assertEqual(data["runtime"], "claude")

    def test_fix_missing_inbox(self):
        """--fix creates missing inbox directories."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = Path(tmp)
            project_dir = oacp_dir / "projects" / "test"
            # Create agent dir without inbox
            (project_dir / "agents" / "claude").mkdir(parents=True)
            _write(project_dir / "workspace.json", json.dumps({
                "project_name": "test", "agents": ["claude"],
            }))

            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed = apply_fixes(cats, oacp_dir, "test")

            self.assertTrue(any("inbox" in f for f in fixed))
            self.assertTrue((project_dir / "agents" / "claude" / "inbox").is_dir())

    def test_fix_stale_status(self):
        """--fix updates stale status.yaml timestamps."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = Path(tmp)
            project_dir = oacp_dir / "projects" / "test"
            agent_dir = project_dir / "agents" / "claude"
            (agent_dir / "inbox").mkdir(parents=True)
            _write(agent_dir / "status.yaml", (
                "runtime: claude\n"
                "status: available\n"
                'updated_at: "2020-01-01T00:00:00Z"\n'
            ))
            _write(project_dir / "workspace.json", json.dumps({
                "project_name": "test", "agents": ["claude"],
            }))

            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed = apply_fixes(cats, oacp_dir, "test")

            self.assertTrue(any("timestamp" in f for f in fixed))
            import yaml
            data = yaml.safe_load((agent_dir / "status.yaml").read_text())
            # Should be recent, not 2020
            self.assertNotIn("2020", data["updated_at"])

    def test_fix_idempotent(self):
        """Running --fix twice produces no fixes on the second run."""
        with tempfile.TemporaryDirectory() as tmp:
            oacp_dir = self._make_workspace(tmp, ["codex"])
            cats = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed1 = apply_fixes(cats, oacp_dir, "test")
            self.assertTrue(len(fixed1) > 0)

            # Second run
            cats2 = run_doctor(project="test", oacp_dir=oacp_dir)
            fixed2 = apply_fixes(cats2, oacp_dir, "test")
            self.assertEqual(len(fixed2), 0)


class TestTrustedScriptPins(unittest.TestCase):
    """The envelope.trusted_scripts block: malformed entries error, a missing
    or changed pinned file warns, a current pin is ok, an absent block adds
    nothing."""

    def _results(self, td: str, config: str) -> list:
        import hashlib
        import yaml

        project_dir = Path(td) / "proj"
        agent_dir = project_dir / "agents" / "claude"
        (agent_dir / "audit" / "autonomy_decisions").mkdir(parents=True)
        script = Path(td) / "tools" / "finish.sh"
        script.parent.mkdir()
        script.write_text("#!/usr/bin/env bash\ngit status\n", encoding="utf-8")
        digest = hashlib.sha256(script.read_bytes()).hexdigest()
        _write(agent_dir / "config.yaml", config.format(script=script, digest=digest, td=td))
        cat = check_autonomy(project_dir, yaml_loader=yaml.safe_load)
        return [r for r in cat.results if r.name.startswith("claude/envelope.trusted_scripts")]

    def test_current_pin_is_ok(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            results = self._results(
                td,
                "autonomy:\n  default_mode: always_pause\n"
                "envelope:\n  trusted_scripts:\n"
                "    - path: {script}\n      sha256: {digest}\n      env: [OACP_DONE_TYPE]\n",
            )
        self.assertEqual([(r.severity, r.message) for r in results],
                         [(Severity.ok, "claude/envelope.trusted_scripts — 1 of 1 pin(s) current")])

    def test_stale_and_missing_pins_warn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            results = self._results(
                td,
                "envelope:\n  trusted_scripts:\n"
                "    - path: {script}\n      sha256: '" + "0" * 64 + "'\n"
                "    - path: {td}/tools/gone.sh\n      sha256: '" + "1" * 64 + "'\n",
            )
        self.assertEqual(results[0].severity, Severity.warn)
        self.assertIn("0 of 2 pin(s) current", results[0].message)
        self.assertEqual([r.severity for r in results[1:]], [Severity.warn, Severity.warn])
        self.assertIn("stale pin", results[1].message)
        self.assertIn("oacp trust pin-script", results[1].fix_hint or "")
        self.assertIn("pinned script missing", results[2].message)

    def test_malformed_block_errors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            results = self._results(
                td,
                "envelope:\n  trusted_scripts:\n"
                "    - path: scripts/relative.sh\n      sha256: {digest}\n",
            )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].severity, Severity.error)
        self.assertIn("trusted_scripts[0].path", results[0].message)

    def test_absent_block_adds_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            results = self._results(td, "autonomy:\n  default_mode: always_pause\n")
        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
