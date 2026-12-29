# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""Tests for update_workspace.sh."""

from __future__ import annotations

import json
import os
import sys
import subprocess
import tempfile
import unittest
from pathlib import Path

BASH = "/bin/bash" if Path("/bin/bash").is_file() else "bash"
SCRIPT = str(Path(__file__).resolve().parent.parent / "scripts" / "update_workspace.sh")


def run_update(project_root: str, *extra_args: str, env_override: dict | None = None) -> subprocess.CompletedProcess:
    """Run update_workspace.sh against a temp workspace."""
    project_name = os.path.basename(project_root)
    hub_root = os.path.dirname(os.path.dirname(project_root))  # strip projects/<name>
    env = os.environ.copy()
    env["OACP_HOME"] = hub_root
    if env_override:
        env.update(env_override)
    return subprocess.run(
        [BASH, SCRIPT, project_name, *extra_args],
        capture_output=True,
        text=True,
        errors="surrogateescape",
        env=env,
    )


def make_workspace(tmp: str, agents=("codex", "claude", "gemini")) -> str:
    """Create a minimal workspace directory (simulates init having been run)."""
    project_root = os.path.join(tmp, "projects", "testproj")
    os.makedirs(project_root)
    for agent in agents:
        os.makedirs(os.path.join(project_root, "agents", agent))
    return project_root


class TestGuard(unittest.TestCase):
    """Workspace must already exist."""

    def test_nonexistent_workspace_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            hub = os.path.join(tmp, "hub")
            os.makedirs(os.path.join(hub, "projects"))
            env = os.environ.copy()
            env["OACP_HOME"] = hub
            result = subprocess.run(
                [BASH, SCRIPT, "no-such-project"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("does not exist", result.stderr)

    def test_no_args_shows_usage(self):
        result = subprocess.run(
            [BASH, SCRIPT],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Usage:", result.stdout)

    def test_path_traversal_rejected(self):
        result = subprocess.run(
            [BASH, SCRIPT, "../../etc"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("must not contain", result.stderr)

    def test_dot_project_rejected(self):
        result = subprocess.run(
            [BASH, SCRIPT, ".hidden"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("must not contain", result.stderr)

    def test_empty_project_name_changes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            projects = Path(tmp, "projects")
            projects.mkdir()
            env = {**os.environ, "OACP_HOME": tmp}
            result = subprocess.run(
                [BASH, SCRIPT, ""], capture_output=True, text=True, env=env
            )
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("project name must not be empty", result.stderr)
            self.assertEqual(list(projects.iterdir()), [])

    def test_repo_without_value_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            result = run_update(root, "--repo")
            self.assertEqual(result.returncode, 2)
            self.assertIn("--repo requires a value", result.stderr)


class TestDirectoryCreation(unittest.TestCase):
    """Creates missing dirs that the workspace layout (`oacp init`) defines."""

    def test_creates_state_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            result = run_update(root)
            self.assertEqual(result.returncode, 0)
            self.assertTrue(os.path.isdir(os.path.join(root, "state")))

    def test_creates_dead_letter_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            for agent in ("codex", "claude", "gemini"):
                self.assertTrue(
                    os.path.isdir(os.path.join(root, "agents", agent, "dead_letter")),
                    f"dead_letter missing for {agent}",
                )

    def test_creates_inbox_archive_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            for agent in ("codex", "claude", "gemini"):
                self.assertTrue(
                    os.path.isdir(
                        os.path.join(root, "agents", agent, "inbox", "archive")
                    ),
                    f"inbox/archive missing for {agent}",
                )

    def test_creates_logs_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertTrue(os.path.isdir(os.path.join(root, "logs")))

    def test_creates_memory_archive_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertTrue(os.path.isdir(os.path.join(root, "memory", "archive")))

    def test_creates_all_expected_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            expected = [
                "agents/codex/inbox", "agents/codex/inbox/archive",
                "agents/codex/outbox", "agents/codex/dead_letter",
                "agents/codex/audit/autonomy_decisions",
                "agents/claude/inbox", "agents/claude/inbox/archive",
                "agents/claude/outbox", "agents/claude/dead_letter",
                "agents/claude/audit/autonomy_decisions",
                "agents/gemini/inbox", "agents/gemini/inbox/archive",
                "agents/gemini/outbox", "agents/gemini/dead_letter",
                "agents/gemini/audit/autonomy_decisions",
                "packets/review", "packets/findings", "packets/test", "packets/deploy",
                "checkpoints", "merges", "memory", "memory/archive", "artifacts", "state", "logs",
            ]
            for d in expected:
                self.assertTrue(os.path.isdir(os.path.join(root, d)), f"Missing: {d}")


class TestIdempotency(unittest.TestCase):
    """Second run should report 0 created."""

    def test_second_run_zero_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            result = run_update(root)
            self.assertEqual(result.returncode, 0)
            self.assertIn("0 created", result.stdout)


class TestGitkeep(unittest.TestCase):
    """Creates .gitkeep in placeholder dirs but not in memory/state/logs."""

    def test_gitkeep_in_inbox(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertTrue(os.path.isfile(os.path.join(root, "agents", "codex", "inbox", ".gitkeep")))

    def test_gitkeep_in_dead_letter(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertTrue(os.path.isfile(os.path.join(root, "agents", "claude", "dead_letter", ".gitkeep")))

    def test_gitkeep_in_inbox_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertTrue(
                os.path.isfile(
                    os.path.join(
                        root, "agents", "claude", "inbox", "archive", ".gitkeep"
                    )
                )
            )

    def test_gitkeep_in_autonomy_audit_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertTrue(
                os.path.isfile(
                    os.path.join(
                        root,
                        "agents",
                        "codex",
                        "audit",
                        "autonomy_decisions",
                        ".gitkeep",
                    )
                )
            )

    def test_no_gitkeep_in_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertFalse(os.path.isfile(os.path.join(root, "memory", ".gitkeep")))

    def test_no_gitkeep_in_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertFalse(os.path.isfile(os.path.join(root, "state", ".gitkeep")))

    def test_no_gitkeep_in_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            self.assertFalse(os.path.isfile(os.path.join(root, "logs", ".gitkeep")))


class TestMemoryFiles(unittest.TestCase):
    """Recreates memory files if missing, never overwrites existing."""

    def test_creates_memory_files_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            for f in ("project_facts.md", "decision_log.md", "open_threads.md", "known_debt.md"):
                path = os.path.join(root, "memory", f)
                self.assertTrue(os.path.isfile(path), f"Missing: memory/{f}")
                self.assertGreater(os.path.getsize(path), 0, f"Empty: memory/{f}")

    def test_never_overwrites_existing_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            os.makedirs(os.path.join(root, "memory"))
            sentinel = "DO NOT OVERWRITE THIS CONTENT"
            facts_path = os.path.join(root, "memory", "project_facts.md")
            with open(facts_path, "w") as f:
                f.write(sentinel)
            run_update(root)
            with open(facts_path) as f:
                self.assertEqual(f.read(), sentinel)

    def test_creates_known_debt_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            known_debt_path = os.path.join(root, "memory", "known_debt.md")
            with open(known_debt_path) as f:
                content = f.read()
            self.assertIn("# Known Debt", content)
            self.assertIn("| Item | Severity | Date Found | Source | Status |", content)


class TestAutonomyConfig(unittest.TestCase):
    """Backfills receiver autonomy config and audit dirs."""

    def test_creates_receiver_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            config_path = os.path.join(root, "agents", "codex", "config.yaml")
            self.assertTrue(os.path.isfile(config_path))
            with open(config_path) as f:
                content = f.read()
            self.assertIn("default_mode: always_pause", content)

    def test_never_overwrites_receiver_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            config_path = os.path.join(root, "agents", "codex", "config.yaml")
            os.makedirs(os.path.dirname(config_path), exist_ok=True)
            with open(config_path, "w") as f:
                f.write("custom: true\n")
            run_update(root)
            with open(config_path) as f:
                self.assertEqual(f.read(), "custom: true\n")


class TestNeverRemovesFiles(unittest.TestCase):
    """Update must never delete existing files."""

    def test_existing_files_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            os.makedirs(os.path.join(root, "packets", "review"))
            custom = os.path.join(root, "packets", "review", "my_packet.md")
            with open(custom, "w") as f:
                f.write("custom content")
            run_update(root)
            self.assertTrue(os.path.isfile(custom))
            with open(custom) as f:
                self.assertEqual(f.read(), "custom content")


class TestDryRun(unittest.TestCase):
    """--dry-run makes no filesystem changes."""

    def test_dry_run_no_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp, agents=())
            result = run_update(root, "--dry-run")
            self.assertEqual(result.returncode, 0)
            self.assertIn("dry-run", result.stdout)
            # Only the base project dir should exist — nothing else created
            entries = set()
            for dirpath, dirnames, filenames in os.walk(root):
                for d in dirnames:
                    entries.add(os.path.join(dirpath, d))
                for f in filenames:
                    entries.add(os.path.join(dirpath, f))
            self.assertEqual(len(entries), 0, f"Dry-run created files: {entries}")

    def test_dry_run_counts_missing_known_debt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            run_update(root)
            os.remove(os.path.join(root, "memory", "known_debt.md"))

            result = run_update(root, "--dry-run")

            self.assertEqual(result.returncode, 0)
            self.assertIn("file memory/known_debt.md (dry-run)", result.stdout)
            self.assertIn("1 created", result.stdout)
            self.assertFalse(os.path.exists(os.path.join(root, "memory", "known_debt.md")))


class TestSymlinks(unittest.TestCase):
    """--link creates and updates artifact symlinks."""

    def test_link_creates_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            repo = os.path.join(tmp, "repo")
            src_dir = os.path.join(repo, "reports")
            os.makedirs(src_dir)
            run_update(root, "--repo", repo, "--link", "reports:reports")
            link = os.path.join(root, "artifacts", "reports")
            self.assertTrue(os.path.islink(link))
            self.assertEqual(os.readlink(link), src_dir)

    def test_link_updates_existing_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            repo = os.path.join(tmp, "repo")
            old_dir = os.path.join(repo, "old_reports")
            new_dir = os.path.join(repo, "reports")
            os.makedirs(old_dir)
            os.makedirs(new_dir)
            # Create initial symlink to old target
            os.makedirs(os.path.join(root, "artifacts"))
            os.symlink(old_dir, os.path.join(root, "artifacts", "reports"))
            # Update to new target
            run_update(root, "--repo", repo, "--link", "reports:reports")
            link = os.path.join(root, "artifacts", "reports")
            self.assertEqual(os.readlink(link), new_dir)

    def test_link_without_repo_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            result = run_update(root, "--link", "reports:reports")
            self.assertEqual(result.returncode, 2)
            self.assertIn("--link requires --repo", result.stderr)

    def test_broken_symlink_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            os.makedirs(os.path.join(root, "artifacts"))
            os.symlink("/nonexistent/path", os.path.join(root, "artifacts", "broken"))
            result = run_update(root)
            self.assertEqual(result.returncode, 1)
            self.assertIn("broken symlink", result.stdout)
            self.assertIn("1 warnings", result.stdout)


def tree(root: str) -> list:
    return sorted(
        (str(path.relative_to(root)), path.is_symlink()) for path in Path(root).rglob("*")
    )


class TestLinkEdgeCases(unittest.TestCase):
    """--link never replaces real files, and is checked before anything changes."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = os.path.realpath(tmp.name)
        self.root = make_workspace(self.tmp)
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(os.path.join(self.repo, "docs", "api"))
        Path(self.repo, "README.md").write_text("readme", encoding="utf-8")
        self.artifacts = os.path.join(self.root, "artifacts")
        os.makedirs(self.artifacts)

    def link(self, *links: str, repo: str | None = None, cwd: str | None = None):
        args = ["--repo", repo or self.repo]
        for link in links:
            args += ["--link", link]
        before = os.getcwd()
        os.chdir(cwd or before)
        try:
            return run_update(self.root, *args)
        finally:
            os.chdir(before)

    def artifact(self, name: str) -> str:
        return os.path.join(self.artifacts, name)

    def test_real_folder_and_file_are_left_as_they_are(self):
        os.makedirs(self.artifact("docs"))
        Path(self.artifact("notes")).write_text("mine", encoding="utf-8")
        run_update(self.root)
        before = tree(self.artifacts)
        result = self.link("docs:docs", "docs:notes")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout.count("left as it is"), 2)
        self.assertEqual(tree(self.artifacts), before)
        self.assertEqual(Path(self.artifact("notes")).read_text(encoding="utf-8"), "mine")

    def test_single_file_can_be_linked(self):
        result = self.link("README.md:README.md")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(
            os.readlink(self.artifact("README.md")), os.path.join(self.repo, "README.md")
        )

    def test_relative_repo_gives_a_working_link(self):
        for repo, cwd in (
            ("repo", self.tmp), (".", self.repo), ("../repo", self.repo), ("./repo/", self.tmp)
        ):
            with self.subTest(repo=repo):
                result = self.link("docs:docs", repo=repo, cwd=cwd)
                self.assertEqual(result.returncode, 0, result.stdout)
                self.assertEqual(
                    os.readlink(self.artifact("docs")), os.path.join(self.repo, "docs")
                )

    def test_repaired_link_is_no_warning(self):
        os.symlink("/nonexistent/path", self.artifact("docs"))
        dry = run_update(self.root, "--repo", self.repo, "--link", "docs:docs", "--dry-run")
        self.assertEqual(dry.returncode, 0, dry.stdout)
        self.assertFalse(os.path.exists(self.artifact("docs")))
        result = self.link("docs:docs")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertNotIn("broken symlink", result.stdout)

    def test_link_into_a_subfolder(self):
        for _ in range(2):
            result = self.link("docs:new/place/docs/")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                os.readlink(self.artifact("new/place/docs")), os.path.join(self.repo, "docs")
            )

    def test_link_whose_source_is_gone_is_a_warning(self):
        links = ("docs:docs", "docs:nested/docs")
        self.assertEqual(self.link(*links).returncode, 0)
        os.rename(os.path.join(self.repo, "docs"), os.path.join(self.repo, "moved"))
        for link in links:
            with self.subTest(link=link):
                result = self.link(link)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(os.path.join(self.repo, "docs"), result.stdout)
        self.assertIn("2 warnings", self.link(*links).stdout)

    def test_dry_run_foresees_a_link_through_another_spelling(self):
        for extra in (["--dry-run"], []):
            result = run_update(
                self.root, "--repo", self.repo, "--link", "docs:parent",
                "--link", "docs:.//parent/./x", *extra,
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("not linked: artifacts/parent/x", result.stdout)

    def test_link_through_another_link_does_not_reach_the_repo(self):
        before = tree(self.repo)
        for extra in (["--dry-run"], [], []):
            result = run_update(
                self.root, "--repo", self.repo, "--link", "docs:docs",
                "--link", "README.md:docs/README.md", *extra,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("leads out of artifacts/", result.stdout)
            self.assertEqual(tree(self.repo), before)

    def test_link_through_a_link_that_stays_inside(self):
        os.makedirs(self.artifact("v2"))
        os.symlink("v2", self.artifact("current"))
        result = self.link("docs:current/docs")
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertTrue(os.path.islink(self.artifact("v2/docs")))

    def test_link_through_a_broken_link(self):
        os.symlink("gone", self.artifact("current"))
        result = self.link("docs:current/docs")
        self.assertEqual(result.returncode, 1)
        self.assertIn("nowhere", result.stdout)

    def test_module_names_in_the_current_folder_do_no_harm(self):
        for name in ("shutil", "secrets"):
            Path(self.repo, f"{name}.py").write_text("KEY = 1\n", encoding="utf-8")
        result = self.link("docs:docs", cwd=self.repo)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_link_changes_nothing(self):
        before = tree(self.root)
        for link in (
            "docs", ":all", "docs:", ":", "docs:../x", "docs:a/../../x", "docs:..", "docs:/x",
            "docs:.", "docs:./", "docs:./.",
        ):
            with self.subTest(link=link):
                result = self.link("docs:good", link)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("--link", result.stderr)
                self.assertEqual(tree(self.root), before)
        self.assertEqual(self.link("docs:.docs", "docs:...").returncode, 0)

    def test_link_without_repo_changes_nothing(self):
        before = tree(self.root)
        self.assertEqual(run_update(self.root, "--link", "docs:docs").returncode, 2)
        self.assertEqual(tree(self.root), before)


class TestWorkspaceJson(unittest.TestCase):
    """A write that fails midway keeps the old workspace.json."""

    def test_failed_write_keeps_the_old_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp)
            self.assertEqual(run_update(root).returncode, 0)
            target = Path(root, "workspace.json")
            data = json.loads(target.read_text(encoding="utf-8"))
            target.write_text(json.dumps({**data, "note": "x" * 40000}), encoding="utf-8")
            before = target.read_bytes()
            # A file size limit stands in for a full disk.
            result = subprocess.run(
                [BASH, "-c", 'ulimit -f 20; trap "" XFSZ; exec "$@"', "_",
                 BASH, SCRIPT, "testproj"],
                capture_output=True, text=True, env={**os.environ, "OACP_HOME": tmp},
            )
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("cannot write", result.stderr)
            self.assertEqual(target.read_bytes(), before)
            self.assertEqual(list(Path(root).glob(".workspace.json.*")), [])
            self.assertEqual(run_update(root).returncode, 0)


class TestExistingRoster(unittest.TestCase):
    """Migration uses existing synthetic agents, never a default roster."""

    def test_empty_roster_stays_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_workspace(tmp, agents=())
            result = run_update(root)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((Path(root) / "agents").exists())
            self.assertNotIn("agents/", result.stdout)
            self.assertIn("0 created", run_update(root).stdout)

    def test_custom_roster_and_current_policy_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(make_workspace(tmp, agents=("alice", "bob")))
            hidden = root / "agents" / ".scratch"
            hidden.mkdir()
            (root / "agents" / "not-an-agent.txt").write_text("keep")
            policy = root / "agents" / "alice" / "config.yaml"
            policy.write_bytes(b"# Synthetic policy format and identity.\nautonomy: {default_mode: always_pause}\nauth: synthetic-trailer\n")
            policy.chmod(0o600)
            card = root / "agents" / "alice" / "agent_card.yaml"
            card.write_text("name: alice\ncustom: keep\n")
            status_file = root / "agents" / "alice" / "status.yaml"
            status_file.write_text("state: custom\n")
            before = {path: (path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns)
                      for path in (policy, card, status_file)}
            preview = run_update(str(root), "--dry-run", "--quiet")
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertIn("agents/bob/inbox", preview.stdout)
            self.assertFalse((root / "agents" / "bob" / "inbox").exists())
            result = run_update(str(root))
            self.assertEqual(result.returncode, 0, result.stderr)
            for agent in ("alice", "bob"):
                self.assertTrue((root / "agents" / agent / "inbox/archive/.gitkeep").is_file())
                self.assertTrue((root / "agents" / agent / "config.yaml").is_file())
            self.assertEqual(sorted(p.name for p in (root / "agents").iterdir()),
                             [".scratch", "alice", "bob", "not-an-agent.txt"])
            self.assertEqual(list(hidden.iterdir()), [])
            for path, metadata in before.items():
                self.assertEqual((path.read_bytes(), path.stat().st_mode, path.stat().st_mtime_ns), metadata)
            self.assertIn("0 created", run_update(str(root)).stdout)

    def test_backslash_project_is_rejected_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {**os.environ, "OACP_HOME": tmp}
            result = subprocess.run([BASH, SCRIPT, "nested\\project"],
                                    capture_output=True, text=True, env=env)
            self.assertEqual(result.returncode, 2)
            self.assertIn("must not contain", result.stderr)
            self.assertEqual(list(Path(tmp).iterdir()), [])


class TestLayoutDecoder(unittest.TestCase):
    def test_decoder_failure_stops_before_any_workspace_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(make_workspace(tmp, agents=()))
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            wrapper = bin_dir / "python3"
            # Synthetic interpreter failure after partial decoder output.
            wrapper.write_text(
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "if len(sys.argv) > 2 and 'data = json.loads' in sys.argv[2]:\n"
                "    sys.stdout.buffer.write(b'Dmust-not-be-created\\0')\n"
                "    print('synthetic decoder failure', file=sys.stderr)\n"
                "    sys.exit(9)\n"
                "os.execv(sys.executable, [sys.executable, *sys.argv[1:]])\n"
            )
            wrapper.chmod(0o755)
            for flags in ((), ("--dry-run",)):
                with self.subTest(flags=flags):
                    result = run_update(str(root), *flags, env_override={
                        "PATH": str(bin_dir) + os.pathsep + os.environ["PATH"],
                        "TMPDIR": str(tmp),
                    })
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("synthetic decoder failure", result.stderr)
                    self.assertEqual(list(root.iterdir()), [])
                    self.assertNotIn("Updated workspace:", result.stdout)
                    self.assertEqual(list(Path(tmp).glob("oacp-layout.*")), [])

    def test_non_utf8_existing_agent_path_round_trips_where_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(make_workspace(tmp, agents=()))
            agents = root / "agents"
            agents.mkdir()
            raw_agent = os.fsencode(agents) + b"/agent-\xff"
            try:
                os.mkdir(raw_agent)
            except (OSError, UnicodeError) as exc:
                self.skipTest(f"filesystem rejects non-UTF8 directory names: {exc}")
            preview = run_update(str(root), "--dry-run")
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertFalse(os.path.isdir(raw_agent + b"/inbox"))
            applied = run_update(str(root))
            self.assertEqual(applied.returncode, 0, applied.stderr)
            self.assertTrue(os.path.isfile(raw_agent + b"/inbox/archive/.gitkeep"))
            self.assertEqual(os.listdir(os.fsencode(agents)), [b"agent-\xff"])
            repeated = run_update(str(root))
            self.assertEqual(repeated.returncode, 0, repeated.stderr)
            self.assertIn("0 created", repeated.stdout)


if __name__ == "__main__":
    unittest.main()
