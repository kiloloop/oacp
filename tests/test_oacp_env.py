# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/_oacp_env.py."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _oacp_env import OacpHomeError, resolve_oacp_home  # noqa: E402


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class TestResolveOacpHome(unittest.TestCase):
    def test_explicit_path_wins(self) -> None:
        resolved = resolve_oacp_home("/tmp/custom-oacp")
        self.assertEqual(resolved, Path("/tmp/custom-oacp"))

    def test_env_var_wins_when_present(self) -> None:
        with mock.patch.dict(os.environ, {"OACP_HOME": "/tmp/env-oacp"}, clear=False):
            resolved = resolve_oacp_home()
        self.assertEqual(resolved, Path("/tmp/env-oacp"))

    def test_discovers_home_from_oacp_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            oacp_home = root / "hq-src" / "oacp_home"
            workspace = oacp_home / "projects" / "demo" / "workspace.json"
            _write(workspace, '{"project_name": "demo"}')
            repo_dir.mkdir(parents=True, exist_ok=True)
            (repo_dir / ".oacp").symlink_to(workspace)

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("OACP_HOME", None)
                resolved = resolve_oacp_home(cwd=repo_dir)

            self.assertEqual(resolved.resolve(), oacp_home.resolve())

    def test_discovers_home_from_parent_repo_marker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            nested_dir = repo_dir / "subdir" / "deep"
            oacp_home = root / "hq-src" / "oacp_home"
            workspace = oacp_home / "projects" / "demo" / "workspace.json"
            _write(workspace, '{"project_name": "demo"}')
            nested_dir.mkdir(parents=True, exist_ok=True)
            (repo_dir / ".oacp").symlink_to(workspace)

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("OACP_HOME", None)
                resolved = resolve_oacp_home(cwd=nested_dir)

            self.assertEqual(resolved.resolve(), oacp_home.resolve())

    def test_discovers_home_from_workspace_json_in_project_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            oacp_home = Path(tmp) / "hq-src" / "oacp_home"
            project_dir = oacp_home / "projects" / "demo"
            workspace = project_dir / "workspace.json"
            _write(workspace, '{"project_name": "demo"}')

            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("OACP_HOME", None)
                resolved = resolve_oacp_home(cwd=project_dir)

            self.assertEqual(resolved.resolve(), oacp_home.resolve())


class TestMissingHome(unittest.TestCase):
    """A repo whose link leads to a home that was moved or deleted."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.home = self.root / "home"
        self.workspace = self.home / "projects" / "my demo" / "workspace.json"
        _write(self.workspace, '{"project_name": "my demo"}')
        self.repo = self.root / "repo"
        (self.repo / "src").mkdir(parents=True)
        (self.repo / ".oacp").symlink_to(self.workspace)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("OACP_HOME", None)

    def test_is_an_error_that_tells_how_to_repair_the_link(self) -> None:
        moved = self.root / "moved home"
        self.home.rename(moved)
        for cwd in (self.repo, self.repo / "src"):
            with self.subTest(cwd=cwd), self.assertRaises(OacpHomeError) as caught:
                resolve_oacp_home(cwd=cwd)
        self.assertIn(str(self.home), str(caught.exception))
        command = str(caught.exception).split("again: ")[1]
        subprocess.run(
            ["sh", "-c", command], check=True, env={**os.environ, "OACP_HOME": str(moved)}
        )
        self.assertEqual(resolve_oacp_home(cwd=self.repo), moved)

    def test_named_home_needs_no_link(self) -> None:
        self.home.rename(self.root / "moved")
        self.assertEqual(resolve_oacp_home("/x", cwd=self.repo), Path("/x"))
        with mock.patch.dict(os.environ, {"OACP_HOME": "/y"}):
            self.assertEqual(resolve_oacp_home(cwd=self.repo), Path("/y"))

    def test_home_without_this_project_is_still_the_linked_one(self) -> None:
        self.workspace.unlink()
        self.workspace.parent.rmdir()
        self.assertEqual(resolve_oacp_home(cwd=self.repo), self.home)

    def test_command_that_creates_or_checks_the_home_gets_it(self) -> None:
        self.home.rename(self.root / "moved")
        self.assertEqual(resolve_oacp_home(cwd=self.repo, missing_ok=True), self.home)

    def test_home_that_cannot_be_looked_at_is_not_missing(self) -> None:
        with mock.patch.object(Path, "stat", side_effect=PermissionError(13, "denied")):
            self.assertEqual(resolve_oacp_home(cwd=self.repo), self.home)

    def test_other_links_are_no_markers(self) -> None:
        for target in ("gone", ".oacp"):  # the second is a loop
            with self.subTest(target=target):
                (self.repo / ".oacp").unlink()
                (self.repo / ".oacp").symlink_to(target)
                self.assertEqual(
                    resolve_oacp_home(cwd=self.repo), Path.home() / "oacp"
                )


if __name__ == "__main__":
    unittest.main()
