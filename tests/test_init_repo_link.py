# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""`oacp init --repo` links the repo to its workspace, and never at the cost of
something already there."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import init_project_workspace  # noqa: E402
from _oacp_env import resolve_oacp_home  # noqa: E402
from init_project_workspace import initialize_workspace, main, plan_workspace  # noqa: E402

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _git(repo: Path, *args: str) -> str:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, check=True
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    return path


def _init(tmp_path: Path, repo: Path, name: str = "demo") -> dict:
    return initialize_workspace(name, oacp_root=tmp_path / "home", repo_dir=repo, agents=["a"])


def test_the_link_names_this_workspace_and_resolves_the_home(tmp_path, repo, monkeypatch):
    result = _init(tmp_path, repo)
    assert result["repo_link"]["status"] == "created"
    workspace = json.loads((repo / ".oacp").read_text())
    assert workspace["project_name"] == "demo"
    monkeypatch.delenv("OACP_HOME", raising=False)
    assert resolve_oacp_home(cwd=repo) == (tmp_path / "home").resolve()


def test_a_relative_home_still_gives_an_absolute_target(tmp_path, repo, monkeypatch):
    monkeypatch.chdir(tmp_path)
    initialize_workspace("demo", oacp_root=Path("home"), repo_dir=repo, agents=["a"])
    assert (repo / ".oacp").is_file()
    assert os.path.isabs(os.readlink(repo / ".oacp"))


@pytest.mark.parametrize("kind", ["file", "directory", "other_link", "dangling_link", "loop"])
def test_anything_already_there_is_kept(tmp_path, repo, kind, capsys):
    marker = repo / ".oacp"
    if kind == "file":
        marker.write_text("mine")
    elif kind == "directory":
        marker.mkdir()
    else:
        marker.symlink_to({"other_link": repo, "dangling_link": repo / "gone", "loop": marker}[kind])
    before = marker.lstat()
    argv = ["demo", "--oacp-dir", str(tmp_path / "home"), "--agents", "a", "--repo", str(repo)]
    assert main(argv) == 0
    after = marker.lstat()
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    out = capsys.readouterr().out
    assert "already exists" in out
    # Only a link can be replaced without losing what was there.
    assert ("ln -sfn" in out) is (kind not in ("file", "directory"))


def test_the_replace_command_works_as_printed_for_a_path_with_a_space(tmp_path, capsys):
    repo = tmp_path / "my repo"
    repo.mkdir()
    (repo / ".oacp").symlink_to(tmp_path)
    argv = ["demo", "--oacp-dir", str(tmp_path / "my home"), "--agents", "a", "--repo", str(repo)]
    assert main(argv) == 0
    command = capsys.readouterr().out.partition("To point it here: ")[2].splitlines()[0]
    subprocess.run(shlex.split(command), check=True)
    assert json.loads((repo / ".oacp").read_text())["project_name"] == "demo"


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_the_advice_for_a_file_or_directory_touches_nothing_until_it_is_moved(
    tmp_path, kind, capsys
):
    repo = tmp_path / "my repo"
    marker = repo / ".oacp"
    repo.mkdir()
    mine = marker
    if kind == "directory":
        marker.mkdir()
        mine = marker / "workspace.json"  # the name a link made in here would take
    mine.write_text("mine")
    argv = ["demo", "--oacp-dir", str(tmp_path / "my home"), "--agents", "a", "--repo", str(repo)]
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert "move it aside" in out
    command = out.partition("then run: ")[2].splitlines()[0]
    subprocess.run(["sh", "-c", command], check=False)  # too early: it is still there
    assert not marker.is_symlink() and mine.read_text() == "mine"
    assert kind == "file" or list(marker.iterdir()) == [mine]
    aside = repo / "aside"
    marker.rename(aside)
    subprocess.run(["sh", "-c", command], check=True)
    assert json.loads(marker.read_text())["project_name"] == "demo"
    assert (aside / "workspace.json" if kind == "directory" else aside).read_text() == "mine"


def test_a_link_to_this_workspace_is_recognized(tmp_path, repo):
    target = tmp_path / "home" / "projects" / "demo" / "workspace.json"
    (repo / ".oacp").symlink_to(target)
    result = _init(tmp_path, repo)
    assert result["repo_link"]["status"] == "linked" and result["warnings"] == []


@needs_git
def test_git_status_stays_clean_and_the_tracked_ignore_file_is_untouched(tmp_path, repo):
    _git(repo, "init", "-q")
    exclude = repo / ".git" / "info" / "exclude"
    exclude.parent.mkdir(exist_ok=True)
    exclude.write_text("*.log")  # no final newline: the entry must get its own line
    result = _init(tmp_path, repo)
    assert _git(repo, "status", "--porcelain") == ""
    assert exclude.read_text() == "*.log\n.oacp\n"
    assert Path(result["repo_link"]["git_exclude"]).samefile(exclude)
    assert not (repo / ".gitignore").exists()


@needs_git
def test_an_already_ignored_marker_changes_no_git_file(tmp_path, repo):
    _git(repo, "init", "-q")
    (repo / ".gitignore").write_text(".oacp\n")
    exclude = repo / ".git" / "info" / "exclude"
    before = exclude.read_text() if exclude.is_file() else None
    result = _init(tmp_path, repo)
    assert result["repo_link"]["git_exclude"] is None
    assert (exclude.read_text() if exclude.is_file() else None) == before


@needs_git
@pytest.mark.parametrize("cause", ["unignored", "tracked", "unreadable_exclude"])
def test_a_link_git_still_lists_is_not_called_hidden(tmp_path, repo, cause, capsys):
    _git(repo, "init", "-q")
    rules = repo / ".gitignore"
    if cause == "unignored":
        rules.write_text("!.oacp\n")
    elif cause == "tracked":
        (repo / ".oacp").write_text("old")
        _git(repo, "add", ".oacp")
        (repo / ".oacp").unlink()
    else:
        exclude = repo / ".git" / "info" / "exclude"
        exclude.parent.mkdir(exist_ok=True)
        exclude.write_bytes(b"\xff\n")
    before = rules.read_text() if rules.is_file() else None
    argv = ["demo", "--oacp-dir", str(tmp_path / "home"), "--agents", "a", "--repo", str(repo)]
    assert main(argv) == 0
    out = capsys.readouterr().out
    assert ".oacp" in _git(repo, "status", "--porcelain")
    assert (repo / ".oacp").is_symlink()
    assert "git still lists" in out and "hidden from git" not in out
    assert "No .oacp link" not in out
    assert (rules.read_text() if rules.is_file() else None) == before


@needs_git
def test_a_linked_worktree_is_kept_clean_too(tmp_path, repo):
    _git(repo, "init", "-q")
    _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false",
         "commit", "-q", "--allow-empty", "-m", "x")
    tree = tmp_path / "tree"
    _git(repo, "worktree", "add", "-q", str(tree))
    _init(tmp_path, tree)
    assert (tree / ".oacp").is_symlink()
    assert _git(tree, "status", "--porcelain") == ""


@needs_git
def test_a_git_environment_from_a_hook_does_not_redirect_the_exclude(tmp_path, repo, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    for path in (repo, other):
        _git(path, "init", "-q")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    _init(tmp_path, repo)
    assert _git(repo, "status", "--porcelain") == ""
    exclude = other / ".git" / "info" / "exclude"
    assert not exclude.is_file() or ".oacp" not in exclude.read_text()


@pytest.mark.parametrize("platform, explains", [("nt", True), ("posix", False)])
def test_a_failed_symlink_is_a_warning_and_windows_says_why(
    tmp_path, repo, monkeypatch, platform, explains
):
    def refuse(self, target, target_is_directory=False):
        raise OSError(1314, "A required privilege is not held by the client")

    monkeypatch.setattr(Path, "symlink_to", refuse)
    link = None
    with monkeypatch.context() as patch:
        # Only the message depends on it; pathlib must keep its own platform.
        patch.setattr(init_project_workspace, "os", _OsNamed(platform))
        link = init_project_workspace._link_repo(repo, tmp_path / "workspace.json")
    assert link["status"] == "failed"
    assert ("Developer Mode" in link["note"]) is explains


class _OsNamed:
    def __init__(self, name: str) -> None:
        self.name = name

    def __getattr__(self, attribute: str):
        return getattr(os, attribute)


def test_a_missing_repo_directory_still_creates_the_workspace(tmp_path):
    result = _init(tmp_path, tmp_path / "gone")
    assert result["repo_link"]["status"] == "skipped"
    assert (tmp_path / "home/projects/demo/workspace.json").is_file()
    assert not (tmp_path / "gone").exists()


def test_the_plan_names_the_link_and_creates_nothing(tmp_path, repo):
    def link_action():
        plan = plan_workspace("demo", oacp_root=tmp_path / "home", repo_dir=repo, agents=["a"])
        return next(a for a in plan["actions"] if a["path"] == str(repo / ".oacp"))

    assert link_action()["operation"] == "create_symlink"
    assert not (repo / ".oacp").is_symlink()
    (repo / ".oacp").write_text("mine")
    assert link_action()["operation"] == "keep_existing"
