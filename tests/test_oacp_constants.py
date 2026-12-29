# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Tests for shared OACP constants/helpers."""

from __future__ import annotations

import datetime as dt
import errno
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from _oacp_constants import (  # noqa: E402
    atomic_write_text,
    AGENT_RE,
    WORKSPACE_LAYOUT,
    existing_agent_names,
    validate_project_name,
    workspace_layout,
    _template_path,
    _write_if_missing,
    is_agent_dir,
    utc_now_iso,
)


class TestAgentRegex(unittest.TestCase):
    def test_rejects_leading_punctuation(self) -> None:
        self.assertIsNone(AGENT_RE.fullmatch("_bot"))
        self.assertIsNone(AGENT_RE.fullmatch(".bot"))
        self.assertIsNone(AGENT_RE.fullmatch("-bot"))

    def test_accepts_alphanumeric_lead(self) -> None:
        self.assertIsNotNone(AGENT_RE.fullmatch("iris"))
        self.assertIsNotNone(AGENT_RE.fullmatch("agent_1"))


class TestAgentDirectory(unittest.TestCase):
    def test_accepts_only_visible_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            visible = root / "claude"
            hidden = root / ".claude"
            visible.mkdir()
            hidden.mkdir()
            file_path = root / "codex"
            file_path.touch()

            self.assertTrue(is_agent_dir(visible))
            self.assertFalse(is_agent_dir(hidden))
            self.assertFalse(is_agent_dir(file_path))


class TestUtcNowIso(unittest.TestCase):
    def test_formats_aware_timestamp(self) -> None:
        now = dt.datetime(2026, 3, 20, 12, 34, 56, tzinfo=dt.timezone.utc)
        self.assertEqual(utc_now_iso(now), "2026-03-20T12:34:56Z")

    def test_assumes_naive_timestamp_is_utc(self) -> None:
        now = dt.datetime(2026, 3, 20, 12, 34, 56)
        self.assertEqual(utc_now_iso(now), "2026-03-20T12:34:56Z")


class TestWriteIfMissing(unittest.TestCase):
    def test_writes_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "nested" / "file.txt"
            self.assertTrue(_write_if_missing(path, "hello"))
            self.assertFalse(_write_if_missing(path, "goodbye"))
            self.assertEqual(path.read_text(encoding="utf-8"), "hello")


class TestAtomicWriteText(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.target = self.dir / "file.json"
        self.target.write_text("old", encoding="utf-8")

    def text(self) -> str:
        return self.target.read_text(encoding="utf-8")

    def test_replaces_and_keeps_the_mode(self) -> None:
        self.target.chmod(0o640)
        inode = self.target.stat().st_ino
        atomic_write_text(self.target, "neu é")
        self.assertEqual(self.text(), "neu é")
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o640)
        self.assertNotEqual(self.target.stat().st_ino, inode)
        self.assertEqual(list(self.dir.iterdir()), [self.target])

    def test_new_file_gets_the_usual_mode(self) -> None:
        plain = self.dir / "plain"
        plain.write_text("x", encoding="utf-8")
        atomic_write_text(self.dir / "new", "x")
        self.assertEqual((self.dir / "new").stat().st_mode, plain.stat().st_mode)

    def test_links_are_followed_and_kept(self) -> None:
        link, hard = self.dir / "link", self.dir / "hard"
        link.symlink_to(self.target)
        atomic_write_text(link, "one")
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.text(), "one")
        os.link(self.target, hard)
        atomic_write_text(self.target, "two")
        self.assertEqual(hard.read_text(encoding="utf-8"), "two")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
    def test_what_is_not_a_regular_file_is_written_into(self) -> None:
        pipe, link = self.dir / "pipe", self.dir / "link"
        os.mkfifo(pipe)
        link.symlink_to(pipe)
        reader = os.open(pipe, os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        atomic_write_text(link, "new")
        self.assertTrue(pipe.is_fifo())
        self.assertEqual(os.read(reader, 10), b"new")

    @unittest.skipUnless(hasattr(os, "setxattr"), "needs extended attributes")
    def test_extended_attributes_are_kept(self) -> None:
        try:
            os.setxattr(self.target, "user.note", b"mine")
        except OSError:
            self.skipTest("the filesystem has no extended attributes")
        os.utime(self.target, (1, 1))
        atomic_write_text(self.target, "new")
        self.assertEqual(os.getxattr(self.target, "user.note"), b"mine")
        self.assertGreater(self.target.stat().st_mtime, 1)

    def test_new_content_is_private_until_it_has_the_old_access(self) -> None:
        self.target.chmod(0o600)
        self.addCleanup(os.umask, os.umask(0o022))
        modes, real_open, fsync = [], os.open, os.fsync

        def opened(name, *args, **kwargs):
            fd = real_open(name, *args, **kwargs)
            if str(name).endswith(".tmp"):
                modes.append(os.fstat(fd).st_mode & 0o777)  # still empty
            return fd

        def synced(fd):
            modes.append(os.fstat(fd).st_mode & 0o777)
            fsync(fd)

        with mock.patch("os.open", opened), mock.patch("os.fsync", synced):
            atomic_write_text(self.target, "secret")
        self.assertEqual(modes, [0o600, 0o600])
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.text(), "secret")

    def set_access_list(self, path: Path, kind: str) -> None:
        """The usual entries and one that shuts out user 12345."""
        entries = [(1, 6, -1), (2, 0, 12345), (4, 4, -1), (16, 4, -1), (32, 4, -1)]
        value = struct.pack("<I", 2) + b"".join(
            struct.pack("<HHi", *entry) for entry in entries
        )
        try:
            os.setxattr(path, f"system.posix_acl_{kind}", value)
        except OSError:
            self.skipTest("the filesystem has no access lists")

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs POSIX access lists")
    def test_access_list_is_kept(self) -> None:
        self.set_access_list(self.target, "access")
        before = os.getxattr(self.target, "system.posix_acl_access")
        inode = self.target.stat().st_ino
        atomic_write_text(self.target, "new")
        self.assertEqual(os.getxattr(self.target, "system.posix_acl_access"), before)
        self.assertNotEqual(self.target.stat().st_ino, inode)

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs POSIX access lists")
    def test_access_list_of_the_folder_is_not_taken_over(self) -> None:
        self.set_access_list(self.dir, "default")
        atomic_write_text(self.target, "new")
        self.assertEqual(self.text(), "new")
        self.assertNotIn("system.posix_acl_access", os.listxattr(self.target))
        self.assertEqual(list(self.dir.iterdir()), [self.target])

    @unittest.skipUnless(sys.platform == "darwin", "needs macOS access lists")
    def test_macos_access_list_and_attributes_are_kept(self) -> None:
        def run(*command: str) -> str:
            return subprocess.run(
                [*command, str(self.target)], check=True, capture_output=True, text=True
            ).stdout

        def access() -> list:
            return run("/bin/ls", "-le").splitlines()[1:]

        run("/usr/bin/xattr", "-w", "com.example.note", "mine")
        inode = self.target.stat().st_ino
        for rule in ("nobody deny read", "everyone deny read"):
            run("/bin/chmod", "+a", rule)
            before = access()
            self.assertTrue(before)
            atomic_write_text(self.target, rule)
            self.assertEqual(access(), before)
            if rule.startswith("nobody"):
                self.assertNotEqual(self.target.stat().st_ino, inode)
        run("/bin/chmod", "-N")
        self.assertEqual(run("/usr/bin/xattr", "-p", "com.example.note"), "mine\n")
        self.assertEqual(self.text(), "everyone deny read")

    def test_read_only_file_is_refused(self) -> None:
        with mock.patch("os.access", return_value=False), self.assertRaises(PermissionError):
            atomic_write_text(self.target, "new")
        self.assertEqual(self.text(), "old")

    def test_full_disk_keeps_the_old_file(self) -> None:
        for step in ("os.fsync", "os.replace"):
            for code in (errno.ENOSPC, errno.EDQUOT):
                with self.subTest(step=step, code=code):
                    with mock.patch(step, side_effect=OSError(code, "full")):
                        with self.assertRaises(OSError):
                            atomic_write_text(self.target, "new")
                    self.assertEqual(self.text(), "old")
                    self.assertEqual(list(self.dir.iterdir()), [self.target])

    def test_file_that_cannot_be_replaced_is_written_in_place(self) -> None:
        inode = self.target.stat().st_ino
        with mock.patch("os.replace", side_effect=OSError(errno.EBUSY, "mounted")):
            atomic_write_text(self.target, "new")
        self.assertEqual(self.text(), "new")
        self.assertEqual(self.target.stat().st_ino, inode)
        self.assertEqual(list(self.dir.iterdir()), [self.target])


class TestTemplatePath(unittest.TestCase):
    def test_resolves_repo_template(self) -> None:
        with _template_path("agent_card.template.yaml") as path:
            self.assertTrue(path.is_file())


class TestWorkspaceLayout(unittest.TestCase):
    def test_table_and_expansion_are_immutable(self):
        self.assertIsInstance(WORKSPACE_LAYOUT, tuple)
        self.assertTrue(all(isinstance(row, tuple) for row in WORKSPACE_LAYOUT))
        empty = workspace_layout()
        self.assertTrue(empty)
        self.assertTrue(all(not path.startswith("agents/") for path, _ in empty))
        selected = dict(workspace_layout(("alice", "bob")))
        for agent in ("alice", "bob"):
            self.assertTrue(selected[f"agents/{agent}/inbox/archive"])
            self.assertTrue(selected[f"agents/{agent}/audit/autonomy_decisions"])
        for path in ("memory", "memory/archive", "state", "logs"):
            self.assertFalse(selected[path])
        self.assertTrue(selected["packets/review"])
        self.assertEqual(dict(workspace_layout(("alice",), scope="agent")),
                         {path: keep for path, keep in selected.items() if path.startswith("agents/alice/")})

    def test_project_name_boundary_is_shared_without_narrowing_other_names(self):
        from add_agent import _validate_project_name as add_validate
        from init_project_workspace import _validate_project_name as init_validate
        self.assertIs(add_validate, validate_project_name)
        self.assertIs(init_validate, validate_project_name)
        for invalid in (".hidden", "..", "a/b", "a\\b"):
            with self.subTest(name=invalid), self.assertRaisesRegex(ValueError, "path separators"):
                validate_project_name(invalid)
        for valid in ("demo", "a..b", "project 1", "_custom"):
            validate_project_name(valid)

    def test_existing_roster_is_sorted_and_skips_hidden_or_regular_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(existing_agent_names(root), ())
            agents = root / "agents"
            agents.mkdir()
            for name in ("bob", ".scratch", "alice"):
                (agents / name).mkdir()
            (agents / "not-an-agent.txt").touch()
            self.assertEqual(existing_agent_names(root), ("alice", "bob"))


if __name__ == "__main__":
    unittest.main()
