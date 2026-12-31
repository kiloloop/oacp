# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0

"""Tests for validate_agent_card.py — agent card schema validation."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from validate_agent_card import (  # noqa: E402
    validate_agent_card,
    validate_agent_card_file,
)


def _base_card(**overrides):
    """Build a minimal valid agent card dict with optional overrides."""
    card = {
        "version": "0.2.0",
        "name": "claude",
        "runtime": "claude",
        "description": "Primary implementer agent",
    }
    card.update(overrides)
    return card


class TestValidCard(unittest.TestCase):
    def test_minimal_valid(self):
        errors = validate_agent_card(_base_card())
        self.assertEqual(errors, [])

    def test_full_card_valid(self):
        card = _base_card(
            model="claude-opus-4-6",
            skills=[
                {
                    "id": "code_review",
                    "name": "Code Review",
                    "description": "Reviews PRs for correctness",
                    "tags": ["review", "qa"],
                },
                {
                    "id": "implementation",
                    "name": "Implementation",
                    "description": "Implements features and fixes",
                    "tags": ["coding"],
                    "examples": ["Fix auth bug", "Add API endpoint"],
                },
            ],
            capabilities={
                "tools": ["Bash", "Read", "Edit"],
                "languages": ["python", "bash"],
                "domains": ["backend", "infra"],
            },
            permissions={
                "allowed_dirs": ["/home/user/project"],
                "denied_dirs": [],
                "allowed_commands": [],
                "denied_commands": [],
                "github_operations": ["pr_comment", "pr_merge"],
                "max_cost_usd_per_run": None,
            },
            availability={
                "schedule": "always",
                "max_concurrent_tasks": 3,
                "timezone": "UTC",
            },
            protocol={
                "inbox_path": "agents/claude/inbox/",
                "outbox_path": "agents/claude/outbox/",
                "supported_message_types": [
                    "task_request",
                    "question",
                    "notification",
                    "review_request",
                    "review_feedback",
                    "review_lgtm",
                    "follow_up",
                ],
            },
        )
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])


class TestRequiredFields(unittest.TestCase):
    def test_each_required_field_is_checked(self):
        for field in ("version", "name", "runtime", "description"):
            with self.subTest(field=field):
                card = _base_card()
                del card[field]
                errors = validate_agent_card(card)
                self.assertTrue(any(field in e for e in errors), errors)


class TestVersion(unittest.TestCase):
    def test_valid_versions(self):
        for v in ("0.1.0", "0.2.0", "1.0.0", "10.20.30"):
            errors = validate_agent_card(_base_card(version=v))
            self.assertEqual(errors, [], f"version {v} should be valid")

    def test_invalid_version(self):
        errors = validate_agent_card(_base_card(version="v1"))
        self.assertTrue(any("version" in e for e in errors))


class TestName(unittest.TestCase):
    def test_valid_names(self):
        for n in ("claude", "codex", "gemini-3", "sample.v2", "agent_1"):
            errors = validate_agent_card(_base_card(name=n))
            self.assertEqual(errors, [], f"name {n} should be valid")

    def test_invalid_names(self):
        for name in ("", "my agent", "path/traversal", "_bot"):
            with self.subTest(name=name):
                errors = validate_agent_card(_base_card(name=name))
                self.assertTrue(any("name" in e for e in errors), errors)


class TestRuntime(unittest.TestCase):
    def test_valid_runtimes(self):
        for rt in ("claude", "codex", "cursor", "gemini", "human", "unknown"):
            errors = validate_agent_card(_base_card(runtime=rt))
            self.assertEqual(errors, [], f"runtime {rt} should be valid")

    def test_invalid_runtime(self):
        errors = validate_agent_card(_base_card(runtime="gpt"))
        self.assertTrue(any("runtime" in e for e in errors))


class TestSkills(unittest.TestCase):
    def test_valid_skill(self):
        card = _base_card(
            skills=[{"id": "review", "name": "Review", "description": "Reviews code"}]
        )
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])

    def test_missing_skill_fields(self):
        for field in ("id", "name", "description"):
            with self.subTest(field=field):
                skill = {
                    "id": "review",
                    "name": "Review",
                    "description": "Reviews code",
                }
                del skill[field]
                errors = validate_agent_card(_base_card(skills=[skill]))
                self.assertTrue(
                    any("skills[0]" in e and field in e for e in errors), errors
                )

    def test_skill_unknown_field(self):
        card = _base_card(
            skills=[{
                "id": "review",
                "name": "Review",
                "description": "Reviews code",
                "priority": "high",
            }]
        )
        errors = validate_agent_card(card)
        self.assertTrue(any("unknown" in e for e in errors))

    def test_duplicate_skill_ids(self):
        card = _base_card(
            skills=[
                {"id": "review", "name": "Review", "description": "Reviews code"},
                {"id": "review", "name": "Review 2", "description": "Also reviews"},
            ]
        )
        errors = validate_agent_card(card)
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_skill_tags_must_be_list(self):
        card = _base_card(
            skills=[{
                "id": "review",
                "name": "Review",
                "description": "Reviews code",
                "tags": "qa",
            }]
        )
        errors = validate_agent_card(card)
        self.assertTrue(any("tags" in e for e in errors))

    def test_skills_not_list(self):
        card = _base_card(skills="code_review")
        errors = validate_agent_card(card)
        self.assertTrue(any("skills" in e and "list" in e for e in errors))


class TestCapabilities(unittest.TestCase):
    def test_valid_capabilities(self):
        card = _base_card(
            capabilities={"tools": ["Bash"], "languages": ["python"], "domains": ["backend"]}
        )
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])

    def test_tools_not_list(self):
        card = _base_card(capabilities={"tools": "Bash"})
        errors = validate_agent_card(card)
        self.assertTrue(any("tools" in e for e in errors))

    def test_capabilities_not_dict(self):
        card = _base_card(capabilities=["headless"])
        errors = validate_agent_card(card)
        self.assertTrue(any("capabilities" in e and "mapping" in e for e in errors))


class TestProtocol(unittest.TestCase):
    def test_valid_message_types(self):
        card = _base_card(
            protocol={"supported_message_types": ["task_request", "notification", "follow_up"]}
        )
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])

    def test_unknown_message_type(self):
        card = _base_card(
            protocol={"supported_message_types": ["task_request", "magic_spell"]}
        )
        errors = validate_agent_card(card)
        self.assertTrue(any("magic_spell" in e for e in errors))

    def test_message_types_not_list(self):
        card = _base_card(
            protocol={"supported_message_types": "task_request"}
        )
        errors = validate_agent_card(card)
        self.assertTrue(any("supported_message_types" in e for e in errors))


class TestPermissions(unittest.TestCase):
    def test_valid_permissions(self):
        card = _base_card(
            permissions={
                "allowed_dirs": ["/tmp"],
                "denied_dirs": [],
                "github_operations": ["pr_comment"],
            }
        )
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])

    def test_github_operations_not_list(self):
        card = _base_card(permissions={"github_operations": "pr_comment"})
        errors = validate_agent_card(card)
        self.assertTrue(any("github_operations" in e for e in errors))

    def test_unknown_github_operation(self):
        card = _base_card(
            permissions={"github_operations": ["pr_comment", "delete_all_repos"]}
        )
        errors = validate_agent_card(card)
        self.assertTrue(any("delete_all_repos" in e for e in errors))

    def test_valid_github_operations(self):
        card = _base_card(
            permissions={
                "github_operations": [
                    "pr_comment", "pr_approve", "pr_merge", "pr_create",
                    "issue_create", "issue_comment", "issue_close",
                ]
            }
        )
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])


class TestUnknownFields(unittest.TestCase):
    def test_unknown_top_level_field(self):
        errors = validate_agent_card(_base_card(mood="happy"))
        self.assertTrue(any("unknown" in e for e in errors))


class TestFileValidation(unittest.TestCase):
    def test_card_files_with_and_without_inline_comments(self):
        # Realistic agent cards with synthetic data.
        for text in (
            'version: "0.2.0"\nname: test-agent\n'
            'runtime: claude\ndescription: "Test agent"\n',
            'version: "0.2.0"  # card version\n'
            "name: claude  # primary agent\n"
            "runtime: claude  # runtime type\n"
            'description: "Primary implementer"  # role\n',
        ):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                card = Path(tmp) / "agent_card.yaml"
                card.write_text(text, encoding="utf-8")
                self.assertEqual(validate_agent_card_file(card), [])

    def test_nonexistent_file(self):
        errors = validate_agent_card_file(Path("/nonexistent/agent_card.yaml"))
        self.assertTrue(any("does not exist" in e for e in errors))


class TestRoutingRules(unittest.TestCase):
    def test_valid_routing_rules(self):
        card = _base_card(routing_rules={"primary": ["codex"], "avoid": ["gemini"]})
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])

    def test_routing_rules_not_dict(self):
        card = _base_card(routing_rules=["codex"])
        errors = validate_agent_card(card)
        self.assertTrue(any("routing_rules" in e and "mapping" in e for e in errors))

    def test_routing_rules_primary_not_list(self):
        card = _base_card(routing_rules={"primary": "codex"})
        errors = validate_agent_card(card)
        self.assertTrue(any("primary" in e for e in errors))

    def test_routing_rules_avoid_not_list(self):
        card = _base_card(routing_rules={"avoid": "gemini"})
        errors = validate_agent_card(card)
        self.assertTrue(any("avoid" in e for e in errors))


class TestTrustLevel(unittest.TestCase):
    def test_valid_trust_levels(self):
        for tl in ("untrusted", "standard", "elevated", "admin"):
            errors = validate_agent_card(_base_card(trust_level=tl))
            self.assertEqual(errors, [], f"trust_level {tl} should be valid")

    def test_invalid_trust_level(self):
        errors = validate_agent_card(_base_card(trust_level="superuser"))
        self.assertTrue(any("trust_level" in e for e in errors))


class TestQuota(unittest.TestCase):
    def test_valid_quota(self):
        card = _base_card(quota={"reset_day": 15, "warn_threshold": 0.8})
        errors = validate_agent_card(card)
        self.assertEqual(errors, [])

    def test_quota_not_dict(self):
        card = _base_card(quota=100)
        errors = validate_agent_card(card)
        self.assertTrue(any("quota" in e and "mapping" in e for e in errors))


class TestNumericLimits(unittest.TestCase):
    def test_whole_numbers_and_limits(self):
        for block, key, value, valid in (
            ("availability", "max_concurrent_tasks", 0, False),
            ("availability", "max_concurrent_tasks", -1, False),
            ("availability", "max_concurrent_tasks", 3, True),
            ("availability", "max_concurrent_tasks", 1.5, False),
            ("availability", "max_concurrent_tasks", float("inf"), False),
            ("availability", "max_concurrent_tasks", float("nan"), False),
            ("availability", "max_concurrent_tasks", True, False),
            ("availability", "max_concurrent_tasks", 2.0, True),
            ("availability", "max_concurrent_tasks", "3", True),
            ("quota", "reset_day", 0, False),
            ("quota", "reset_day", 29, False),
            ("quota", "reset_day", "first", False),
            ("quota", "reset_day", 2.7, False),
            ("quota", "reset_day", 28, True),
            ("quota", "warn_threshold", -0.1, False),
            ("quota", "warn_threshold", 1.5, False),
            ("quota", "warn_threshold", "high", False),
            ("quota", "warn_threshold", float("nan"), False),
            ("quota", "warn_threshold", "nan", False),
            ("quota", "warn_threshold", True, False),
            ("quota", "warn_threshold", 10**400, False),
            ("quota", "warn_threshold", 1, True),
            ("quota", "warn_threshold", 0, True),
        ):
            with self.subTest(key=key, value=repr(value)[:10]):
                errors = validate_agent_card(_base_card(**{block: {key: value}}))
                if valid:
                    self.assertEqual(errors, [])
                else:
                    self.assertEqual(len(errors), 1, errors)
                    self.assertIn(key, errors[0])


class TestKeysThatAreNotText(unittest.TestCase):
    def test_are_reported(self):
        skill = {"id": "s", "name": "s", "description": "d", 1: "x", "extra": "x"}
        errors = validate_agent_card(
            _base_card(**{"extra": "x", "skills": [skill]}) | {True: "x"}
        )
        self.assertIn("unknown field(s): True, extra", errors)
        self.assertIn("skills[0]: unknown field(s): 1, extra", errors)


if __name__ == "__main__":
    unittest.main()
