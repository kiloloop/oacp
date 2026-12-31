#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Schema validation for agent card YAML files.

Validates agent card files against the canonical schema defined in
templates/agent_card.template.yaml. Agent cards declare static identity,
skills, capabilities, permissions, and protocol bindings for each agent.

Usage:
    validate_agent_card.py <file> [<file> ...]
    validate_agent_card.py --dir <directory>

Exit codes:
    0 — all files valid
    1 — validation errors found
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

from _oacp_constants import AGENT_RE, ALL_RUNTIMES, MESSAGE_TYPES
from _oacp_yaml import YAMLMappingError, load_yaml_mapping, strip_inline_comment

# ---------------------------------------------------------------------------
# Schema definitions
# ---------------------------------------------------------------------------

REQUIRED_FIELDS = (
    "version",
    "name",
    "runtime",
    "description",
)

OPTIONAL_FIELDS = (
    "model",
    "skills",
    "capabilities",
    "permissions",
    "availability",
    "protocol",
    "routing_rules",
    "trust_level",
    "quota",
)

ALLOWED_FIELDS = set(REQUIRED_FIELDS + OPTIONAL_FIELDS)

ALLOWED_RUNTIMES = set(ALL_RUNTIMES)

ALLOWED_MESSAGE_TYPES = set(MESSAGE_TYPES)

SKILL_REQUIRED_FIELDS = {"id", "name", "description"}
SKILL_OPTIONAL_FIELDS = {"tags", "examples"}
SKILL_ALLOWED_FIELDS = SKILL_REQUIRED_FIELDS | SKILL_OPTIONAL_FIELDS

NAME_RE = AGENT_RE
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

ALLOWED_TRUST_LEVELS = {"untrusted", "standard", "elevated", "admin"}

ALLOWED_GITHUB_OPS = {
    "pr_comment",
    "pr_approve",
    "pr_merge",
    "pr_create",
    "issue_create",
    "issue_comment",
    "issue_close",
}

# ---------------------------------------------------------------------------
# YAML loading (with fallback)
# ---------------------------------------------------------------------------


def _load_yaml(path: Path) -> Dict[str, Any]:
    """Load a YAML file, trying PyYAML first then falling back to simple parser."""
    raw = path.read_text(encoding="utf-8")
    try:
        return load_yaml_mapping(
            raw, allow_empty=True, fallback=_parse_simple_yaml,
            parse_error=lambda exc: ValueError(f"YAML parse error: {exc}"),
        )
    except YAMLMappingError as exc:
        raise ValueError("top-level YAML must be a mapping") from exc


def _card_value(text: str, *, comments: bool = True) -> str | List[str]:
    if text.startswith("[") and text.endswith("]"):
        return [_unquote(item.strip()) for item in text[1:-1].split(",") if item.strip()]
    return _unquote(strip_inline_comment(text) if comments else text)


def _parse_simple_yaml(raw: str) -> Dict[str, Any]:
    """Minimal YAML parser for flat/nested key-value mappings with lists."""
    data: Dict[str, Any] = {}
    section: str | None = None
    subsection: str | None = None
    item: Dict[str, Any] | None = None
    item_indent = 0

    for line in raw.splitlines():
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())

        # Only a mapping in a nested list takes continuation lines.
        if item is not None and indent > item_indent:
            key, colon, value = text.partition(":")
            if colon:
                item[key.strip()] = _card_value(value.strip(), comments=False)
            continue
        item = None

        if text.startswith("- "):
            if not section:
                continue
            parent = data.setdefault(section, {}) if subsection else data
            if not isinstance(parent, dict):
                continue
            field = subsection or section
            if not isinstance(parent.get(field), list):
                parent[field] = []
            value = text[2:].strip()
            if subsection and ":" in value:
                key, rest = value.split(":", 1)
                item = {key.strip(): _unquote(rest.strip())}
                item_indent = indent
                parent[field].append(item)
            else:
                parent[field].append(_unquote(value))
            continue

        key, colon, rest = text.partition(":")
        if not colon:
            continue
        key, rest = key.strip(), rest.strip()
        if indent == 0:
            subsection = None
            section = None if rest else key
            if rest:
                data[key] = _card_value(rest)
            else:
                data.setdefault(key, [] if key == "skills" else {})
        elif section:
            parent = data.setdefault(section, {})
            if isinstance(parent, dict):
                subsection = None if rest else key
                if rest:
                    parent[key] = _card_value(rest)
                else:
                    parent.setdefault(key, [])
    return data


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    if value == "null" or value == "~":
        return ""
    return value


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def _as_whole_number(value: Any) -> int:
    """int() that refuses what it would round or take for 0 or 1."""
    if isinstance(value, bool) or (isinstance(value, float) and not value.is_integer()):
        raise ValueError(f"not a whole number: {value!r}")
    return int(value)


def validate_agent_card(data: Dict[str, Any]) -> List[str]:
    """Validate an agent card YAML dict. Returns list of error strings."""
    errors: List[str] = []

    # Check for unknown top-level fields
    unknown = sorted(str(key) for key in set(data.keys()) - ALLOWED_FIELDS)
    if unknown:
        errors.append(f"unknown field(s): {', '.join(unknown)}")

    # Required fields
    for field in REQUIRED_FIELDS:
        val = data.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            errors.append(f"missing or empty required field: {field}")

    # version — semver format
    version = str(data.get("version", "")).strip()
    if version and not VERSION_RE.fullmatch(version):
        errors.append("field 'version' must be semver format: X.Y.Z")

    # name — safe identifier
    name = str(data.get("name", "")).strip()
    if name and not NAME_RE.fullmatch(name):
        errors.append(
            "field 'name' must start with an alphanumeric character, then use up to 63 "
            "additional alphanumeric, dot, hyphen, or underscore characters"
        )

    # runtime
    runtime = str(data.get("runtime", "")).strip()
    if runtime and runtime not in ALLOWED_RUNTIMES:
        errors.append(
            f"field 'runtime' must be one of: {', '.join(sorted(ALLOWED_RUNTIMES))}"
        )

    # skills — list of structured objects
    skills = data.get("skills")
    if skills is not None:
        if not isinstance(skills, list):
            errors.append("field 'skills' must be a list")
        else:
            skill_ids: set[str] = set()
            for idx, skill in enumerate(skills):
                if not isinstance(skill, dict):
                    errors.append(f"skills[{idx}]: must be a mapping")
                    continue
                # Required skill fields
                for sf in SKILL_REQUIRED_FIELDS:
                    sv = skill.get(sf)
                    if sv is None or (isinstance(sv, str) and not sv.strip()):
                        errors.append(f"skills[{idx}]: missing or empty required field: {sf}")
                # Unknown skill fields
                unknown_sf = sorted(
                    str(key) for key in set(skill.keys()) - SKILL_ALLOWED_FIELDS
                )
                if unknown_sf:
                    errors.append(f"skills[{idx}]: unknown field(s): {', '.join(unknown_sf)}")
                # Unique skill id
                sid = str(skill.get("id", "")).strip()
                if sid:
                    if sid in skill_ids:
                        errors.append(f"skills[{idx}]: duplicate skill id: {sid}")
                    skill_ids.add(sid)
                # tags must be a list
                tags = skill.get("tags")
                if tags is not None and not isinstance(tags, list):
                    errors.append(f"skills[{idx}]: 'tags' must be a list")

    def section(name: str, *list_fields: str) -> Dict[str, Any]:
        """Validate an optional mapping and its list fields in diagnostic order."""
        value = data.get(name)
        if value is None:
            return {}
        if not isinstance(value, dict):
            errors.append(f"field '{name}' must be a mapping")
            return {}
        for field in list_fields:
            items = value.get(field)
            if items is not None and not isinstance(items, list):
                errors.append(f"{name}.{field} must be a list")
        return value

    section("capabilities", "tools", "languages", "domains")
    permissions = section(
        "permissions", "allowed_dirs", "denied_dirs", "allowed_commands",
        "denied_commands", "github_operations",
    )
    operations = permissions.get("github_operations")
    if isinstance(operations, list):
        for op in operations:
            name = str(op).strip()
            if name and name not in ALLOWED_GITHUB_OPS:
                errors.append(f"permissions.github_operations: unknown operation '{name}'")

    max_tasks = section("availability").get("max_concurrent_tasks")
    if max_tasks is not None:
        try:
            if _as_whole_number(max_tasks) <= 0:
                errors.append("availability.max_concurrent_tasks must be a positive integer")
        except (ValueError, TypeError):
            errors.append("availability.max_concurrent_tasks must be an integer")

    protocol = section("protocol", "supported_message_types")
    types = protocol.get("supported_message_types")
    if isinstance(types, list):
        for item in types:
            name = str(item).strip()
            if name and name not in ALLOWED_MESSAGE_TYPES:
                errors.append(f"protocol.supported_message_types: unknown type '{name}'")

    section("routing_rules", "primary", "avoid")

    # trust_level
    tl = data.get("trust_level")
    if tl is not None:
        tl_str = str(tl).strip()
        if tl_str and tl_str not in ALLOWED_TRUST_LEVELS:
            errors.append(
                f"field 'trust_level' must be one of: {', '.join(sorted(ALLOWED_TRUST_LEVELS))}"
            )

    quota = section("quota")
    reset_day = quota.get("reset_day")
    if reset_day is not None:
        try:
            if not 1 <= _as_whole_number(reset_day) <= 28:
                errors.append("quota.reset_day must be an integer between 1 and 28")
        except (ValueError, TypeError):
            errors.append("quota.reset_day must be an integer")

    threshold = quota.get("warn_threshold")
    if threshold is not None:
        try:
            if isinstance(threshold, bool):
                raise ValueError(f"not a number: {threshold!r}")
            if not 0.0 <= float(threshold) <= 1.0:  # reject NaN too
                errors.append("quota.warn_threshold must be a float between 0.0 and 1.0")
        except (ValueError, TypeError, OverflowError):
            errors.append("quota.warn_threshold must be a float")

    return errors


def validate_agent_card_file(path: Path) -> List[str]:
    """Validate an agent card YAML file. Returns list of error strings."""
    if not path.is_file():
        return [f"file does not exist: {path}"]
    try:
        data = _load_yaml(path)
    except ValueError as exc:
        return [str(exc)]
    return validate_agent_card(data)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate agent card YAML files against the canonical schema."
    )
    parser.add_argument(
        "files",
        nargs="+",
        help="Path(s) to agent card YAML file(s).",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress success output")
    parser.add_argument(
        "--dir",
        action="store_true",
        help="Treat arguments as directories — validate all agent_card.yaml files recursively",
    )
    args = parser.parse_args()

    paths: list[Path] = []
    for f in args.files:
        p = Path(f)
        if args.dir and p.is_dir():
            paths.extend(sorted(p.rglob("agent_card.yaml")))
        else:
            paths.append(p)

    if not paths:
        print("No files to validate.", file=sys.stderr)
        return 1

    total_errors = 0
    for path in paths:
        errs = validate_agent_card_file(path)
        if errs:
            total_errors += len(errs)
            for err in errs:
                print(f"ERROR [{path}]: {err}", file=sys.stderr)
        elif not args.quiet:
            print(f"OK: {path}")

    if total_errors > 0:
        print(f"\n{total_errors} error(s) in {len(paths)} file(s).", file=sys.stderr)
        return 1

    if not args.quiet:
        print(f"\nAll {len(paths)} file(s) valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
