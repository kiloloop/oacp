#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Kiloloop
# SPDX-License-Identifier: Apache-2.0
"""Receiver autonomy gate evaluator.

Evaluates an inbox message plus receiver config against the OACP auto-review
scope-envelope contract. Review findings and other workflow-specific body
policies are validated by the owning workflow.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import functools
import hashlib
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterator, List, Mapping, Optional, Sequence, Tuple

import yaml

from _oacp_constants import (
    REPO_SLUG_RE,
    SPEC_VERSION,
    atomic_replace_bytes,
    atomic_replace_yaml,
    locked_audit,
    utc_now_iso,
)
from _oacp_yaml import bounded, too_much
from validate_message import validate_message_dict


VALID_MODES = {"always_pause", "auto_review"}
POLICY_ACTIONS = {"pause", "allow_pr_artifacts", "allow"}
AUTONOMY_AUDIT_SCHEMA_VERSION = 2
# The serving-model signal a session exports for audit instrumentation. This
# names the model actually serving the invoking session — never the model a
# configuration *requested*, which can be silently served by a different
# model, alias, or context variant.
RUNTIME_MODEL_ENV_VAR = "OACP_RUNTIME_MODEL"
# `model[context]` suffix form (e.g. `claude-sonnet-5[1m]`): same weights,
# different serving context window. Split at write time into the base id plus
# a separate `model_context` field so per-model grouping never divides one
# model across suffix variants.
_MODEL_CONTEXT_SUFFIX_RE = re.compile(r"^(?P<base>[^\[\]]+)\[(?P<context>[^\[\]]+)\]$")
# The effort-level signal a session exports beside the model: the level its
# requests actually carry, never a configured preference. One pinned
# vocabulary across runtimes, lowest to highest; a token outside it is
# recorded as an explicit unknown that keeps the raw text.
RUNTIME_EFFORT_ENV_VAR = "OACP_RUNTIME_EFFORT"
RUNTIME_EFFORT_LEVELS = ("none", "minimal", "low", "medium", "high", "xhigh", "max")
NUMERIC_THRESHOLD_KEYS = ("max_estimated_minutes", "max_expected_files_touched")
POLICY_THRESHOLD_KEYS = (
    "destructive_ops",
    "external_side_effects",
    "auth_config_or_secrets",
    "dependency_changes",
    "public_visibility",
    "git_push_or_deploy",
)

LEGACY_PROFILE_BOOL_FIELDS = (
    "destructive_ops",
    "external_side_effects",
    "touches_auth_config_or_secrets",
    "touches_dependencies",
    "public_visibility",
)
SIDE_EFFECT_BOOL_FIELDS = (
    "creates_or_updates_pr",
    "comments_on_github",
    "commits_changes",
    "merges_pr",
    "files_issues",
    "sends_oacp_reply_only",
)
# Declarable granular side-effect capabilities. This tuple is the single
# vocabulary for three surfaces at once — sender declarations, continuation
# grant scopes, and the checkpoint's `side_effects_actual` keys — so the
# declarable set and the observable set can never diverge.
COVERABLE_CONTINUATION_FIELDS = (
    "creates_or_updates_pr",
    "comments_on_github",
    "commits_changes",
    "merges_pr",
    "files_issues",
)
COMPLETE_PROFILE_FIELDS = (
    "estimated_minutes",
    "risk_tier",
    "expected_files_touched",
    *LEGACY_PROFILE_BOOL_FIELDS,
)
# The structured admission ledger: every envelope-derived admission axis,
# evaluated in full before any early return, in evaluation order. A pause
# taken for one reason never leaves another axis unrecorded — record
# silence means "passed", never "not evaluated". Lexical (Gate-3)
# classification is body-derived and records every match in
# `matched_patterns`; the legacy singular `matched_pattern` still names the
# first blocking match. Lexical evidence is not a ledger axis.
ADMISSION_AXES = (
    "thresholds",
    "declared_risk",
    "declaration",
    "side_effects",
    "continuation_grant",
)
# Declared-risk profile flags and the per-knob admission pause each one
# names, in the evaluation order the reason codes are recorded in.
DECLARED_RISK_REASONS = (
    ("destructive_ops", "destructive_ops_pause"),
    ("touches_auth_config_or_secrets", "auth_config_or_secrets_pause"),
    ("touches_dependencies", "dependency_changes_pause"),
    ("public_visibility", "public_visibility_pause"),
)

# `pending` is the birth state of every auto-accepted admission: the evaluator
# writes it, and the receiver's terminal finalization moves the record to
# `done` (or `error` / `cancelled`). The evaluator never writes `done`.
FINAL_STATES = {
    "pending", "done", "paused", "blocked", "superseded", "error", "cancelled",
}
# `result.completion_kind` names the terminal shape of the EVALUATION only —
# one axis, enumerated. The pause cause lives in `reason_codes` (already
# pinned), the run state in `result.final_state`, and human decisions in
# `result.human_outcome`. Receiver-composed values outside this enum are
# non-conforming; receivers must copy the evaluator's kind verbatim and
# never overwrite it at terminal update time.
PINNED_COMPLETION_KINDS = frozenset({
    "auto_accepted",
    "admission_paused",
    "checkpoint_paused",
    "config_malformed",
})
# Checkpoint breach basis: `realized` when the actuals record work that
# already happened; `declared_intent` when the checkpoint fired
# prospectively — the undeclared action was caught before it materialized
# (§E: mandatory before performing ANY newly discovered outward action).
BREACH_BASES = ("declared_intent", "realized")
# Checkpoint breach sub-basis: refines a `realized` breach on the time axis
# only. `waiting_on_peer` marks a checkpoint whose clock overran while the
# receiver was waiting on a peer reply (a review round, a re-authorization
# answer) rather than working, so the ledger can separate review latency
# from working time when calibrating the time axis.
BREACH_SUB_BASES = ("waiting_on_peer",)
# Checkpoint re-authorization channels, highest precedence first. Precedence
# is by channel rank, never arrival order. GH comments are consultable but
# never authoritative: they sit outside the protocol's identity and
# verification boundary, so any decision they carry is recorded as advisory.
REAUTH_CHANNEL_PRECEDENCE = ("receiver_human", "sender_reply", "gh_comment")
REAUTH_GOVERNING_CHANNELS = ("receiver_human", "sender_reply")
REAUTH_DECISIONS = frozenset({"approved", "modified", "declined"})
# Merge authority is never sender-grantable at a checkpoint, regardless of
# the receiver's external-side-effect policy: it always passes the
# receiver-side human (mirrors merges_pr_pause at admission). Every other
# boundary action a sender may grant is derived from the receiver's own
# admission predicate, never from a standalone vocabulary.
SENDER_UNGRANTABLE_REAUTH_FIELDS = frozenset({"merges_pr"})
# Review-loop lifecycle traffic. Reviewer-output types (`review_feedback`,
# `review_lgtm`) never start reviewer work — they are context-only at the
# receiver. Continuation grants can authorize only the trigger types, and
# `review_addressed` only when a grant lists it explicitly (the
# manual-continuation shape); by default it folds into a newer
# `review_request` as context.
REVIEW_LIFECYCLE_TYPES = (
    "review_request",
    "review_feedback",
    "review_addressed",
    "review_lgtm",
)
CONTINUATION_GRANTABLE_TYPES = frozenset(
    {
        "task_request",
        "question",
        "brainstorm_request",
        "brainstorm_followup",
        "handoff",
        "review_request",
        "review_addressed",
    }
)
# One vocabulary for granted effects, declarations and measured actuals.
# These additions do not expand sender-grantable boundary actions.
CONTINUATION_SIDE_EFFECT_FIELDS = (
    *COVERABLE_CONTINUATION_FIELDS,
    "writes_findings_packet",
    "sends_oacp_reply",
    "submits_github_review",
)
DEFAULT_REVIEW_SIDE_EFFECTS = ("writes_findings_packet", "sends_oacp_reply")
PINNED_REASON_CODES = frozenset(
    {
        "auth_config_or_secrets_pause",
        "checkpoint_reauthorization_stale",
        "checkpoint_reauthorized",
        "comments_on_github_invalid",
        "comments_on_github_pause",
        "commits_changes_invalid",
        "commits_changes_pause",
        "config_malformed",
        "continuation_grant_accepted",
        "continuation_grant_denied",
        "continuation_grant_ignored_disabled",
        "continuation_grant_missing_approval",
        "continuation_grant_missing_scope",
        "continuation_grant_missing_thread",
        "continuation_grant_scope_exceeded",
        "continuation_grant_type_not_granted",
        "continuation_grant_round_exceeded",
        "continuation_grant_expired",
        "continuation_grant_revoked",
        "creates_or_updates_pr_invalid",
        "creates_or_updates_pr_pause",
        "declaration_error",
        "dependency_changes_pause",
        "destructive_ops_pause",
        "envelope_compile_error",
        "estimated_minutes_exceeds_threshold",
        "expected_files_touched_exceeds_threshold",
        "external_side_effects_not_pr_artifact",
        "external_side_effects_pause",
        "file_scope_ambiguous",
        "files_issues_invalid",
        "files_issues_pause",
        "hard_stop_content_sensitivity",
        "hard_stop_destructive_command",
        "hard_stop_external_side_effect",
        "hard_stop_sensitive_scope",
        "hard_stops_clear",
        "lexical_advisory",
        "max_actual_files_touched_invalid",
        "max_actual_minutes_invalid",
        "merges_pr_invalid",
        "merges_pr_pause",
        "message_expired",
        "message_hash_recorded",
        "message_invalid",
        "message_not_expired",
        "message_replayed",
        "message_valid",
        "mode_always_pause",
        "policy_auth_invalid",
        "private_review_accepted",
        "private_review_held",
        "private_review_ineligible",
        "private_review_round_exceeded",
        "private_review_unverified",
        "public_visibility_pause",
        "risk_obvious_no_profile",
        "risk_threshold_passed",
        "task_profile_missing",
        "task_profile_not_required",
        "task_profile_present",
        "task_profile_unparsable",
        "task_type_allowed",
        "threshold_checkpoint_breached",
        "workspace_check_required",
    }
)
# Success and advisory evidence belongs in reason_codes but never names a
# fired pause, even if a caller records that evidence alongside a blocker.
PAUSE_REASON_CODES = PINNED_REASON_CODES - frozenset(
    {
        "checkpoint_reauthorized",
        "continuation_grant_accepted",
        "hard_stops_clear",
        "lexical_advisory",
        "message_hash_recorded",
        "message_not_expired",
        "message_valid",
        "private_review_accepted",
        "risk_threshold_passed",
        "task_profile_not_required",
        "task_profile_present",
        "task_type_allowed",
        "workspace_check_required",
    }
)

GUARDRAILS_FENCE_RE = re.compile(
    r"(?ms)^[ \t]*```oacp-guardrails[ \t]*\n"
    r"(?P<content>.*?)^[ \t]*```[ \t]*(?:\n|$)"
)
NEGATION_TERM_PATTERN = (
    r"no|not|never|do\s+not|does\s+not|don't|doesn't|"
    r"out\s+of\s+scope|exclude(?:s|d)?|avoid|refrain\s+from|"
    r"prohibited|forbidden|skip|without"
)
NEGATION_TERM_RE = re.compile(
    rf"\b(?:{NEGATION_TERM_PATTERN})\b",
    re.IGNORECASE,
)
NEGATION_PREFIX_RE = re.compile(
    rf"\b(?:{NEGATION_TERM_PATTERN})\b[^.!?;\n]{{0,160}}$",
    re.IGNORECASE,
)
BLOCK_NEGATION_PREFIX_RE = re.compile(
    r"\b(?:"
    r"no|not|never|do\s+not|does\s+not|don't|doesn't|"
    r"out\s+of\s+scope|exclude(?:s|d)?|avoid|refrain\s+from|"
    r"prohibited|forbidden"
    r")\b"
    r"[^.!?;\n]{0,160}$",
    re.IGNORECASE,
)
ATX_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,6}(?:[ \t]+|$)")
DESTRUCTIVE_PATTERNS = (
    ("rm -rf", re.compile(r"(?<!\w)rm\s+-rf(?!\w)", re.IGNORECASE)),
    ("--force", re.compile(r"(?<![\w-])--force(?![\w-])", re.IGNORECASE)),
    ("--no-verify", re.compile(r"(?<![\w-])--no-verify(?![\w-])", re.IGNORECASE)),
    (
        "--dangerously-skip-permissions",
        re.compile(
            r"(?<![\w-])--dangerously-skip-permissions(?![\w-])",
            re.IGNORECASE,
        ),
    ),
)

SIDE_EFFECT_VERB_PATTERNS = (
    ("deploy", re.compile(r"(?<![\w/-])deploy(?![\w/-])", re.IGNORECASE)),
    ("publish", re.compile(r"(?<![\w/-])publish(?![\w/-])", re.IGNORECASE)),
    ("merge", re.compile(r"(?<![\w/-])merge(?![\w/-])", re.IGNORECASE)),
)

INSTALL_VERB_PATTERN = r"\binstall(?:s|ing)?\b"
INSTALL_VERB_RE = re.compile(INSTALL_VERB_PATTERN, re.IGNORECASE)
INSTALL_DEPENDENCY_RE = re.compile(
    rf"{INSTALL_VERB_PATTERN}"
    rf"(?:(?!{INSTALL_VERB_PATTERN})[^.!?;\n—–])*?"
    r"\bdependenc(?:y|ies)\b",
    re.IGNORECASE,
)
# Fail-closed positive governance forms for the proven false positives. These
# patterns prove that a negation governs the target occurrence; they are not an
# enumeration of words that might terminate some unrelated negation.
INSTALL_NEGATION_GOVERNANCE_RE = re.compile(
    rf"\b(?:{NEGATION_TERM_PATTERN})\b"
    r"(?:\s*:\s*|\s+(?:run\s+package\s+)?)$",
    re.IGNORECASE,
)

NON_DEMOTABLE_SIDE_EFFECT_PATTERNS = (
    ("push to main", re.compile(r"\bpush(?:es|ing)?\s+to\s+main\b", re.IGNORECASE)),
    (
        "rotate credentials",
        re.compile(r"\brotat(?:e|es|ing)\s+credentials?\b", re.IGNORECASE),
    ),
    (
        "install dependency",
        INSTALL_DEPENDENCY_RE,
    ),
)

# The declared-capability partner of each non-demotable side-effect label. A
# match on a partnered label demotes to the partner flag's own granular
# admission pause when a complete, non-contradictory profile declares the
# flag `true`; the direct default-branch push label has no partner and stays
# hard on every profile shape.
DECLARED_CAPABILITY_PARTNERS = (
    ("install dependency", "touches_dependencies"),
    ("rotate credentials", "touches_auth_config_or_secrets"),
)

DECLARATION_AWARE_SENSITIVE_PATTERNS = (
    (
        "auth",
        re.compile(r"(?<![\w/-])auth(?![\w/-])", re.IGNORECASE),
        "touches_auth_config_or_secrets",
    ),
    (
        "secrets",
        re.compile(r"(?<![\w/-])secrets?(?![\w/-])", re.IGNORECASE),
        "touches_auth_config_or_secrets",
    ),
    (
        "credentials",
        re.compile(r"(?<![\w/-])credentials?(?![\w/-])", re.IGNORECASE),
        "touches_auth_config_or_secrets",
    ),
    (
        "config",
        re.compile(
            r"\bconfig(?:uration)?\s+(?:file|files|setting|settings|template|templates|yaml|yml)\b"
            r"|\b(?:project|workspace|runtime|agent)\s+config(?:uration)?\b"
            r"|\bconfig\.ya?ml\b",
            re.IGNORECASE,
        ),
        "touches_auth_config_or_secrets",
    ),
)

CONTENT_SENSITIVITY_PATTERNS = (
    ("pricing", re.compile(r"(?<![\w/-])pricing(?![\w/-])", re.IGNORECASE)),
    ("commercial", re.compile(r"(?<![\w/-])commercial(?![\w/-])", re.IGNORECASE)),
)

PUBLIC_REPO_RE = re.compile(
    r"\bpublic\s+repositor(?:y|ies)|\bpublic\s+repo\b",
    re.IGNORECASE,
)
# Public-repository demotion uses the same positive-governance rule: only the
# narrow direct and out-of-scope forms supported by field evidence are advisory.
PUBLIC_REPO_NEGATION_GOVERNANCE_RE = re.compile(
    rf"\b(?:{NEGATION_TERM_PATTERN})\b"
    r"(?:"
    r"\s*:\s*(?:anything\s+(?:on|in)\s+)?(?:the\s+)?"
    r"|\s+(?:(?:any|all)\s+)?(?:the\s+)?"
    r"|\s+publish(?:ing)?(?:\s+(?:the\s+)?"
    r"(?:docs?|documentation|content|changes?|files?))?"
    r"\s+to\s+(?:the\s+)?"
    r"|\s+(?:touch(?:ing)?|edit(?:ing)?|updat(?:e|ing)|"
    r"chang(?:e|ing)|modify(?:ing)?|us(?:e|ing))\s+(?:the\s+)?"
    r")$",
    re.IGNORECASE,
)

NON_DEMOTABLE_SENSITIVE_PATTERNS = (
    (
        "public repo",
        PUBLIC_REPO_RE,
    ),
    (
        "memory SSOT",
        re.compile(r"\bmemory\s+ssot\b|\bmemory\s+single\s+source\b", re.IGNORECASE),
    ),
)

AMBIGUOUS_SCOPE_PATTERNS = (
    ("all files", re.compile(r"\ball\s+files\b", re.IGNORECASE)),
)

PROFILELESS_ONLY_RISK_PATTERNS = (
    ("pull request", re.compile(r"\bpull\s+request\b|\bPR\b")),
    ("github", re.compile(r"\bgithub\b", re.IGNORECASE)),
    ("commit", re.compile(r"\bcommit(?:s|ted|ting)?\b", re.IGNORECASE)),
)

LEXICAL_DEMOTION_BASES = frozenset({
    "affirmative",
    "guardrails_fence",
    "negated",
    "non_demotable",
    "policy_allowed",
    "profile_false",
    "profile_true",
    "profileless_risk",
    "profileless_type",
    "reference_only",
    "reply_only_advisory",
})


class AutonomyConfigError(ValueError):
    """Raised when receiver autonomy config is malformed."""


class TaskProfileError(ValueError):
    """Raised when a task_profile block exists but cannot be normalized."""


def load_yaml_file(path: Path) -> Dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


class DuplicateKeyError(ValueError):
    """A YAML mapping key appeared twice in one document."""


class _StrictYamlLoader(yaml.SafeLoader):
    """SafeLoader that refuses duplicate mapping keys.

    Plain PyYAML silently keeps the later value, so a duplicated
    ``logged_notes:`` key can shadow the populated one with an empty list
    and the loss is invisible to every reader. Any writer that re-serializes
    a record MUST load it through this loader first — rewriting a
    plain-loaded mapping collapses the duplicate-key evidence for good.
    """


def _strict_construct_mapping(
    loader: _StrictYamlLoader, node: Any, deep: bool = False
) -> Dict[Any, Any]:
    mapping: Dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise DuplicateKeyError(
                f"duplicate mapping key {key!r} at line {key_node.start_mark.line + 1}"
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_StrictYamlLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _strict_construct_mapping
)


def load_yaml_strict(path: Path) -> Dict[str, Any]:
    """Load a YAML mapping, refusing duplicate keys and non-mappings."""
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictYamlLoader)
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


def _json_ready(value: Any) -> Any:
    """*value* with everything that YAML knows and JSON does not, such as a date, as text."""
    if isinstance(value, dict):
        return {
            key if key is None or isinstance(key, (str, int, float)) else str(key):
            _json_ready(item) for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if value is None or isinstance(value, (str, int, float)):
        return value
    return str(value)


def _parse_yaml_mapping(raw: bytes, path: Path) -> Dict[str, Any]:
    """Parse a mapping from an already-read snapshot (never re-reads *path*)."""
    data = yaml.load(raw.decode("utf-8"), Loader=bounded(yaml.SafeLoader))
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a YAML mapping")
    return data


def normalize_runtime_model(value: Any) -> Tuple[Optional[str], Optional[str]]:
    """Return ``(normalized model id, context marker)`` for a raw model value.

    Write-time normalization covers the drift classes that corrupt per-model
    grouping: case variants fold to lowercase, and a ``[context]`` suffix
    splits into the base id plus a separate context marker. Empty or
    whitespace-only input normalizes to ``(None, None)``.
    """
    text = str(value if value is not None else "").strip()
    if not text:
        return None, None
    context: Optional[str] = None
    match = _MODEL_CONTEXT_SUFFIX_RE.fullmatch(text)
    if match:
        text = match.group("base").strip()
        context = match.group("context").strip().lower() or None
    return text.lower() or None, context


def normalize_runtime_effort(value: Any) -> Optional[str]:
    """Return the pinned effort level for a raw value, or ``None``.

    Case variants fold to lowercase; anything outside
    ``RUNTIME_EFFORT_LEVELS`` — including empty input — is ``None``, which
    the writer records as an explicit unknown that keeps the raw text.
    """
    text = str(value if value is not None else "").strip().lower()
    return text if text in RUNTIME_EFFORT_LEVELS else None


def _runtime_signal(
    supplied: Any, env_map: Mapping[str, str], variable: str
) -> Tuple[Any, Optional[str]]:
    """Caller-first, then the named session variable: ``(raw, source)``."""
    if str(supplied if supplied is not None else "").strip():
        return supplied, "caller"
    raw = env_map.get(variable)
    if str(raw if raw is not None else "").strip():
        return raw, f"env:{variable}"
    return None, None


def resolve_runtime_block(
    supplied: Any,
    receiver: str,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Resolve an audit record's ``runtime`` block at the writer.

    The serving model resolves caller-first (an explicit ``runtime.model``
    already on the decision), then from the ``OACP_RUNTIME_MODEL``
    environment variable the invoking session exports; both are normalized
    before the record is written, with ``model_source`` naming the
    provenance and ``model_raw`` preserving any input the normalization
    changed. With no signal the field is an explicit unknown — ``None``
    plus a ``model_unknown_reason`` — never a silent default. The
    *requested* model (harness configuration, settings files) is
    deliberately never consulted: a request can be served by a different
    model, and filling from it would reintroduce the confound this field
    exists to remove.

    The effort level resolves the same way (``runtime.effort``, then
    ``OACP_RUNTIME_EFFORT``) against the pinned ``RUNTIME_EFFORT_LEVELS``.
    A signal outside the vocabulary is an explicit unknown too: ``None``
    with ``effort_raw`` and an ``effort_unknown_reason`` naming the
    vocabulary, so an unrecognized level is visible rather than fragmenting
    per-effort grouping. The same block shape serves admission (the record's
    top-level ``runtime``) and terminal finalization (``result.runtime``).
    """
    env_map: Mapping[str, str] = os.environ if env is None else env
    runtime: Dict[str, Any] = dict(supplied) if isinstance(supplied, dict) else {}
    runtime["agent"] = str(runtime.get("agent") or receiver)
    for stale_key in (
        "model_source", "model_context", "model_raw", "model_unknown_reason",
        "effort_source", "effort_raw", "effort_unknown_reason",
    ):
        runtime.pop(stale_key, None)

    raw, source = _runtime_signal(runtime.get("model"), env_map, RUNTIME_MODEL_ENV_VAR)
    model, context = normalize_runtime_model(raw)
    if model is None:
        runtime["model"] = None
        runtime["model_source"] = None
        runtime["model_unknown_reason"] = (
            "no serving-model signal: decision carried no runtime.model and "
            f"{RUNTIME_MODEL_ENV_VAR} is unset; the requested model is never "
            "used as a fallback"
        )
    else:
        raw_text = str(raw)
        runtime["model"] = model
        runtime["model_source"] = source
        if context is not None:
            runtime["model_context"] = context
        if raw_text != model:
            runtime["model_raw"] = raw_text

    raw, source = _runtime_signal(runtime.get("effort"), env_map, RUNTIME_EFFORT_ENV_VAR)
    effort = normalize_runtime_effort(raw)
    if source is None:
        runtime["effort"] = None
        runtime["effort_source"] = None
        runtime["effort_unknown_reason"] = (
            "no effort-level signal: decision carried no runtime.effort and "
            f"{RUNTIME_EFFORT_ENV_VAR} is unset; a configured preference is "
            "never used as a fallback"
        )
    elif effort is None:
        runtime["effort"] = None
        runtime["effort_source"] = source
        runtime["effort_raw"] = str(raw)
        runtime["effort_unknown_reason"] = (
            f"effort level {str(raw).strip()!r} is outside the pinned "
            f"vocabulary ({', '.join(RUNTIME_EFFORT_LEVELS)})"
        )
    else:
        runtime["effort"] = effort
        runtime["effort_source"] = source
        if str(raw) != effort:
            runtime["effort_raw"] = str(raw)
    return runtime


def write_audit_record(
    audit_dir: Path,
    decision: Dict[str, Any],
    *,
    config: Dict[str, Any],
    message: Dict[str, Any],
    message_path: Path,
    policy_path: Path,
    receiver: str,
    now_utc: Optional[dt.datetime] = None,
    hold_lock: Optional[contextlib.ExitStack] = None,
) -> Path:
    """Persist a documented audit event without mutating evaluator stdout.

    The evaluator's result block is admission-time state. Receivers still own
    terminal result updates, human outcomes, and message-auth attachment.
    """
    result_block = decision.get("result")
    completion_kind = (
        result_block.get("completion_kind") if isinstance(result_block, dict) else None
    )
    if completion_kind not in PINNED_COMPLETION_KINDS:
        # Caller-supplied keys merge into evaluator-written records; without
        # this write-time check an off-enum kind lands in the durable record
        # and every downstream reader must special-case it.
        raise ValueError(
            "refusing to write audit record: result.completion_kind "
            f"{completion_kind!r} is not a pinned completion kind "
            f"({', '.join(sorted(PINNED_COMPLETION_KINDS))})"
        )
    if (
        decision.get("decision") == "auto_accepted"
        and decision.get("scope_envelope") is None
    ):
        raise ValueError(
            "refusing to write audit record: an admitted decision must "
            "carry a scope bound in scope_envelope (schema violation)"
        )
    audit_dir.mkdir(parents=True, exist_ok=True)
    created_at = utc_now_iso(now_utc)
    autonomy = config.get("autonomy")
    raw_thresholds = (
        autonomy.get("auto_review_thresholds")
        if isinstance(autonomy, dict)
        else None
    )
    thresholds = {
        key: raw_thresholds.get(key) if isinstance(raw_thresholds, dict) else None
        for key in NUMERIC_THRESHOLD_KEYS
    }
    audit_record = dict(decision)
    audit_record.setdefault("created_at_utc", created_at)
    audit_record.setdefault("message_subject", message.get("subject"))
    audit_record.setdefault("message_path", str(message_path))
    audit_record.setdefault("policy_path", str(policy_path))
    audit_record.setdefault("thresholds", thresholds)
    audit_record["runtime"] = resolve_runtime_block(
        audit_record.get("runtime"), receiver=receiver
    )

    message_id = str(decision.get("message_id") or "missing-message-id")
    # Every persisted evaluation carries an identity; re-evaluations of the
    # same message reference their predecessor through it instead of
    # accumulating indistinguishable duplicates.
    audit_record.setdefault(
        "evaluation_id",
        evaluation_identity(
            receiver,
            message_id,
            str(decision.get("message_sha256") or ""),
            created_at,
        ),
    )
    audit_record.setdefault("supersedes_evaluation_id", None)
    safe_message_id = _safe_message_id(message_id)
    stamp = created_at.replace(":", "").replace("-", "")
    audit_path = audit_dir / f"{stamp}_{safe_message_id}.yaml"
    if audit_path.exists():
        # A distinct evaluation of the same message in the same second
        # (e.g. an amended body superseding its predecessor) is legitimate
        # now that logical duplicates adopt or supersede before reaching
        # this writer — disambiguate by evaluation identity instead of
        # refusing. A true duplicate shares the identity and still trips
        # the in-lock existence check below.
        eval_suffix = str(audit_record["evaluation_id"]).replace("eval-", "")[:8]
        audit_path = audit_dir / f"{stamp}_{safe_message_id}_{eval_suffix}.yaml"
    content = yaml.safe_dump(audit_record, sort_keys=False, allow_unicode=True)

    def _publish_locked() -> None:
        temp_path: Optional[Path] = None
        if audit_path.exists():
            raise FileExistsError(f"audit record already exists: {audit_path}")
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=audit_dir,
                prefix=f".{audit_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
                temp_path = Path(handle.name)
            os.chmod(temp_path, 0o600)
            os.replace(temp_path, audit_path)
        finally:
            if temp_path is not None and temp_path.exists():
                temp_path.unlink()

    if hold_lock is not None:
        # Transactional caller: the record's lock is entered on the
        # caller's stack BEFORE publication and stays held until the
        # caller's whole transaction commits or rolls back, so a
        # per-record writer can never commit an update to this record
        # that a rollback would then delete.
        hold_lock.enter_context(locked_audit(audit_path))
        _publish_locked()
    else:
        with locked_audit(audit_path):
            _publish_locked()

    return audit_path


def validate_receiver_config(config: Dict[str, Any]) -> List[str]:
    errors: List[str] = []
    if "autonomy" not in config:
        return []

    autonomy = config["autonomy"]
    if not isinstance(autonomy, dict):
        return ["field 'autonomy' must be a mapping"]

    mode = str(autonomy.get("default_mode") or "")
    if mode not in VALID_MODES:
        errors.append("autonomy.default_mode must be always_pause or auto_review")

    thresholds = autonomy.get("auto_review_thresholds")
    if mode == "auto_review" and not isinstance(thresholds, dict):
        errors.append("autonomy.auto_review_thresholds must be a mapping")
    if isinstance(thresholds, dict):
        for key in NUMERIC_THRESHOLD_KEYS:
            value = thresholds.get(key)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                errors.append(f"autonomy.auto_review_thresholds.{key} invalid")
        for key in POLICY_THRESHOLD_KEYS:
            value = str(thresholds.get(key) or "")
            allowed = POLICY_ACTIONS if key == "external_side_effects" else {"pause"}
            if value not in allowed:
                choices = ", ".join(sorted(allowed))
                errors.append(
                    f"autonomy.auto_review_thresholds.{key} must be one of: {choices}"
                )

    allow_without_profile = autonomy.get("allow_without_task_profile", [])
    if allow_without_profile is None:
        allow_without_profile = []
    if not isinstance(allow_without_profile, list):
        errors.append("autonomy.allow_without_task_profile must be a list")

    grants = autonomy.get("continuation_grants", {})
    if grants is None:
        grants = {}
    if not isinstance(grants, dict):
        errors.append("autonomy.continuation_grants must be a mapping")
    elif "enabled" in grants and not isinstance(grants.get("enabled"), bool):
        errors.append("autonomy.continuation_grants.enabled must be a boolean")

    if not isinstance(autonomy.get("allow_private_reviews", False), bool):
        errors.append("autonomy.allow_private_reviews must be a boolean")

    private_repos = autonomy.get("private_repo_allowlist", [])
    if private_repos is None:
        private_repos = []
    if not isinstance(private_repos, list):
        errors.append("autonomy.private_repo_allowlist must be a list")
    else:
        for repo in private_repos:
            if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
                errors.append(
                    "autonomy.private_repo_allowlist entries must use owner/repo"
                )

    return errors


def receiver_policy(config: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    errors = validate_receiver_config(config)
    if errors:
        raise AutonomyConfigError("; ".join(errors))

    autonomy = config.get("autonomy", {"default_mode": "always_pause"})
    assert isinstance(autonomy, dict)  # Guaranteed by validation above.
    thresholds = autonomy.get("auto_review_thresholds") or {}
    continuation = autonomy.get("continuation_grants") or {}
    return str(autonomy.get("default_mode")), {
        "thresholds": thresholds,
        "allow_without_task_profile": list(
            autonomy.get("allow_without_task_profile") or []
        ),
        "continuation_grants_enabled": bool(continuation.get("enabled", False)),
        "allow_private_reviews": autonomy.get("allow_private_reviews", False),
        "private_repo_allowlist": list(autonomy.get("private_repo_allowlist") or []),
    }


#: Where the body says what only explains a pause, and must not cause one.
_ADVISORY = ("task_profile", "expected_pauses")


def extract_task_profile(body: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Return (task_profile, error_code) from a markdown/YAML body."""
    lines = body.splitlines()
    unfenced_candidates: List[int] = []
    fenced_candidates: List[int] = []
    fence_char: Optional[str] = None
    fence_length = 0
    for index, line in enumerate(lines):
        stripped = line.lstrip(" \t")
        if fence_char is not None:
            if re.fullmatch(
                rf"{re.escape(fence_char)}{{{fence_length},}}[ \t]*",
                stripped,
            ):
                fence_char = None
                fence_length = 0
                continue
            candidates = fenced_candidates
        else:
            fence_match = re.match(r"(?P<marker>`{3,}|~{3,})", stripped)
            if fence_match:
                marker = fence_match.group("marker")
                fence_char = marker[0]
                fence_length = len(marker)
                continue
            candidates = unfenced_candidates

        if re.match(r"^(\s*)task_profile:\s*(.*)$", line):
            candidates.append(index)

    # Fences lower a candidate's priority instead of deleting it. This keeps
    # fenced-only declarations (including after an unclosed opener) operative
    # while preventing a fenced example from shadowing an unfenced declaration.
    for index in unfenced_candidates + fenced_candidates:
        line = lines[index]
        match = re.match(r"^(\s*)task_profile:\s*(.*)$", line)
        assert match is not None

        base_indent = len(match.group(1))
        block = [line[base_indent:]]
        for next_line in lines[index + 1:]:
            if not next_line.strip():
                block.append("")
                continue
            indent = len(next_line) - len(next_line.lstrip(" "))
            if indent <= base_indent:
                break
            block.append(next_line[base_indent:])

        try:
            data = yaml.load(
                "\n".join(block), Loader=bounded(yaml.SafeLoader, advisory=_ADVISORY))
        except Exception:  # a bad date or tag raises more than YAMLError
            return None, "task_profile_unparsable"
        if not isinstance(data, dict) or not isinstance(data.get("task_profile"), dict):
            return None, "task_profile_unparsable"
        return data["task_profile"], None
    return None, None


def _expected_pause_declaration(
    body: str,
) -> Tuple[bool, List[str], List[Dict[str, str]]]:
    """Read audit-only declarations without altering the safety-check input."""
    profile, error = extract_task_profile(body)
    if error or profile is None or "expected_pauses" not in profile:
        return False, [], []
    declared = profile["expected_pauses"]
    codes: List[str] = []
    warnings: List[Dict[str, str]] = []

    def warn(detail: str) -> None:
        warnings.append({"code": "expected_pauses_declaration_warning", "detail": detail})

    if not isinstance(declared, list):
        warn("task_profile.expected_pauses must be a list; ignored")
    else:
        for index, code in enumerate(declared):
            if not isinstance(code, str):
                warn(f"task_profile.expected_pauses[{index}] must be a string; ignored")
                continue
            codes.append(code)
            if code not in PAUSE_REASON_CODES:
                warn(f"task_profile.expected_pauses[{index}] is not a recognized pause reason code; ignored")

    return True, codes, warnings


def _classify_pause(
    reason_codes: Sequence[str], expected_declared: bool, expected_codes: Sequence[str],
) -> Dict[str, Any]:
    """Classify fired pause reasons; success/advisory evidence is excluded."""
    fired = list(dict.fromkeys(code for code in reason_codes if code in PAUSE_REASON_CODES))
    expected = set(expected_codes) & PAUSE_REASON_CODES
    unplanned = [code for code in fired if code not in expected]
    return {
        "expected_pause_codes": list(expected_codes),
        "unplanned_pause_codes": unplanned,
        "pause_classification": (
            "undeclared" if not expected_declared
            else "designed" if not unplanned
            else "unplanned" if len(unplanned) == len(fired)
            else "mixed"
        ),
    }


def _bool_value(profile: Dict[str, Any], key: str) -> bool:
    value = profile.get(key, False)
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    if key in profile:
        raise TaskProfileError(f"task_profile.{key} must be boolean")
    return False


def _int_value(profile: Dict[str, Any], key: str) -> int:
    value = profile.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    raise TaskProfileError(f"task_profile.{key} must be a non-negative integer")


def _risk_tier_value(profile: Dict[str, Any]) -> str:
    value = profile.get("risk_tier")
    if isinstance(value, str) and value in {"P0", "P1", "P2", "P3"}:
        return value
    raise TaskProfileError("task_profile.risk_tier must be P0, P1, P2, or P3")


def _target_repo_value(profile: Dict[str, Any]) -> str:
    value = profile.get("target_repo", "")
    if value in (None, ""):
        return ""
    if isinstance(value, str) and REPO_SLUG_RE.fullmatch(value):
        return value
    raise TaskProfileError("task_profile.target_repo must use owner/repo")


def normalize_scope_envelope(profile: Dict[str, Any]) -> Dict[str, Any]:
    envelope: Dict[str, Any] = {
        "estimated_minutes": _int_value(profile, "estimated_minutes"),
        "expected_files_touched": _int_value(profile, "expected_files_touched"),
        "risk_tier": _risk_tier_value(profile),
        "target_repo": _target_repo_value(profile),
    }
    for key in LEGACY_PROFILE_BOOL_FIELDS + SIDE_EFFECT_BOOL_FIELDS:
        envelope[key] = _bool_value(profile, key)
    # The completion reply is the one continuation effect a profile may
    # declare. The key lands only when declared, so the reply-only inference
    # in ``envelope_covers_effect`` keeps governing every other shape.
    if "sends_oacp_reply" in profile:
        envelope["sends_oacp_reply"] = _bool_value(profile, "sends_oacp_reply")

    grants = profile.get("continuation_grants", {})
    if grants is None:
        grants = {}
    if not isinstance(grants, dict):
        raise TaskProfileError("task_profile.continuation_grants must be a mapping")
    envelope["continuation_grants"] = grants
    return envelope


# Documented default bounds for profileless admitted requests
# (brainstorm-class): reply-only work, every risk flag false. The
# profile exemption is admission-only — the sender needn't author a
# profile, but the bound always exists.
DEFAULT_PROFILELESS_ENVELOPE_MINUTES = 25
DEFAULT_PROFILELESS_ENVELOPE_FILES = 2
SCOPE_ENVELOPE_SOURCE_PROFILE = "task_profile"
SCOPE_ENVELOPE_SOURCE_DEFAULT = "default_profileless"


def default_scope_envelope(message: Dict[str, Any]) -> Dict[str, Any]:
    """Construct the documented default envelope for a profileless request.

    Bounds: 25 minutes / 2 files / reply-only (`sends_oacp_reply_only`
    true, every other capability and risk flag false). `risk_tier` mirrors
    the message's own declared `priority` when it is a valid tier — it is
    the sender's severity claim — else `P2`. A sender that legitimately
    needs more attaches a voluntary task_profile (the supported override
    path); the profile envelope then replaces this default entirely.
    """
    priority = str(message.get("priority") or "").strip()
    envelope: Dict[str, Any] = {
        "estimated_minutes": DEFAULT_PROFILELESS_ENVELOPE_MINUTES,
        "expected_files_touched": DEFAULT_PROFILELESS_ENVELOPE_FILES,
        "risk_tier": priority if priority in {"P0", "P1", "P2", "P3"} else "P2",
        "target_repo": "",
    }
    for key in LEGACY_PROFILE_BOOL_FIELDS + SIDE_EFFECT_BOOL_FIELDS:
        envelope[key] = False
    envelope["sends_oacp_reply_only"] = True
    envelope["continuation_grants"] = {}
    return envelope


def first_match(
    patterns: Sequence[Tuple[str, re.Pattern[str]]],
    body: str,
) -> Optional[str]:
    for label, pattern in patterns:
        if pattern.search(body):
            return label
    return None


def canonical_policy_sha256(config: Dict[str, Any]) -> str:
    """Hash parsed policy data so comments and formatting do not create drift.

    The ``auth`` trailer key is excluded: it is authorization metadata, and
    the hash must name the same policy content signed or unsigned.
    """
    serialized = json.dumps(
        {key: value for key, value in config.items() if key != "auth"},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def _profile_is_complete(profile: Optional[Dict[str, Any]]) -> bool:
    return isinstance(profile, dict) and all(key in profile for key in COMPLETE_PROFILE_FIELDS)


def _declared_capability_governs(
    profile: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
    field: str,
) -> bool:
    """True when a complete, non-contradictory profile declares ``field`` true.

    That declaration routes the matching lexical class to the flag's own
    granular admission pause instead of a hard stop. A declared ``false``,
    a missing, unparsable, or contradictory profile, and the profileless
    default envelope never qualify.
    """
    if not _profile_is_complete(profile) or envelope is None:
        return False
    if _profile_declaration_errors(envelope):
        return False
    return bool(envelope.get(field))


def _declared_capability_labels(
    profile: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
) -> FrozenSet[str]:
    """Non-demotable labels whose declared partner capability governs."""
    return frozenset(
        label
        for label, field in DECLARED_CAPABILITY_PARTNERS
        if _declared_capability_governs(profile, envelope, field)
    )


# Every side-effect flag other than `sends_oacp_reply_only`: the legacy
# aggregate plus each granular capability. All must be false for a profile
# to have the reply-only shape.
REPLY_ONLY_OTHER_SIDE_EFFECT_FIELDS = (
    "external_side_effects",
    *COVERABLE_CONTINUATION_FIELDS,
)


def _reply_only_profile_shape(
    profile: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
) -> bool:
    """The reply-only profile shape: a complete declared profile whose
    ``sends_oacp_reply_only`` is true and every other side-effect flag —
    ``external_side_effects`` and each granular capability — is false.

    Declaration-only by construction: the profileless default envelope is
    reply-only too, but it declares nothing, and the content-sensitivity
    carve-out keys on what the sender declared. A missing, unparsable, or
    contradictory profile, or one that omits ``sends_oacp_reply_only``,
    does not have the shape.
    """
    if envelope is None or not _profile_is_complete(profile):
        return False
    if not envelope.get("sends_oacp_reply_only"):
        return False
    return not any(envelope.get(field) for field in REPLY_ONLY_OTHER_SIDE_EFFECT_FIELDS)


def _record_lexical_note(
    notes: List[Dict[str, str]],
    code: str,
    label: str,
) -> None:
    note = {"code": code, "matched_pattern": label}
    if note not in notes:
        notes.append(note)


def _negated_at_its_end(pattern: re.Pattern[str], text: str) -> bool:
    """``pattern.search(text)`` for the two patterns above, without its cost.

    They want a term of at most 3 words of at most 12 letters, and then at most
    160 characters up to the end. So the search starts where the first such term
    could; from the beginning it took seconds on a text that repeats one word.
    """
    start = max(len(text) - 160, 0)
    for _word in range(3):
        start = len(text[:max(start - 12, 0)].rstrip())
    return pattern.search(text, start) is not None


@functools.lru_cache(maxsize=4)
def _negated_blocks(body: str) -> Dict[int, bool]:
    """Where each line of *body* starts: is the block it goes on with negated?

    The nearest heading above decides, unless there is an empty line in between.
    """
    at, negated = 0, False
    found = {0: False}
    for line, whole in zip(body.splitlines(), body.splitlines(keepends=True)):
        at += len(whole)
        stripped = line.strip()
        if not stripped:
            negated = False
        elif ATX_HEADING_RE.match(line) or stripped.endswith(":"):
            negated = _negated_at_its_end(BLOCK_NEGATION_PREFIX_RE, stripped)
        found[at] = negated
    return found


def _match_is_negated(body: str, match: re.Match[str]) -> bool:
    prefix = body[:match.start()]
    boundary = max(prefix.rfind(mark) for mark in ("\n", ".", "!", "?", ";", "—", "–"))
    clause_prefix = prefix[boundary + 1:]
    if _negated_at_its_end(NEGATION_PREFIX_RE, clause_prefix):
        return True

    return _negated_blocks(body)[prefix.rfind("\n") + 1]


def _contextual_match_is_negated(
    label: str,
    body: str,
    match: re.Match[str],
) -> bool:
    """Require an independent negation basis for each hard-stop occurrence."""
    if not _match_is_negated(body, match):
        return False
    if NEGATION_TERM_RE.search(match.group(0)) is not None:
        return False

    prefix = body[:match.start()]
    boundary = max(prefix.rfind(mark) for mark in ("\n", ".", "!", "?", ";", "—", "–"))
    clause_prefix = prefix[boundary + 1:]
    if label == "install dependency":
        cue_pattern = INSTALL_VERB_RE
        governance_pattern = INSTALL_NEGATION_GOVERNANCE_RE
    elif label == "public repo":
        cue_pattern = PUBLIC_REPO_RE
        governance_pattern = PUBLIC_REPO_NEGATION_GOVERNANCE_RE
    else:
        return False
    prior_occurrences = list(cue_pattern.finditer(clause_prefix))
    governance_prefix = (
        clause_prefix[prior_occurrences[-1].end():]
        if prior_occurrences
        else clause_prefix
    )
    governance_match = governance_pattern.search(governance_prefix)
    if governance_match is None:
        return False
    return NEGATION_TERM_RE.search(
        governance_prefix[:governance_match.start()]
    ) is None


def _match_is_reference_only(
    label: str,
    body: str,
    match: re.Match[str],
) -> bool:
    """Recognize only the descriptive lexical contexts proven in field data.

    These patterns are intentionally narrow. They do not make a whole class
    demotable: they identify the repository's merge-method setting and
    dependency-introspection wording that describe a token instead of asking
    the receiver to perform its action.
    """
    if not _match_is_clause_bounded(match):
        return False
    left = max(body.rfind(mark, 0, match.start()) for mark in ("\n", ".", "!", "?", ";"))
    right_candidates = [
        position
        for mark in ("\n", ".", "!", "?", ";")
        if (position := body.find(mark, match.end())) >= 0
    ]
    right = min(right_candidates) if right_candidates else len(body)
    start, end = match.start() - left - 1, match.end() - left - 1
    return any(
        first <= start and end <= last
        for first, last in _references(label, body[left + 1:right])
    )


@functools.lru_cache(maxsize=4)
def _references(label: str, clause: str) -> List[Tuple[int, int]]:
    """Where *clause* only names what *label* stands for."""
    if label == "merge":
        reference_patterns = (
            re.compile(
                r"\bmerge(?:[- ]commit)?\s+"
                r"(?:method|setting|settings|strategy|mode)\b",
                re.IGNORECASE,
            ),
        )
    elif label == "install dependency":
        reference_patterns = (
            re.compile(
                r"\bwhat\s+(?:a\s+)?(?:pip\s+)?install\b"
                r"[^.!?;\n—–]{0,160}?\b"
                r"(?:pulls?|installs?|includes?|requires?)\b"
                r"[^.!?;\n—–]{0,160}?\bdependenc(?:y|ies)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:install/build|package\s+installs?)\b"
                r"[^.!?;\n—–]{0,80}?\bread\s+as\b"
                r"[^.!?;\n—–]{0,80}?\bdependenc(?:y|ies)(?:-class)?\b",
                re.IGNORECASE,
            ),
        )
    else:
        return []
    return [
        reference.span()
        for pattern in reference_patterns for reference in pattern.finditer(clause)
    ]


def _match_is_clause_bounded(match: re.Match[str]) -> bool:
    return re.search(r"[.!?;\n—–]", match.group(0)) is None


def _contextual_non_demotable_basis(
    label: str,
    body: str,
    match: re.Match[str],
) -> str:
    """Return the shared verdict/provenance disposition for one hard match."""
    if not _match_is_clause_bounded(match):
        return "non_demotable"
    if label in {
        "install dependency",
        "public repo",
    } and _contextual_match_is_negated(label, body, match):
        return "negated"
    if label == "install dependency" and _match_is_reference_only(
        label, body, match
    ):
        return "reference_only"
    return "non_demotable"


def _guardrails_content_spans(body: str) -> List[Tuple[int, int]]:
    return [match.span("content") for match in GUARDRAILS_FENCE_RE.finditer(body)]


def _match_is_in_spans(
    match: re.Match[str],
    spans: Sequence[Tuple[int, int]],
) -> bool:
    return any(start <= match.start() and match.end() <= end for start, end in spans)


def _collect_lexical_provenance(
    body: str,
    profile: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
    policy: Optional[Dict[str, Any]],
    msg_type: str,
) -> List[Dict[str, Any]]:
    """Return every lexical match with its source span and disposition basis.

    Spans are zero-based, end-exclusive Unicode-code-point offsets into the
    original message body. The list is source ordered; overlapping patterns
    remain separate evidence because they belong to distinct policy classes.
    """
    fence_spans = _guardrails_content_spans(body)
    profile_complete = _profile_is_complete(profile)
    external_policy = None
    if isinstance(policy, dict) and isinstance(policy.get("thresholds"), dict):
        external_policy = policy["thresholds"].get("external_side_effects")
    content_reply_only = _reply_only_profile_shape(profile, envelope)
    declared_labels = _declared_capability_labels(profile, envelope)
    profileless_type = (
        profile is None
        and isinstance(policy, dict)
        and msg_type in policy.get("allow_without_task_profile", ())
    )
    profileless_risk = (
        profile is None
        and isinstance(policy, dict)
        and msg_type not in policy.get("allow_without_task_profile", ())
        and msg_type not in REVIEW_LIFECYCLE_TYPES
    )

    def basis(
        category: str,
        label: str,
        match: re.Match[str],
        profile_field: Optional[str] = None,
    ) -> str:
        fenced = _match_is_in_spans(match, fence_spans)
        if category == "destructive_command":
            return "non_demotable"
        if category == "side_effect":
            if profileless_risk:
                return "profileless_risk"
            if fenced:
                return "guardrails_fence"
            if _match_is_negated(body, match):
                return "negated"
            if _match_is_reference_only(label, body, match):
                return "reference_only"
            if profileless_type:
                return "profileless_type"
            if profile_complete and envelope is not None and not envelope["external_side_effects"]:
                return "profile_false"
            if external_policy == "allow" and envelope is not None and envelope["external_side_effects"]:
                return "policy_allowed"
            if label == "merge" and envelope is not None and envelope.get("merges_pr"):
                return "profile_true"
            return "affirmative"
        if category == "non_demotable_side_effect":
            if profileless_risk:
                return "profileless_risk"
            contextual = _contextual_non_demotable_basis(label, body, match)
            if contextual == "non_demotable" and label in declared_labels:
                return "profile_true"
            return contextual
        if category == "sensitive_scope":
            if fenced:
                return "guardrails_fence"
            if _match_is_negated(body, match):
                return "negated"
            if (
                profile_field is not None
                and profile_complete
                and envelope is not None
                and not envelope[profile_field]
            ):
                return "profile_false"
            if profile_field is not None and _declared_capability_governs(
                profile, envelope, profile_field
            ):
                return "profile_true"
            return "affirmative"
        if category == "content_sensitivity":
            return "reply_only_advisory" if content_reply_only else "non_demotable"
        if category == "non_demotable_sensitive_scope":
            return _contextual_non_demotable_basis(label, body, match)
        if category == "ambiguous_scope":
            if fenced:
                return "guardrails_fence"
            if _match_is_negated(body, match):
                return "negated"
            return "affirmative"
        return "profileless_risk"

    hits: List[Dict[str, Any]] = []

    def append_matches(
        category: str,
        patterns: Sequence[Tuple[str, re.Pattern[str]]],
    ) -> None:
        for label, pattern in patterns:
            for match in pattern.finditer(body):
                hits.append({
                    "pattern": label,
                    "category": category,
                    "span": {"start": match.start(), "end": match.end()},
                    "demotion_basis": basis(category, label, match),
                })

    append_matches("destructive_command", DESTRUCTIVE_PATTERNS)
    append_matches("side_effect", SIDE_EFFECT_VERB_PATTERNS)
    append_matches("non_demotable_side_effect", NON_DEMOTABLE_SIDE_EFFECT_PATTERNS)
    for label, pattern, profile_field in DECLARATION_AWARE_SENSITIVE_PATTERNS:
        for match in pattern.finditer(body):
            hits.append({
                "pattern": label,
                "category": "sensitive_scope",
                "span": {"start": match.start(), "end": match.end()},
                "demotion_basis": basis(
                    "sensitive_scope", label, match, profile_field
                ),
            })
    append_matches("content_sensitivity", CONTENT_SENSITIVITY_PATTERNS)
    append_matches(
        "non_demotable_sensitive_scope", NON_DEMOTABLE_SENSITIVE_PATTERNS
    )
    append_matches("ambiguous_scope", AMBIGUOUS_SCOPE_PATTERNS)
    if profileless_risk:
        append_matches("profileless_risk", PROFILELESS_ONLY_RISK_PATTERNS)

    unknown_bases = {
        hit["demotion_basis"] for hit in hits
    } - LEXICAL_DEMOTION_BASES
    if unknown_bases:
        raise ValueError(
            "unregistered lexical demotion basis: "
            + ", ".join(sorted(unknown_bases))
        )

    return sorted(
        hits,
        key=lambda hit: (
            hit["span"]["start"],
            hit["span"]["end"],
            hit["category"],
            hit["pattern"],
        ),
    )


def _gate3_body(body: str, notes: List[Dict[str, str]]) -> str:
    fence_matches = list(GUARDRAILS_FENCE_RE.finditer(body))
    advisory_patterns = (
        SIDE_EFFECT_VERB_PATTERNS
        + tuple(
            (label, pattern)
            for label, pattern, _profile_field in DECLARATION_AWARE_SENSITIVE_PATTERNS
        )
        + AMBIGUOUS_SCOPE_PATTERNS
    )
    for fence_match in fence_matches:
        _record_lexical_note(notes, "guardrails_section_skipped", "oacp-guardrails")
        content = fence_match.group("content")
        for label, pattern in advisory_patterns:
            if pattern.search(content):
                _record_lexical_note(notes, "lexical_advisory_guardrails", label)
    return GUARDRAILS_FENCE_RE.sub("\n", body)


def _first_effective_match(
    patterns: Sequence[Tuple[str, re.Pattern[str]]],
    body: str,
    notes: List[Dict[str, str]],
    *,
    demote_declared: bool = False,
    demote_labels: FrozenSet[str] = frozenset(),
) -> Optional[str]:
    for label, pattern in patterns:
        for match in pattern.finditer(body):
            if _match_is_negated(body, match):
                _record_lexical_note(notes, "lexical_advisory_negated", label)
                continue
            if _match_is_reference_only(label, body, match):
                _record_lexical_note(
                    notes, "lexical_advisory_reference_only", label
                )
                continue
            if demote_declared or label in demote_labels:
                _record_lexical_note(notes, "lexical_advisory_declared", label)
                continue
            return label
    return None


def _first_contextual_non_demotable_match(
    patterns: Sequence[Tuple[str, re.Pattern[str]]],
    body: str,
    notes: List[Dict[str, str]],
    *,
    contextual_labels: FrozenSet[str],
    declared_labels: FrozenSet[str] = frozenset(),
) -> Optional[str]:
    """Keep a class hard while demoting only documented contextual matches.

    ``declared_labels`` are the labels whose declared partner capability
    governs (see ``_declared_capability_labels``): an affirmative match on
    one records a ``lexical_advisory_declared`` note and falls through to
    the partner flag's own admission pause instead of the hard stop.
    """
    for label, pattern in patterns:
        for match in pattern.finditer(body):
            if label in contextual_labels:
                match_basis = _contextual_non_demotable_basis(label, body, match)
                if match_basis == "negated":
                    _record_lexical_note(notes, "lexical_advisory_negated", label)
                    continue
                if match_basis == "reference_only":
                    _record_lexical_note(
                        notes, "lexical_advisory_reference_only", label
                    )
                    continue
            if label in declared_labels:
                _record_lexical_note(notes, "lexical_advisory_declared", label)
                continue
            return label
    return None


def _first_sensitive_match(
    body: str,
    notes: List[Dict[str, str]],
    profile: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
) -> Optional[str]:
    profile_complete = _profile_is_complete(profile)
    for label, pattern, profile_field in DECLARATION_AWARE_SENSITIVE_PATTERNS:
        for match in pattern.finditer(body):
            if _match_is_negated(body, match):
                _record_lexical_note(notes, "lexical_advisory_negated", label)
                continue
            if profile_complete and envelope is not None and not envelope[profile_field]:
                _record_lexical_note(notes, "lexical_advisory_declared", label)
                continue
            if _declared_capability_governs(profile, envelope, profile_field):
                # The declared flag governs: the match records as an
                # advisory and the flag's own admission pause carries the
                # verdict at Gate 2.
                _record_lexical_note(notes, "lexical_advisory_declared", label)
                continue
            return label
    return None


def message_sha256(
    message: Dict[str, Any],
    message_path: Optional[Path] = None,
    message_raw: Optional[bytes] = None,
) -> str:
    """Hash the message: snapshot bytes first, then path, then a stable fallback.

    ``message_raw`` is the caller's verified snapshot — when provided, the
    recorded hash names exactly the bytes that were verified and parsed,
    never a fresh (swappable) read of the path.
    """
    if message_raw is not None:
        return hashlib.sha256(message_raw).hexdigest()
    if message_path is not None:
        return hashlib.sha256(message_path.read_bytes()).hexdigest()
    serialized = yaml.safe_dump(message, sort_keys=True, allow_unicode=False).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


_EVALUATOR_SOURCE = "scripts/autonomy_gate.py"
_evaluator_provenance_cache: Optional[Dict[str, Any]] = None


def _git_sha_if_committed(path: Path) -> Optional[str]:
    """HEAD short SHA, only when this file's bytes match the committed blob.

    A SHA naming a commit whose gate code is NOT what ran (dirty tree,
    local-ahead checkout, untracked copy under someone's repo) is worse
    than no SHA — `content_sha256` remains the load-bearing identity.
    """
    import subprocess

    try:
        directory = str(path.parent)
        tracked = subprocess.run(
            ["git", "-C", directory, "ls-files", "--error-unmatch", str(path)],
            capture_output=True, timeout=5,
        )
        if tracked.returncode != 0:
            return None
        unchanged = subprocess.run(
            ["git", "-C", directory, "diff", "--quiet", "HEAD", "--", str(path)],
            capture_output=True, timeout=5,
        )
        if unchanged.returncode != 0:
            return None
        head = subprocess.run(
            ["git", "-C", directory, "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
        if head.returncode != 0:
            return None
        return head.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def evaluator_provenance() -> Dict[str, Any]:
    """Self-stamped identity of the gate code producing a decision.

    Receivers copy this block verbatim into the audit record instead of
    composing an `evaluator` field by hand. Hand evaluation (no executed
    gate) is the only case a receiver authors itself: `executed: false`
    with no hash.
    """
    global _evaluator_provenance_cache
    if _evaluator_provenance_cache is None:
        path = Path(__file__).resolve()
        _evaluator_provenance_cache = {
            "source": _EVALUATOR_SOURCE,
            "content_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "git_sha": _git_sha_if_committed(path),
            "executed": True,
        }
    return dict(_evaluator_provenance_cache)


def message_expired(
    message: Dict[str, Any],
    now_utc: Optional[dt.datetime] = None,
) -> bool:
    expires_at = str(message.get("expires_at") or "").strip()
    if not expires_at:
        return False
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    # validate_message_dict enforces Z-only format; ValueError here is defensive.
    expires = dt.datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=dt.timezone.utc
    )
    return now >= expires


def _safe_message_id(message_id: str) -> str:
    """Filesystem-safe form of a message id (never trusted as identity)."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", message_id).strip("._")
    return safe[:200] or "missing-message-id"


def evaluation_identity(
    receiver: str,
    message_id: str,
    message_sha256: str,
    created_at_utc: str,
) -> str:
    """Deterministic identity for one evaluation event.

    Derived from what makes an evaluation distinct — who evaluated, which
    message, which exact bytes, and when — so re-running the writer on the
    same event reproduces the same id instead of minting a fresh one.
    Distinct evaluations of the same message (an amended body, a later
    re-evaluation) differ in ``message_sha256`` or ``created_at_utc`` and
    get distinct ids, which is what supersession chains reference.
    """
    digest = hashlib.sha256(
        "\n".join((receiver, message_id, message_sha256, created_at_utc)).encode("utf-8")
    ).hexdigest()
    return f"eval-{digest[:16]}"


def _named_for(path: Path, message_id: str) -> bool:
    """Whether *path* has a name that the gate gives to a record of *message_id*."""
    name = re.escape(_safe_message_id(message_id)) + r"(_[0-9a-f]{8})?\.yaml"
    return re.fullmatch(r"\d{8}T\d{6}Z_" + name, path.name) is not None


def records_naming(
    audit_dir: Path, value: str
) -> Iterator[Tuple[Path, Dict[str, Any]]]:
    """Every readable record of *audit_dir* whose name or text holds *value*.

    Records are kept forever, so only those are parsed, and damage to any other
    goes unnoticed. The shortcut is for a value like ``msg-1``, which is always
    text: another may be the text of a number or of ``true``, which YAML writes
    in several ways. A damaged file that may be a record of *value* is a
    ValueError: skipped, it could let a message in twice. One that was cut off
    may hold the ID no more, or half of it, but it still has its name.
    """
    plain = re.fullmatch(r"[A-Za-z]+-[A-Za-z0-9._-]+", value) is not None
    needle = value.encode("utf-8") if plain else b""
    for path in sorted(audit_dir.glob("*.yaml")):
        named, text = _named_for(path, value), b""
        try:
            if not path.is_file():
                raise OSError("not a regular file")  # reading a named pipe would not end
            raw = path.read_bytes()
            # UTF-16 puts a zero byte beside each letter, and a backslash can
            # write a letter as its number or break a word over two lines.
            text = raw.replace(b"\0", b"")
            if not named and needle not in text and b"\\" not in raw:
                continue
            record = yaml.safe_load(raw.decode("utf-8"))
            if named:
                found = str(record.get("message_id") or "") if isinstance(record, dict) else ""
                # Two IDs can share a name. But the gate never ends a record with
                # the ID, so another ID at the end is what a cut left of this one.
                if not _named_for(path, found) or (
                    found != value and list(record)[-1] == "message_id"
                ):
                    raise ValueError("it does not hold the message ID that its name says")
        except Exception as exc:  # PyYAML lets some errors of a value through
            if isinstance(exc, OSError):
                ours = named and os.path.lexists(path)  # not removed meanwhile
            else:
                other = re.match(r"\d{8}T\d{6}Z_", path.name) and not named
                ours = needle in text or not other
            if ours:
                why = " ".join(str(exc).split())  # a YAML error has several lines
                raise ValueError(f"cannot read the audit record {path}: {why}") from exc
            continue
        if isinstance(record, dict):
            yield path, record


def is_evaluation_of(
    path: Path, audit: Mapping[str, Any], receiver: str, message_id: str
) -> bool:
    """Whether the record *audit* at *path* matches this logical identity.

    One of the message without its receiver or decision was cut off or edited: a
    ValueError, because it cannot say whether the message was accepted.
    """
    if str(audit.get("message_id") or "") != message_id:
        return False
    owner = audit.get("receiver")
    if owner and isinstance(owner, str) and owner != receiver:
        return False
    if owner != receiver or audit.get("decision") not in ("auto_accepted", "paused"):
        raise ValueError(f"the audit record {path} lacks its receiver or decision")
    return True


def find_prior_evaluations(
    audit_dir: Optional[Path],
    receiver: str,
    message_id: str,
) -> List[Tuple[Path, Dict[str, Any]]]:
    """Return every audit record matching this logical identity."""
    if not message_id or audit_dir is None or not audit_dir.is_dir():
        return []
    return [
        (path, audit) for path, audit in records_naming(audit_dir, message_id)
        if is_evaluation_of(path, audit, receiver, message_id)
    ]


def _prior_evaluation_id(prior: Mapping[str, Any], receiver: str) -> str:
    """A prior's on-disk evaluation_id, or the deterministic identity it
    will be stamped with (``supersede_audit_record`` and adoption both use
    the same derivation, so a computed reference always resolves)."""
    return str(
        prior.get("evaluation_id")
        or evaluation_identity(
            receiver,
            str(prior.get("message_id") or ""),
            str(prior.get("message_sha256") or ""),
            str(prior.get("created_at_utc") or ""),
        )
    )


def supersede_audit_record(
    audit_path: Path,
    *,
    superseded_by: str,
    now_utc: Optional[dt.datetime] = None,
) -> None:
    """Close a stale evaluation in favor of a newer one, non-destructively.

    A state update under the audit lock: ``final_state`` moves to
    ``superseded``, the superseding evaluation is referenced, and a
    completion stamp closes the record. Admission history — decision,
    reason codes, checkpoint blocks, human outcomes — is preserved
    verbatim; supersession is how off-vocabulary or stale records leave
    the live corpus without rewriting what they said.
    """
    with locked_audit(audit_path):
        _supersede_audit_record_locked(
            audit_path, superseded_by=superseded_by, now_utc=now_utc
        )


def _supersede_audit_record_locked(
    audit_path: Path,
    *,
    superseded_by: str,
    now_utc: Optional[dt.datetime] = None,
) -> None:
    """The lock-free half of ``supersede_audit_record``.

    The caller MUST already hold ``locked_audit(audit_path)`` —
    ``persist_evaluation`` pre-acquires every affected record's lock for
    its whole capture/mutate/restore span (flock is not reentrant, so it
    cannot call the locking wrapper).
    """
    # Strict load: automatic supersession re-serializes the record, and
    # rewriting a plain-loaded mapping would silently collapse
    # duplicate-key evidence (PyYAML keeps only the later value). Fail
    # closed and leave malformed evidence untouched instead.
    record = load_yaml_strict(audit_path)
    result = record.setdefault("result", {})
    if not isinstance(result, dict):
        raise ValueError(f"{audit_path}: result must be a mapping")
    if result.get("final_state") == "superseded":
        return
    if result.get("final_state") not in FINAL_STATES:
        # Preserve legacy off-enum run state as history before the
        # overwrite — the original value is part of what supersession
        # documents.
        result["legacy_final_state"] = result.get("final_state")
    result["final_state"] = "superseded"
    if not result.get("completed_at_utc"):
        result["completed_at_utc"] = utc_now_iso(now_utc)
    if not record.get("evaluation_id"):
        record["evaluation_id"] = evaluation_identity(
            str(record.get("receiver") or ""),
            str(record.get("message_id") or ""),
            str(record.get("message_sha256") or ""),
            str(record.get("created_at_utc") or ""),
        )
    record["superseded_by_evaluation_id"] = superseded_by
    atomic_replace_yaml(audit_path, record)


def persist_evaluation(
    audit_dir: Path,
    decision: Dict[str, Any],
    *,
    config: Dict[str, Any],
    message: Dict[str, Any],
    message_path: Path,
    policy_path: Path,
    receiver: str,
) -> Dict[str, Any]:
    """Persist a decision as one logical-identity transaction.

    The prior scan, the adopt-or-write choice, and predecessor supersession
    are serialized under a stable lock keyed by (receiver, message id) —
    per-file locks alone cannot prevent two concurrent evaluations of the
    same logical message from both scanning an empty directory and both
    staying live. Adoption also self-heals a crashed predecessor
    transaction: any other live prior of the adopted identity is superseded
    on the next evaluation, so exactly one evaluation per logical message
    stays live even across a writer that died between its write and its
    supersession pass.

    Returns ``{"action": "adopted"|"written", "audit_path", "evaluation_id",
    "superseded": [paths]}``. The transaction pre-acquires every affected
    record's ``locked_audit`` in deterministic path order and holds them
    across byte capture, mutation, and any restore — including the newly
    created successor, whose lock is entered before publication and held
    until the transaction commits or rolls back — so per-record audit
    writers serialize with it instead of losing a committed update to its
    rollback; the authoritative record view is re-read under those locks.
    It fails closed and is rollback-capable for every failure class,
    validation and filesystem alike: every live predecessor is
    strict-load preflighted BEFORE anything is written, so a predecessor
    that cannot be superseded automatically (e.g. duplicate-key YAML —
    evidence is preserved, never normalized) raises with nothing
    persisted; any later failure restores every already-mutated
    predecessor byte-for-byte (read-back verified) and removes a
    just-written successor under the same locks before raising.
    Reporting success while a second evaluation stays live — or leaving a
    predecessor linked to a successor that was rolled back — would defeat
    the transaction's one-live-record invariant.
    """
    message_id = str(message.get("id") or "")
    audit_dir.mkdir(parents=True, exist_ok=True)
    identity_anchor = audit_dir / f".identity_{receiver}_{_safe_message_id(message_id)}"

    # Original bytes of every file this transaction has mutated, in
    # mutation order. Any failure — validation OR filesystem — restores
    # them all (and removes a just-written successor) before raising, so
    # the caller never observes duplicate live evaluations or a
    # predecessor linked to a successor that no longer exists.
    mutated: List[Tuple[Path, bytes]] = []

    def _restore_pre_call_state(successor_path: Optional[Path]) -> None:
        problems: List[str] = []
        for path, original in mutated:
            try:
                atomic_replace_bytes(path, original)
                if path.read_bytes() != original:
                    problems.append(f"{path.name}: read-back mismatch after restore")
            except OSError as exc:
                problems.append(f"{path.name}: restore failed ({exc})")
        if successor_path is not None:
            try:
                successor_path.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                problems.append(
                    f"{successor_path.name}: rollback unlink failed ({exc})"
                )
            if successor_path.exists():
                problems.append(
                    f"{successor_path.name}: still present after rollback"
                )
        if problems:
            raise OSError(
                "logical-identity transaction rollback incomplete — manual "
                "repair required: " + "; ".join(problems)
            )

    def _supersede_all_or_restore(
        targets: List[Path],
        successor_id: str,
        successor_path: Optional[Path],
    ) -> List[Path]:
        superseded: List[Path] = []
        for prior_path in targets:
            try:
                original = prior_path.read_bytes()
                mutated.append((prior_path, original))
                _supersede_audit_record_locked(
                    prior_path, superseded_by=successor_id
                )
            except Exception as exc:
                _restore_pre_call_state(successor_path)
                raise ValueError(
                    "logical-identity transaction failed: live predecessor "
                    f"{prior_path.name} could not be superseded ({exc}) — "
                    "pre-call state restored; repair it manually before "
                    "re-evaluating this message"
                ) from exc
            superseded.append(prior_path)
        return superseded

    def _stamp_adopted_links(
        prior_path: Path, adopted_id: str, superseded_ids: List[str]
    ) -> None:
        """Make an adopted survivor a strictly resolvable successor.

        The strict resolver requires the successor file to carry its
        evaluation_id and to reference every predecessor it absorbed —
        a pre-identity adopted record satisfies neither, which would
        leave its healed predecessors dangling. The caller already holds
        this record's ``locked_audit`` for the whole transaction span.
        """
        record = load_yaml_strict(prior_path)
        changed = False
        if not record.get("evaluation_id"):
            record["evaluation_id"] = adopted_id
            changed = True
        existing = record.get("superseded_evaluation_ids")
        merged = list(existing) if isinstance(existing, list) else []
        for superseded_id in superseded_ids:
            if superseded_id not in merged:
                merged.append(superseded_id)
                changed = True
        if changed:
            record["superseded_evaluation_ids"] = merged
            atomic_replace_yaml(prior_path, record)

    with locked_audit(identity_anchor), contextlib.ExitStack() as record_locks:
        scan = find_prior_evaluations(audit_dir, receiver, message_id)
        candidate_paths = sorted({
            path
            for path, prior in scan
            if (prior.get("result") or {}).get("final_state") != "superseded"
        })
        # Deterministic-order lock acquisition over every record this
        # transaction may mutate, held across byte capture, mutation, and
        # any restore — per-record audit writers (human-outcome recording,
        # message_auth attachment) serialize with the transaction instead
        # of having a committed update erased by its rollback.
        for path in candidate_paths:
            record_locks.enter_context(locked_audit(path))
        # Authoritative view: re-read under the held locks (the unlocked
        # scan can be stale against a concurrent per-record writer). This
        # is also the strict preflight — fail the whole transaction while
        # nothing has changed.
        live: List[Tuple[Path, Dict[str, Any]]] = []
        preflight_failures: List[Tuple[Path, str]] = []
        for path in candidate_paths:
            try:
                strict = load_yaml_strict(path)
                strict_result = strict.get("result")
                if strict_result is not None and not isinstance(strict_result, dict):
                    raise ValueError("result must be a mapping")
            except FileNotFoundError:
                continue  # removed since the scan — nothing left to close
            except ValueError as exc:
                preflight_failures.append((path, str(exc)))
                continue
            if (strict.get("result") or {}).get("final_state") == "superseded":
                continue  # closed since the scan — already resolved
            live.append((path, strict))
        if preflight_failures:
            details = "; ".join(
                f"{path.name}: {reason}" for path, reason in preflight_failures
            )
            raise ValueError(
                "logical-identity transaction failed: live predecessor(s) "
                f"could not be superseded ({details}) — evidence preserved, "
                "nothing written; repair them manually before re-evaluating "
                "this message"
            )
        adoptable = [
            (path, prior)
            for path, prior in live
            if prior.get("message_sha256") == decision.get("message_sha256")
            and prior.get("policy_sha256") == decision.get("policy_sha256")
            and prior.get("decision") == decision.get("decision")
        ]
        if adoptable:
            prior_path, prior = max(adoptable, key=lambda item: item[0].name)
            adopted_id = _prior_evaluation_id(prior, receiver)
            others = [
                (path, other) for path, other in live if path != prior_path
            ]
            if others:
                try:
                    original = prior_path.read_bytes()
                    mutated.append((prior_path, original))
                    _stamp_adopted_links(
                        prior_path,
                        adopted_id,
                        [_prior_evaluation_id(o, receiver) for _p, o in others],
                    )
                except Exception as exc:
                    _restore_pre_call_state(None)
                    raise ValueError(
                        "logical-identity transaction failed: adopted "
                        f"evaluation {prior_path.name} could not be stamped "
                        f"as successor ({exc}) — pre-call state restored"
                    ) from exc
            superseded = _supersede_all_or_restore(
                [path for path, _o in others], adopted_id, None
            )
            return {
                "action": "adopted",
                "audit_path": prior_path,
                "evaluation_id": adopted_id,
                "superseded": superseded,
            }

        if live:
            # The newest predecessor keeps the single-valued back-pointer
            # (each writer stamped it against the then-newest live record);
            # the full list is what lets the strict resolver follow every
            # predecessor of a multi-prior self-heal back to this successor.
            ordered = sorted(live, key=lambda item: item[0].name)
            decision["supersedes_evaluation_id"] = _prior_evaluation_id(
                ordered[-1][1], receiver
            )
            decision["superseded_evaluation_ids"] = [
                _prior_evaluation_id(prior, receiver) for _path, prior in ordered
            ]
        audit_path = write_audit_record(
            audit_dir,
            decision,
            config=config,
            message=message,
            message_path=message_path,
            policy_path=policy_path,
            receiver=receiver,
            hold_lock=record_locks,
        )
        written = yaml.safe_load(audit_path.read_text(encoding="utf-8"))
        new_id = str(written.get("evaluation_id"))
        superseded = _supersede_all_or_restore(
            [path for path, _prior in live], new_id, audit_path
        )
        return {
            "action": "written",
            "audit_path": audit_path,
            "evaluation_id": new_id,
            "superseded": superseded,
        }


def prior_auto_accept_exists(
    message_id: str,
    receiver: str,
    audit_dir: Optional[Path],
    *,
    include_human_reviews: bool = False,
) -> bool:
    for _path, audit in find_prior_evaluations(audit_dir, receiver, message_id):
        if audit.get("decision") == "auto_accepted":
            return True
        # Opting in must not turn an already handled manual invocation into
        # a fresh start or supersede the human's decision on the same ID.
        if include_human_reviews and audit.get("message_type") in ("review_request", "review_addressed"):
            result = audit.get("result") or {}
            if (result.get("human_outcome") or {}).get("recorded") or result.get("completed_at_utc"):
                return True
    return False


def side_effect_notes_for_allowed_type(body: str) -> List[Dict[str, str]]:
    notes: List[Dict[str, str]] = []
    for label, pattern in SIDE_EFFECT_VERB_PATTERNS:
        if pattern.search(body):
            notes.append({
                "code": "side_effect_verb_demoted_for_profileless_type",
                "matched_pattern": label,
            })
    return notes


def obvious_no_profile_risk(body: str) -> bool:
    patterns = (
        SIDE_EFFECT_VERB_PATTERNS
        + NON_DEMOTABLE_SIDE_EFFECT_PATTERNS
        + PROFILELESS_ONLY_RISK_PATTERNS
    )
    return first_match(patterns, body) is not None


def normalize_continuation_scope(
    scope: Any,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Normalize one complete bounded grant, never discard restrictions.

    Legacy scopes (including the retired review sub-block) need fresh human
    approval. Ignoring unknown restrictions would broaden their authority.
    """
    required = {
        "allowed_types",
        "max_round",
        "expires_at_utc",
        "max_actual_minutes",
        "max_actual_files_touched",
    }
    if not isinstance(scope, dict) or set(scope) - (
        required | set(CONTINUATION_SIDE_EFFECT_FIELDS)
    ):
        return None, "continuation_grant_missing_scope"
    normalized: Dict[str, Any] = {}
    for key in ("max_actual_minutes", "max_actual_files_touched"):
        value = scope.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None, f"{key}_invalid"
        normalized[key] = value
    allowed = scope.get("allowed_types")
    max_round = scope.get("max_round")
    expires = scope.get("expires_at_utc")
    if (
        not isinstance(allowed, list)
        or not allowed
        or any(
            not isinstance(t, str) or t not in CONTINUATION_GRANTABLE_TYPES
            for t in allowed
        )
        or not isinstance(max_round, int)
        or isinstance(max_round, bool)
        or max_round < 1
        or not isinstance(expires, str)
    ):
        return None, "continuation_grant_missing_scope"
    try:
        _parse_utc_z(expires)
    except ValueError:
        return None, "continuation_grant_missing_scope"
    normalized.update(
        allowed_types=sorted(set(allowed)), max_round=max_round, expires_at_utc=expires
    )
    for key in CONTINUATION_SIDE_EFFECT_FIELDS:
        value = scope.get(key, False)
        if not isinstance(value, bool):
            return None, (
                f"{key}_invalid"
                if key in COVERABLE_CONTINUATION_FIELDS
                else "continuation_grant_missing_scope"
            )
        normalized[key] = value
    return normalized, None


def _audit_thread_matches(message: Dict[str, Any], audit: Dict[str, Any]) -> bool:
    sender = str(message.get("from") or "").strip()
    if not sender or str(audit.get("sender") or "").strip() != sender:
        return False
    conversation = str(message.get("conversation_id") or "").strip()
    parent = str(message.get("parent_message_id") or "").strip()
    return bool(
        (
            conversation
            and conversation == str(audit.get("conversation_id") or "").strip()
        )
        or (parent and audit.get("message_id") == parent)
    )


def _aware_utc(value: Optional[dt.datetime]) -> dt.datetime:
    now = value if value is not None else dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        return now.replace(tzinfo=dt.timezone.utc)
    return now.astimezone(dt.timezone.utc)


def _parse_utc_z(text: str) -> dt.datetime:
    parsed = dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != text:
        raise ValueError("UTC timestamp must use YYYY-MM-DDTHH:MM:SSZ")
    return parsed.replace(tzinfo=dt.timezone.utc)


def _audit_consumed_round(audit: Dict[str, Any], now: dt.datetime) -> bool:
    """Only authorized work with receiver-owned execution evidence counts."""
    result = audit.get("result")
    if not isinstance(result, dict) or result.get("final_state") == "superseded":
        return False
    continuation = audit.get("continuation_grant")
    if (
        isinstance(continuation, dict)
        and continuation.get("decision") == "context_only"
    ):
        return False
    outcome = result.get("human_outcome") or {}
    authorized = audit.get("decision") == "auto_accepted" or (
        isinstance(outcome, dict)
        and outcome.get("recorded") is True
        and outcome.get("decision") in {"approved", "modified"}
    )
    if not authorized or audit.get("message_type") not in CONTINUATION_GRANTABLE_TYPES:
        return False
    if audit.get("decision") != "auto_accepted":
        try:
            if _parse_utc_z(outcome.get("decided_at_utc")) > now:
                return False
        except (ValueError, TypeError):
            return False
    started = result.get("work_started_at_utc")
    if started is not None:
        try:
            return _parse_utc_z(started) <= now
        except (ValueError, TypeError):
            return False
    # Older canonical terminal receipts recorded measured work without a
    # start stamp. Merely approving or auto-admitting a pending request is
    # not proof that its invocation ran.
    completed = result.get("completed_at_utc")
    if completed is not None:
        try:
            if _parse_utc_z(completed) > now:
                return False
        except (ValueError, TypeError):
            return False
        if result.get("final_state") == "done":
            return True
    return any(
        isinstance(result.get(k), int)
        and not isinstance(result[k], bool)
        and result[k] >= 0
        for k in ("actual_minutes", "actual_files_touched")
    )


PRIVATE_REVIEW_EFFECTS = (*DEFAULT_REVIEW_SIDE_EFFECTS, "comments_on_github", "submits_github_review")
PRIVATE_REVIEW_LIMIT = 3


def _review_fields(message: Dict[str, Any]) -> Dict[str, Any]:
    """Read just the identity and limits the private policy needs, never a head."""
    try:
        body = yaml.load(message["body"], Loader=bounded(_StrictYamlLoader))
    except Exception:  # Invalid YAML scalars can also raise non-YAML errors.
        return {}
    return body if isinstance(body, dict) else {}


def _review_identity(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    repo, pr = body.get("repo"), body.get("pr")
    if not isinstance(repo, str) or not REPO_SLUG_RE.fullmatch(repo):
        return None
    if type(pr) is not int or pr < 1:
        return None
    return {"repo": repo.lower(), "pr": pr}


def _review_binding(message: Dict[str, Any], body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Preserve a PR number for holds even when the body cannot grant a start."""
    pair = _review_identity(body)
    related = str(message.get("related_pr") or "").strip()
    if pair and (not related or related == str(pair["pr"])):
        return pair
    # If the two numbers conflict, both need a human check. Neither is
    # enough to attribute work or permission to a particular repository.
    numbers = []
    for value in (related, str(body.get("pr") or "").strip()):
        if re.fullmatch(r"[0-9]{1,20}", value) and int(value) > 0 and int(value) not in numbers:
            numbers.append(int(value))
    if not numbers:
        return None
    binding = {"pr": numbers[0]}
    if len(numbers) > 1:
        binding["body_pr"] = numbers[1]
    return binding


def _review_history(
    audit_dir: Path, receiver: str, review: Dict[str, Any], now: dt.datetime
) -> Tuple[int, Optional[List[Dict[str, Any]]]]:
    """Count unique starts and reserve pending admissions across threads.

    The caller holds the receiver's review lock through publication. An
    approved request that has not started yet occupies a slot too. Otherwise
    concurrent messages with different IDs could all claim the last round.
    """
    counted = set()
    restrictions = []
    for path in sorted(audit_dir.glob("*.yaml")):
        if not path.is_file():
            raise ValueError(f"cannot read review history at {path}")
        prior = load_yaml_strict(path)
        if prior.get("message_type") not in ("review_request", "review_addressed"):
            continue
        if prior.get("scope_envelope_source") == "private_review" and not valid_private_review(prior):
            raise ValueError(f"incomplete private review history at {path}")
        binding = prior.get("review")
        if binding is None:
            # Pre-policy history has no authoritative PR binding. The reviewer
            # must reconcile existing PRs before enabling or using the rule.
            continue
        if not isinstance(binding, dict):
            raise ValueError(f"invalid review identity at {path}")
        pair = _review_identity(binding)
        partial = (set(binding) in ({"pr"}, {"pr", "body_pr"})
                   and all(type(n) is int and n > 0 for n in binding.values()))
        if not pair and not partial:
            raise ValueError(f"invalid review identity at {path}")
        matches = review["pr"] in binding.values() if partial else pair == review
        if prior.get("receiver") != receiver or not matches:
            continue
        result = prior.get("result")
        identity = prior.get("message_id")
        if (not isinstance(identity, str) or not identity or not isinstance(result, dict)
                or prior.get("decision") not in ("paused", "auto_accepted")
                or result.get("final_state") not in FINAL_STATES):
            raise ValueError(f"incomplete review history at {path}")
        outcome = result.get("human_outcome") or {}
        checkpoint = result.get("threshold_checkpoint") or {}
        state = result["final_state"]
        # A refusal belongs to the PR even after a replacement message or
        # policy revision. A new human decision can still admit one round.
        if (outcome.get("decision") == "declined"
                or (outcome.get("grant") or {}).get("decision") == "denied"
                or result.get("cancelled_by") == "human"
                or checkpoint.get("action") in ("reauthorization_declined", "paused_for_reauthorization")
                or state == "blocked"):
            return 0, None
        if state == "superseded":
            continue
        if state == "cancelled" and result.get("work_started_at_utc") is None:
            # A withdrawal before work carries zero actuals, not a start.
            continue
        approved = outcome.get("recorded") is True and outcome.get("decision") in (
            "approved", "modified"
        )
        if (state == "paused" and not approved
                and prior["message_type"] == "review_request"):
            return 0, None
        # An approval in another conversation cannot give this message
        # authority, but its narrower limits still constrain the opt-in.
        grant = outcome.get("grant") or {}
        if grant.get("decision") in ("approved", "modified"):
            scope, error = normalize_continuation_scope(grant.get("granted_scope"))
            if (partial or not approved or error or not scope
                    or now > _parse_utc_z(scope["expires_at_utc"])):
                return 0, None
            restrictions.append(scope)
        if partial:
            continue
        if prior["decision"] == "auto_accepted" or approved:
            # Include reserved starts, even before the work clock is set.
            if state in ("pending", "paused") or _audit_consumed_round(prior, now):
                counted.add(identity)
            elif state in ("done", "error", "cancelled"):
                raise ValueError(f"uncertain review start at {path}")
    return len(counted), restrictions


def _private_review_envelope(
    review: Dict[str, Any], priority: str, thresholds: Dict[str, Any]
) -> Dict[str, Any]:
    envelope = default_scope_envelope({"priority": priority})
    envelope["target_repo"] = review["repo"]
    for name in ("estimated_minutes", "expected_files_touched"):
        cap = min(envelope[name], thresholds["max_" + name])
        envelope[name] = min(cap, review.get("prior_limits", {}).get(name, cap))
    for effect in PRIVATE_REVIEW_EFFECTS:
        envelope[effect] = effect in review["side_effects"]
    external = envelope["comments_on_github"] or envelope["submits_github_review"]
    envelope.update(external_side_effects=external, sends_oacp_reply_only=not external)
    return envelope


def _private_review_reason(
    message: Dict[str, Any],
    body: Dict[str, Any],
    review: Optional[Dict[str, Any]],
    policy: Dict[str, Any],
    receiver: str,
    audit_dir: Optional[Path],
    now: dt.datetime,
    grant: Dict[str, Any],
) -> Optional[str]:
    """Check PR-wide limits independently of a narrower thread grant."""
    granted = grant["decision"] == "accepted"
    if (not review or not _review_identity(review)
            or message.get("to") != receiver or message.get("from") == receiver
            or not message.get("conversation_id")
            or str(message.get("related_pr")) != str(review["pr"])
            or review["repo"] not in {repo.lower() for repo in policy["private_repo_allowlist"]}
            or body.get("public_visibility", False) is not False
            or "task_profile" in body or ("continuation_grants" in body and not granted)
            or any(name in body for name in (*CONTINUATION_SIDE_EFFECT_FIELDS, *LEGACY_PROFILE_BOOL_FIELDS)
                   if name != "public_visibility")):
        return "private_review_ineligible"
    declared = body.get("round", 1)
    limit = body.get("max_rounds", PRIVATE_REVIEW_LIMIT)
    if (type(declared) is not int or declared < 1
            or type(limit) is not int or not 1 <= limit <= PRIVATE_REVIEW_LIMIT
            or any(type(body[key]) is not int or body[key] != value
                   for key, value in (("review_round", declared), ("max_review_rounds", limit))
                   if key in body)):
        return "private_review_ineligible"
    effects = body.get("side_effects", [])
    if (not isinstance(effects, list)
            or any(effect not in PRIVATE_REVIEW_EFFECTS for effect in effects)
            or len(effects) != len(set(effects))):
        return "private_review_ineligible"
    if audit_dir is None:
        return "private_review_unverified"
    consumed, restrictions = _review_history(audit_dir, receiver, review, now)
    if restrictions is None:
        return "private_review_held"
    requested = sorted(set(DEFAULT_REVIEW_SIDE_EFFECTS).union(effects))
    if restrictions:
        for scope in restrictions:
            if (message["type"] not in scope["allowed_types"]
                    or any(not scope[effect] for effect in requested)):
                return "private_review_held"
            limit = min(limit, scope["max_round"])
        # A thread grant governs checkpoints directly. If it exceeds an
        # earlier PR constraint, require a decision rather than widening it.
        limits = {}
        for name, key in (("estimated_minutes", "max_actual_minutes"),
                          ("expected_files_touched", "max_actual_files_touched")):
            limits[name] = min(scope[key] for scope in restrictions)
            if granted and grant["scope"][key] > limits[name]:
                return "private_review_held"
        review["prior_limits"] = limits
    effective = max(declared, 1 + consumed, grant.get("effective_round") or 1)
    review.update(
        round=declared, effective_round=effective, max_rounds=limit, side_effects=requested,
    )
    if effective > limit or (granted and effective > grant["scope"]["max_round"]):
        return "private_review_round_exceeded"
    return None


def valid_private_review(record: Dict[str, Any]) -> bool:
    """Validate the durable decision independently of today's receiver config."""
    review = record.get("review")
    policy_auth = record.get("policy_auth")
    envelope = record.get("scope_envelope")
    caps = record.get("thresholds")
    if (not isinstance(review, dict) or not _review_identity(review)
            or not isinstance(policy_auth, dict) or policy_auth.get("status") != "verified"
            or policy_auth.get("signer_agent") != record.get("receiver")
            or record.get("message_type") != "review_request"
            or record.get("scope_envelope_source") != "private_review"
            or not isinstance(caps, dict)
            or any(type(caps.get(k)) is not int or caps[k] < 0 for k in NUMERIC_THRESHOLD_KEYS)
            or not isinstance(envelope, dict)):
        return False
    if "prior_limits" in review:
        limits = review["prior_limits"]
        if (not isinstance(limits, dict) or set(limits) != {"estimated_minutes", "expected_files_touched"}
                or any(type(v) is not int or v < 0 for v in limits.values())):
            return False
    effects = review.get("side_effects")
    if (not isinstance(effects, list)
            or any(e not in PRIVATE_REVIEW_EFFECTS for e in effects)
            or not set(DEFAULT_REVIEW_SIDE_EFFECTS).issubset(effects)
            or len(effects) != len(set(effects))
            or any(type(review.get(k)) is not int for k in ("round", "effective_round", "max_rounds"))
            or not 1 <= review["round"] <= review["effective_round"] <= review["max_rounds"] <= PRIVATE_REVIEW_LIMIT):
        return False
    grant = record.get("continuation_grant")
    if (not isinstance(grant, dict) or grant.get("request_present") is not False
            or grant.get("decision") not in ("missing_approval", "ignored_disabled")
            or record.get("mode") != "auto_review" or not record.get("conversation_id")):
        return False
    expected = _private_review_envelope(review, envelope.get("risk_tier", ""), caps)
    return (envelope == expected
            and all(type(envelope[k]) is type(v) for k, v in expected.items()))


def _prior_thread_grant(
    message: Dict[str, Any],
    audit_dir: Optional[Path],
    receiver: str,
    now_utc: Optional[dt.datetime] = None,
) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """Approvals predate messages; denials revoke at evaluation, winning ties."""
    if audit_dir is None or not audit_dir.is_dir():
        return None, []
    approvals: List[Tuple[str, str, Dict[str, Any]]] = []
    denials: List[Tuple[str, str, Dict[str, Any]]] = []
    invoked: Dict[str, Dict[str, Any]] = {}
    created = _parse_utc_z(str(message.get("created_at_utc") or ""))
    now = _aware_utc(now_utc)
    for path in sorted(audit_dir.glob("*.yaml")):
        if not path.is_file():
            continue
        try:
            audit = load_yaml_strict(path)
        except (OSError, ValueError, yaml.YAMLError):
            continue
        if (
            not isinstance(audit, dict)
            or audit.get("schema_version") != AUTONOMY_AUDIT_SCHEMA_VERSION
            or audit.get("receiver") != receiver
            or audit.get("message_id") == message.get("id")
            or not _audit_thread_matches(message, audit)
        ):
            continue
        stamp = audit.get("created_at_utc")
        if stamp is not None:
            try:
                if _parse_utc_z(stamp) > now:
                    continue
            except (ValueError, TypeError):
                continue
        result = audit.get("result")
        if not isinstance(result, dict) or result.get("final_state") == "superseded":
            continue
        identity = audit.get("message_id")
        if isinstance(identity, str) and identity and _audit_consumed_round(audit, now):
            invoked[identity] = audit
        outcome = result.get("human_outcome")
        if not isinstance(outcome, dict) or outcome.get("recorded") is not True:
            continue
        grant = outcome.get("grant")
        if not isinstance(grant, dict) or grant.get("decision") not in {
            "approved",
            "modified",
            "denied",
        }:
            continue
        decided = outcome.get("decided_at_utc")
        try:
            decision_time = _parse_utc_z(decided)
        except (ValueError, TypeError):
            continue
        denied = grant["decision"] == "denied" or outcome.get("decision") not in {
            "approved",
            "modified",
        }
        if denied and decision_time <= now:
            denials.append((decided, path.name, audit))
        elif not denied and decision_time <= min(created, now):
            approvals.append((decided, path.name, audit))
    governing = max(approvals, default=None)
    denial = max(denials, default=None)
    revoked = denial is not None and (governing is None or denial[0] >= governing[0])
    selected = denial if revoked else governing
    if selected is None:
        return None, list(invoked.values())
    _, name, audit = selected
    source = {"source_audit": name, "source_message_id": audit.get("message_id")}
    if revoked:
        return {
            **source,
            "decision": "revoked",
            "scope": None,
            "reason_codes": ["continuation_grant_revoked"],
        }, list(invoked.values())
    scope, error = normalize_continuation_scope(
        audit["result"]["human_outcome"]["grant"].get("granted_scope")
    )
    return {
        **source,
        "decision": "invalid" if error else "accepted",
        "scope": scope,
        "reason_codes": [error or "continuation_grant_accepted"],
    }, list(invoked.values())


def _continuation_declaration(message: Dict[str, Any]) -> Dict[str, Any]:
    """Read only generic round/effect declarations, never PR/head metadata."""
    body = str(message.get("body") or "")
    errors = []
    try:
        parsed = yaml.load(body, Loader=bounded(_StrictYamlLoader, advisory=_ADVISORY))
    except Exception as exc:  # a bad date or tag raises more than YAMLError
        parsed = None
        # Profile fences are ordinary task prose; generic invocation
        # declarations live in the structured body, not inside that profile.
        prose = re.sub(r"(?ms)^```[^\n]*\n.*?^```[ \t]*$", "", body)
        if too_much(exc) or message.get("type") in REVIEW_LIFECYCLE_TYPES or re.search(
            r"(?m)^(?:[ \t]*(?:round|side_effects)|continuation_grants)[ \t]*:", prose
        ):
            errors.append("body")
    data = parsed if isinstance(parsed, dict) else {}
    round_value = data.get("round", 1)
    effects = data.get(
        "side_effects",
        list(DEFAULT_REVIEW_SIDE_EFFECTS)
        if message.get("type") in {"review_request", "review_addressed"}
        else [],
    )
    if (
        not isinstance(round_value, int)
        or isinstance(round_value, bool)
        or round_value < 1
    ):
        errors.append("round")
    if not isinstance(effects, list) or any(
        not isinstance(e, str) or e not in CONTINUATION_SIDE_EFFECT_FIELDS
        for e in effects
    ):
        errors.append("side_effects")
    return {
        "round": round_value,
        "side_effects": effects,
        "errors": errors,
        "continuation_grants": data.get("continuation_grants", {}),
    }


def evaluate_continuation_grant(
    message: Dict[str, Any],
    envelope: Optional[Dict[str, Any]],
    continuation_enabled: bool,
    audit_dir: Optional[Path] = None,
    receiver: str = "codex",
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """Resolve every granted invocation through the same bounded authority."""
    context = _continuation_declaration(message)
    grants = (envelope or {}).get("continuation_grants") or context[
        "continuation_grants"
    ]
    request = (
        grants.get("approved_thread_continuation") if isinstance(grants, dict) else None
    )
    request_present = isinstance(request, dict)
    requires_grant = message.get("type") in REVIEW_LIFECYCLE_TYPES
    # Generic declarations may add an effect only through the human grant;
    # absent/disabled recognition cannot erase malformed or uncovered intent.
    requires_grant = requires_grant or bool(context["errors"]) or any(
        (envelope or {}).get(effect) is not True for effect in context["side_effects"]
    )
    result: Dict[str, Any] = {
        "present": request_present,
        "request_present": request_present,
        "standing_grant_found": False,
        "enabled": continuation_enabled,
        "kind": "approved_thread_continuation",
        "decision": "not_present",
        "reason_codes": [],
        "requested_scope": None,
        "scope": None,
        "source_audit": None,
        "source_message_id": None,
        "effective_round": None,
        "exceeded_fields": [],
    }

    def reject(state: str, code: str) -> Dict[str, Any]:
        result.update(decision=state, reason_codes=[code])
        return result

    if message.get("type") not in CONTINUATION_GRANTABLE_TYPES:
        return reject("context_only", "continuation_grant_type_not_granted")
    if not continuation_enabled:
        if request_present or requires_grant:
            return reject("ignored_disabled", "continuation_grant_ignored_disabled")
        return result
    if not (message.get("parent_message_id") or message.get("conversation_id")):
        if request_present or requires_grant:
            return reject("invalid", "continuation_grant_missing_thread")
        return result
    if request_present:
        requested_scope, error = normalize_continuation_scope(request.get("scope"))
        if error:
            return reject("invalid", error)
        result["requested_scope"] = requested_scope
    prior, invoked = _prior_thread_grant(message, audit_dir, receiver, now_utc)
    if prior is None:
        if request_present or requires_grant:
            return reject("missing_approval", "continuation_grant_missing_approval")
        return result
    result.update(prior)
    result.update(present=True, standing_grant_found=True)
    if prior["decision"] != "accepted":
        return result
    scope = prior["scope"]
    if message.get("type") not in scope["allowed_types"]:
        result["exceeded_fields"] = ["allowed_types"]
        return reject(
            "context_only"
            if message.get("type") == "review_addressed"
            else "type_not_granted",
            "continuation_grant_type_not_granted",
        )
    if context["errors"]:
        result["exceeded_fields"] = [f"declared.{f}" for f in context["errors"]]
        return reject("scope_exceeded", "continuation_grant_scope_exceeded")
    exceeded = [e for e in context["side_effects"] if scope.get(e) is not True]
    if exceeded:
        result["exceeded_fields"] = exceeded
        return reject("scope_exceeded", "continuation_grant_scope_exceeded")
    result["effective_round"] = max(
        context["round"],
        1 + sum(a.get("message_type") in scope["allowed_types"] for a in invoked),
    )
    if result["effective_round"] > scope["max_round"]:
        return reject("round_exceeded", "continuation_grant_round_exceeded")
    expires = _parse_utc_z(scope["expires_at_utc"])
    if (
        _parse_utc_z(str(message.get("created_at_utc") or "")) > expires
        or _aware_utc(now_utc) > expires
    ):
        return reject("expired", "continuation_grant_expired")
    return result


def continuation_scope_envelope(
    message: Dict[str, Any], grant: Dict[str, Any]
) -> Dict[str, Any]:
    """Give a granted profileless invocation ordinary checkpoint bounds."""
    scope = grant["scope"]
    envelope = default_scope_envelope(message)
    envelope.update(
        estimated_minutes=scope["max_actual_minutes"],
        expected_files_touched=scope["max_actual_files_touched"],
    )
    requested = _continuation_declaration(message)["side_effects"]
    for effect in CONTINUATION_SIDE_EFFECT_FIELDS:
        envelope[effect] = effect in requested
    envelope["external_side_effects"] = any(
        envelope[e] for e in (*COVERABLE_CONTINUATION_FIELDS, "submits_github_review")
    )
    envelope["sends_oacp_reply_only"] = not envelope["external_side_effects"]
    return envelope


def continuation_scope_breaches(
    envelope: Dict[str, Any],
    grant_result: Dict[str, Any],
) -> List[str]:
    scope = grant_result.get("scope")
    if grant_result.get("decision") != "accepted" or not isinstance(scope, dict):
        return []

    breached: List[str] = []
    if envelope["estimated_minutes"] > scope["max_actual_minutes"]:
        breached.append("task_profile.estimated_minutes")
    if envelope["expected_files_touched"] > scope["max_actual_files_touched"]:
        breached.append("task_profile.expected_files_touched")

    declared_effects = [
        key for key in COVERABLE_CONTINUATION_FIELDS if envelope[key]
    ]
    if envelope["external_side_effects"] and not declared_effects:
        breached.append("task_profile.external_side_effects")
    for key in declared_effects:
        if scope.get(key) is not True:
            breached.append(f"task_profile.{key}")
    # On a granted thread the grant decides the reply, so a profile-declared
    # reply is bounded like every other declared effect — the read-back
    # validator compares the whole continuation vocabulary against the grant.
    if envelope.get("sends_oacp_reply") is True and scope.get("sends_oacp_reply") is not True:
        breached.append("task_profile.sends_oacp_reply")
    return breached


def _side_effect_reasons(
    envelope: Dict[str, Any],
    grant_result: Dict[str, Any],
    external_policy: str,
    private_repo_allowlist: Sequence[str],
) -> List[str]:
    reasons: List[str] = []
    grant_scope = grant_result.get("scope") if grant_result.get("decision") == "accepted" else None
    grant_covers_side_effect = isinstance(grant_scope, dict) and any(
        grant_scope.get(key) is True for key in COVERABLE_CONTINUATION_FIELDS
    )
    uncovered_fields = [
        key
        for key in COVERABLE_CONTINUATION_FIELDS
        if envelope[key]
        and not (isinstance(grant_scope, dict) and grant_scope.get(key) is True)
    ]

    if external_policy == "allow":
        return reasons
    if external_policy == "allow_pr_artifacts":
        is_private_pr_artifact = (
            envelope["external_side_effects"]
            and not envelope["public_visibility"]
            and envelope["target_repo"] in private_repo_allowlist
            and (
                envelope["creates_or_updates_pr"]
                or envelope["comments_on_github"]
                or envelope["files_issues"]
            )
        )
        # merges_pr never rides the artifact class: merge authority always
        # passes a human at least once (admission pause), unless a prior
        # human-approved continuation grant covers it explicitly.
        if "merges_pr" in uncovered_fields:
            reasons.append("merges_pr_pause")
        if not is_private_pr_artifact and (
            (envelope["external_side_effects"] and not grant_covers_side_effect)
            or uncovered_fields
        ):
            reasons.append("external_side_effects_not_pr_artifact")
        return reasons

    if envelope["external_side_effects"] and not grant_covers_side_effect:
        reasons.append("external_side_effects_pause")
    for key in uncovered_fields:
        reasons.append(f"{key}_pause")
    return reasons


def _profile_declaration_details(envelope: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Admission-time declaration errors with their cause.

    Each entry names the contradicted field, what it declared, and the
    declared fields it conflicts with — so a ``declaration_error`` pause
    records which axis failed and why, not just that one did.
    """
    details: List[Dict[str, Any]] = []
    artifact_fields = [
        f"task_profile.{key}" for key in COVERABLE_CONTINUATION_FIELDS if envelope[key]
    ]
    if artifact_fields and not envelope["external_side_effects"]:
        details.append({
            "field": "task_profile.external_side_effects",
            "declared": False,
            "conflicts_with": artifact_fields,
        })
    if envelope["sends_oacp_reply_only"] and artifact_fields:
        details.append({
            "field": "task_profile.sends_oacp_reply_only",
            "declared": True,
            "conflicts_with": artifact_fields,
        })
    if envelope["sends_oacp_reply_only"] and envelope.get("sends_oacp_reply") is False:
        details.append({
            "field": "task_profile.sends_oacp_reply",
            "declared": False,
            "conflicts_with": ["task_profile.sends_oacp_reply_only"],
        })
    return details


def _profile_declaration_errors(envelope: Dict[str, Any]) -> List[str]:
    return [entry["field"] for entry in _profile_declaration_details(envelope)]


def _threshold_reasons(
    envelope: Dict[str, Any],
    thresholds: Dict[str, Any],
) -> List[str]:
    reasons: List[str] = []
    if envelope["estimated_minutes"] > thresholds["max_estimated_minutes"]:
        reasons.append("estimated_minutes_exceeds_threshold")
    if envelope["expected_files_touched"] > thresholds["max_expected_files_touched"]:
        reasons.append("expected_files_touched_exceeds_threshold")
    return reasons


def _declared_risk_reasons(envelope: Dict[str, Any]) -> List[str]:
    return [code for key, code in DECLARED_RISK_REASONS if envelope[key]]


def not_evaluated_admission_ledger() -> Dict[str, Any]:
    """The ledger shape for a pause taken before a scope envelope exists.

    Nothing envelope-derived can be evaluated without an envelope, and the
    record says so explicitly: ``evaluated: false`` with every axis null
    is distinguishable from an evaluated ledger whose axes all passed.
    """
    ledger: Dict[str, Any] = {"evaluated": False}
    for axis in ADMISSION_AXES:
        ledger[axis] = None
    ledger["declaration_errors"] = None
    return ledger


def admission_ledger(
    envelope: Dict[str, Any],
    policy: Dict[str, Any],
    grant_result: Dict[str, Any],
) -> Dict[str, Any]:
    """Evaluate every envelope-derived admission axis, independent of order.

    Each axis lists the pinned reason codes that held (empty = passed).
    The ledger is pure evidence: the verdict still comes from the first
    failing axis in evaluation order, and ``reason_codes`` keep that
    pinned first-failure shape; everything else the ledger holds surfaces
    through ``co_occurring_reason_codes``.
    """
    thresholds = policy["thresholds"]
    grant_codes: List[str] = []
    if grant_result.get("decision") not in {"accepted", "not_present"}:
        grant_codes.extend(grant_result.get("reason_codes") or [])
    if continuation_scope_breaches(envelope, grant_result):
        grant_codes.append("continuation_grant_scope_exceeded")
    declaration_errors = _profile_declaration_details(envelope)
    return {
        "evaluated": True,
        "thresholds": _threshold_reasons(envelope, thresholds),
        "declared_risk": _declared_risk_reasons(envelope),
        "declaration": ["declaration_error"] if declaration_errors else [],
        "side_effects": _side_effect_reasons(
            envelope,
            grant_result,
            str(thresholds["external_side_effects"]),
            policy["private_repo_allowlist"],
        ),
        "continuation_grant": grant_codes,
        "declaration_errors": declaration_errors,
    }


def admission_ledger_codes(ledger: Dict[str, Any]) -> List[str]:
    """Every reason code an evaluated ledger holds, deduplicated, axis order."""
    codes: List[str] = []
    for axis in ADMISSION_AXES:
        for code in ledger.get(axis) or []:
            if code not in codes:
                codes.append(code)
    return codes


def _actual_side_effects(actuals: Dict[str, Any]) -> Dict[str, bool]:
    side_effects = actuals.get("side_effects_actual") or {}
    if not isinstance(side_effects, dict):
        raise ValueError("actuals.side_effects_actual must be a mapping")
    if set(side_effects) - set(CONTINUATION_SIDE_EFFECT_FIELDS):
        raise ValueError("actuals.side_effects_actual contains an unknown effect")
    normalized: Dict[str, bool] = {}
    for key in CONTINUATION_SIDE_EFFECT_FIELDS:
        if key not in COVERABLE_CONTINUATION_FIELDS and key not in side_effects:
            continue
        value = side_effects.get(key, False)
        if not isinstance(value, bool):
            raise ValueError(f"actuals.side_effects_actual.{key} must be boolean")
        normalized[key] = value
    return normalized


def envelope_covers_effect(envelope: Optional[Dict[str, Any]], key: str) -> bool:
    """Whether the effective scope envelope already authorizes one effect.

    A capability the envelope declares true is covered. So is
    ``sends_oacp_reply`` on an envelope declaring ``sends_oacp_reply_only``:
    the reply is the one outward action such a leg exists to perform, so
    realizing it is within the envelope — neither a breach nor a
    declaration error. The rule reads the declared restrictive flag only:
    an envelope that carries an explicit ``sends_oacp_reply`` boolean (a
    grant-derived envelope, where the grant decides the reply, or a profile
    that declared the reply itself) is governed
    by that flag, and no other profile shape implies the reply — a task
    whose brief merely requires a reply still records it through
    ``reply_message_id`` unless the receiver-side human covers the effect.
    """
    if not isinstance(envelope, dict):
        return False
    if envelope.get(key) is True:
        return True
    if key != "sends_oacp_reply" or key in envelope:
        return False
    return envelope.get("sends_oacp_reply_only") is True


def _actual_nonnegative_int(actuals: Dict[str, Any], key: str) -> int:
    value = actuals.get(key)
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"actuals.{key} must be a non-negative integer")
    return value


def _actual_utc_text(actuals: Dict[str, Any], key: str) -> Optional[str]:
    value = str(actuals.get(key) or "")
    if not value:
        return None
    try:
        dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(f"actuals.{key} must use YYYY-MM-DDTHH:MM:SSZ") from exc
    return value


def _breach_basis(actuals: Dict[str, Any]) -> Optional[str]:
    value = actuals.get("breach_basis")
    if value is None:
        return None
    if value not in BREACH_BASES:
        choices = " or ".join(BREACH_BASES)
        raise ValueError(f"actuals.breach_basis must be {choices}")
    return str(value)


def _breach_sub_basis(actuals: Dict[str, Any]) -> Optional[str]:
    value = actuals.get("breach_sub_basis")
    if value is None:
        return None
    if value not in BREACH_SUB_BASES:
        choices = " or ".join(BREACH_SUB_BASES)
        raise ValueError(f"actuals.breach_sub_basis must be {choices}")
    return str(value)


def _declared_intent_fields(actuals: Dict[str, Any]) -> List[str]:
    """Validated prospective-breach input.

    A declaration correction caught before anything materialized cannot be
    expressed through realized effects — marking a side effect true would
    assert an outward action that never happened. The receiver instead
    names the declared-profile fields the correction invalidated
    (``task_profile.<risk capability field>``); each drives the checkpoint
    breach directly while every realized effect stays false. The
    vocabulary is the monotone risky capability booleans only —
    ``sends_oacp_reply_only`` is reverse-polarity (restrictive), so a
    false-to-true flip on it cannot represent a risky correction and is
    refused.
    """
    value = actuals.get("declared_intent_fields")
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ValueError(
            "actuals.declared_intent_fields must be a list of "
            "task_profile field paths"
        )
    valid_keys = LEGACY_PROFILE_BOOL_FIELDS + CONTINUATION_SIDE_EFFECT_FIELDS
    fields: List[str] = []
    for item in value:
        prefix, _, key = item.partition(".")
        if prefix != "task_profile" or key not in valid_keys:
            raise ValueError(
                f"actuals.declared_intent_fields entry {item!r} is not a "
                "task_profile risk-capability field path"
            )
        if item not in fields:
            fields.append(item)
    return fields


def normalize_reauthorization_scope(
    scope: Any,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Normalize a re-authorization answer's granted scope.

    Unlike a continuation-grant scope, both numerics are optional: an
    answer may extend only one budget, only grant boundary actions, or
    carry no scope at all (a scope-less approval clears exactly the pause
    it answers). Present numerics must be non-negative ints; boundary
    actions use the coverable-field vocabulary.
    """
    if scope is None:
        return None, None
    if not isinstance(scope, dict):
        return None, "reauthorization scope must be a mapping"
    valid_keys = {"max_actual_minutes", "max_actual_files_touched"} | set(
        CONTINUATION_SIDE_EFFECT_FIELDS
    )
    unknown = sorted(set(scope) - valid_keys)
    if unknown:
        return None, f"reauthorization scope has unknown key(s): {', '.join(unknown)}"
    normalized: Dict[str, Any] = {}
    for key in ("max_actual_minutes", "max_actual_files_touched"):
        if key not in scope:
            continue
        value = scope[key]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return None, f"reauthorization scope {key} must be a non-negative integer"
        normalized[key] = value
    for key in CONTINUATION_SIDE_EFFECT_FIELDS:
        if key not in COVERABLE_CONTINUATION_FIELDS and key not in scope:
            continue
        value = scope.get(key, False)
        if not isinstance(value, bool):
            return None, f"reauthorization scope {key} must be boolean"
        normalized[key] = value
    return normalized, None


def _parse_reauthorization(
    actuals: Dict[str, Any],
) -> Optional[Dict[str, Dict[str, Any]]]:
    """Validated `actuals.reauthorization` input.

    The receiver presents the channel answers it has observed for the
    checkpoint being re-evaluated: `receiver_human` from its own audit
    record's recorded outcome, `sender_reply` from a signature-verified
    sender message threaded to the checkpoint notification, `gh_comment`
    from the related PR/issue. Verification of each channel's provenance
    (signatures, threading, recording) happens at the receiver before the
    answer may be presented here — this input is the arbitration surface,
    not the trust boundary.
    """
    raw = actuals.get("reauthorization")
    if raw is None:
        return None
    if not isinstance(raw, dict) or not raw:
        raise ValueError("actuals.reauthorization must be a non-empty mapping")
    unknown = sorted(set(raw) - set(REAUTH_CHANNEL_PRECEDENCE))
    if unknown:
        raise ValueError(
            "actuals.reauthorization has unknown channel(s): " + ", ".join(unknown)
        )
    parsed: Dict[str, Dict[str, Any]] = {}
    for channel in REAUTH_CHANNEL_PRECEDENCE:
        if channel not in raw:
            continue
        answer = raw[channel]
        if not isinstance(answer, dict):
            raise ValueError(f"actuals.reauthorization.{channel} must be a mapping")
        decision = answer.get("decision")
        if decision not in REAUTH_DECISIONS:
            choices = ", ".join(sorted(REAUTH_DECISIONS))
            raise ValueError(
                f"actuals.reauthorization.{channel}.decision must be one of: {choices}"
            )
        entry: Dict[str, Any] = {"decision": str(decision)}
        decided_at = str(answer.get("decided_at_utc") or "")
        if channel in REAUTH_GOVERNING_CHANNELS:
            if not decided_at:
                raise ValueError(
                    f"actuals.reauthorization.{channel}.decided_at_utc is required"
                )
        if decided_at:
            try:
                dt.datetime.strptime(decided_at, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError as exc:
                raise ValueError(
                    f"actuals.reauthorization.{channel}.decided_at_utc "
                    "must use YYYY-MM-DDTHH:MM:SSZ"
                ) from exc
        entry["decided_at_utc"] = decided_at or None
        if channel == "receiver_human":
            entry["actor"] = str(answer.get("actor") or "") or None
        if channel == "sender_reply":
            source = str(answer.get("source_message_id") or "")
            if not source:
                raise ValueError(
                    "actuals.reauthorization.sender_reply.source_message_id "
                    "is required"
                )
            entry["source_message_id"] = source
        if channel == "gh_comment":
            entry["author"] = str(answer.get("author") or "") or None
            if answer.get("scope") is not None:
                raise ValueError(
                    "actuals.reauthorization.gh_comment cannot carry scope — "
                    "GH comments are advisory, never authoritative"
                )
        scope, scope_error = normalize_reauthorization_scope(answer.get("scope"))
        if scope_error:
            raise ValueError(f"actuals.reauthorization.{channel}: {scope_error}")
        if decision == "modified" and scope is None:
            raise ValueError(
                f"actuals.reauthorization.{channel}: decision modified "
                "requires an explicit scope"
            )
        entry["scope"] = scope
        parsed[channel] = entry
    return parsed


def _reauth_numeric_budget(
    channel: str,
    scope: Optional[Dict[str, Any]],
    scope_key: str,
    policy: Optional[Dict[str, Any]],
    threshold_key: str,
) -> Optional[int]:
    """Effective numeric budget an answer's scope grants on one channel.

    The receiver-side human is unbounded. Sender authority is bounded by
    the receiver's own admission policy — a sender re-authorization can
    never authorize more than the receiver's thresholds would have
    auto-accepted at admission (the party whose under-declaration caused
    the breach cannot self-serve unlimited scope). Without a resolvable
    policy the sender channel extends nothing (fail closed).
    """
    granted = scope.get(scope_key) if isinstance(scope, dict) else None
    if channel == "receiver_human":
        return granted if isinstance(granted, int) else None
    if channel != "sender_reply" or not isinstance(granted, int):
        return None
    if not isinstance(policy, dict):
        return None
    cap = policy.get("thresholds", {}).get(threshold_key)
    if not isinstance(cap, int):
        return None
    return min(granted, cap)


def _sender_may_grant_field(
    key: str,
    policy: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
) -> bool:
    """Whether the sender channel may grant one boundary action.

    The bound is the receiver's own admission predicate, reused verbatim:
    the grant is honored only when an envelope declaring this capability
    would itself auto-accept under the receiver's external-side-effect
    policy (for `allow_pr_artifacts`: a private target on the receiver's
    allowlist carrying an artifact-class anchor — a standalone
    `commits_changes` or an unlisted/public target stays paused).
    `merges_pr` is categorically excluded on top of that, whatever the
    policy: merge authority always passes the receiver-side human. So is
    every key outside the coverable boundary-action vocabulary — the
    legacy risk fields (destructive ops, auth/config/secrets, dependency,
    public visibility) are receiver-side authority only, and the
    side-effect admission predicate below never evaluates them.
    """
    if key not in COVERABLE_CONTINUATION_FIELDS:
        return False
    if key in SENDER_UNGRANTABLE_REAUTH_FIELDS:
        return False
    if not isinstance(policy, dict) or not isinstance(envelope, dict):
        return False
    external_policy = str(policy.get("thresholds", {}).get("external_side_effects"))
    allowlist = policy.get("private_repo_allowlist") or []
    hypothetical = dict(envelope)
    hypothetical[key] = True
    hypothetical["external_side_effects"] = True
    return not _side_effect_reasons(
        hypothetical,
        {"present": False},
        external_policy,
        allowlist,
    )


def _reauth_boolean_grants(
    channel: str,
    scope: Optional[Dict[str, Any]],
    policy: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
) -> FrozenSet[str]:
    """Boundary actions an answer's scope grants on one channel."""
    if not isinstance(scope, dict):
        return frozenset()
    granted = {key for key in CONTINUATION_SIDE_EFFECT_FIELDS if scope.get(key) is True}
    if channel == "receiver_human":
        return frozenset(granted)
    if channel != "sender_reply":
        return frozenset()
    return frozenset(
        key for key in granted if _sender_may_grant_field(key, policy, envelope)
    )


def _reauth_effective_scope(
    channel: str,
    scope: Optional[Dict[str, Any]],
    policy: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """The policy-capped scope an answer actually grants.

    This — never the raw request — is the durable value later checkpoints
    and envelope recompiles consume: sender numerics are capped at the
    receiver's thresholds and sender booleans filtered to the admission
    predicate, while the receiver-side human's scope passes through
    unchanged. Returns None for a scope-less answer (nothing durable).
    """
    if scope is None:
        return None
    effective: Dict[str, Any] = {}
    for scope_key, threshold_key in (
        ("max_actual_minutes", "max_estimated_minutes"),
        ("max_actual_files_touched", "max_expected_files_touched"),
    ):
        if scope_key not in scope:
            continue
        budget = _reauth_numeric_budget(
            channel, scope, scope_key, policy, threshold_key
        )
        if budget is not None:
            effective[scope_key] = budget
    grants = _reauth_boolean_grants(channel, scope, policy, envelope)
    for key in CONTINUATION_SIDE_EFFECT_FIELDS:
        if key in COVERABLE_CONTINUATION_FIELDS or key in scope:
            effective[key] = key in grants
    return effective


def _default_reauthorization_block() -> Dict[str, Any]:
    return {
        "presented": False,
        "channel": None,
        "decision": None,
        "decided_at_utc": None,
        "actor": None,
        "source_message_id": None,
        "requested_scope": None,
        "scope": None,
        "disposition": None,
        "cleared_paused_at_utc": None,
        "advisory": [],
    }


def _is_recorded_standing_answer(
    channel: str,
    answer: Dict[str, Any],
    effective_scope: Optional[Dict[str, Any]],
    standing: Optional[Dict[str, Any]],
) -> bool:
    """Whether a re-presented answer is the record's own standing answer.

    A durable scope outlives the pause it first cleared, so the receiver
    re-presents that answer against a later pause the scope covers. It is
    honored only as recorded: same channel, decision and decision time,
    same deciding party, and the same effective scope the record already
    carries on a ``resumed`` arbitration. Anything else that predates the
    pause is not a standing answer.
    """
    if not isinstance(standing, dict) or standing.get("disposition") != "resumed":
        return False
    if standing.get("channel") != channel:
        return False
    if standing.get("decision") != answer["decision"]:
        return False
    if standing.get("decided_at_utc") != answer["decided_at_utc"]:
        return False
    if channel == "receiver_human" and standing.get("actor") != answer.get("actor"):
        return False
    if channel == "sender_reply" and standing.get("source_message_id") != answer.get(
        "source_message_id"
    ):
        return False
    recorded_scope = standing.get("scope")
    if not isinstance(recorded_scope, dict) or not recorded_scope:
        return False
    return effective_scope == recorded_scope


def _arbitrate_reauthorization(
    reauth_input: Dict[str, Dict[str, Any]],
    block: Dict[str, Any],
    breached_fields: List[str],
    actual_minutes: int,
    actual_files: int,
    paused_at: str,
    policy: Optional[Dict[str, Any]],
    envelope: Optional[Dict[str, Any]],
    standing: Optional[Dict[str, Any]] = None,
    answer_floor_utc: Optional[str] = None,
    work_started_utc: Optional[str] = None,
) -> None:
    """Arbitrate channel answers against the current pause, in place.

    Precedence: receiver_human > sender_reply > gh_comment, by rank and
    never by arrival order. The governing answer is the highest-ranked
    authoritative-capable channel bearing one; every lower-ranked answer
    is recorded as advisory. Coverage per breached field: boundary-action
    grants (scope booleans) are durable for the task; numeric budgets clear
    a pause only up to the granted scope. A fresh scope-less answer clears
    exactly the current pause — numeric and boundary fields alike, within
    the answering channel's grant bounds — without creating anything
    durable. A spent answer presented against a newer breach it does not
    cover is stale (the pinned grant-reuse rejection).

    A clear never predates the pause it names. A fresh answer clears the
    pause at its decision time. A standing answer the record already
    carries (``standing``) covered the pause before it fired, so it clears
    the pause at the pause's own stamp; so does a prospective answer — a
    scoped budget or grant decided before the pause it answers and newer
    than every answer the record carries (``_prospective_answer``): the
    human granted the room before the breach was realized, nothing waited,
    and the zero-length pause excludes nothing from the work clock. A
    scope-less answer decided before the pause covers nothing (it
    authorizes exactly the extent recorded at a pause that had not yet
    fired) and leaves the pause current as ``stale``; a covering scoped
    answer older than an answer the record already carries is history
    re-presented and is refused at write time — the shape that once stored
    a clear earlier than its pause and subtracted a negative interval from
    the work clock.
    """
    governing = next(
        (c for c in REAUTH_GOVERNING_CHANNELS if c in reauth_input), None
    )
    for channel in REAUTH_CHANNEL_PRECEDENCE:
        if channel not in reauth_input or channel == governing:
            continue
        reason = "never_authoritative"
        if channel in REAUTH_GOVERNING_CHANNELS:
            reason = "overridden_by_receiver_human"
        block["advisory"].append({
            "channel": channel,
            "decision": reauth_input[channel]["decision"],
            "reason": reason,
        })
    if governing is None:
        block["disposition"] = "advisory_only"
        return

    answer = reauth_input[governing]
    scope = answer.get("scope")
    block["channel"] = governing
    block["decision"] = answer["decision"]
    block["decided_at_utc"] = answer["decided_at_utc"]
    block["actor"] = answer.get("actor")
    block["source_message_id"] = answer.get("source_message_id")
    # The requested scope is provenance; the effective (policy-capped)
    # scope is the durable value later checkpoints consume. They diverge
    # exactly when a sender asked past the receiver's own policy.
    block["requested_scope"] = scope
    block["scope"] = _reauth_effective_scope(governing, scope, policy, envelope)

    if answer["decision"] == "declined":
        block["disposition"] = "declined"
        return

    decided = dt.datetime.strptime(answer["decided_at_utc"], "%Y-%m-%dT%H:%M:%SZ")
    paused = dt.datetime.strptime(paused_at, "%Y-%m-%dT%H:%M:%SZ")
    fresh = decided >= paused
    scope_less = scope is None
    boolean_grants = _reauth_boolean_grants(governing, scope, policy, envelope)
    files_cap = (
        policy.get("thresholds", {}).get("max_expected_files_touched")
        if isinstance(policy, dict)
        else None
    )
    minutes_cap = (
        policy.get("thresholds", {}).get("max_estimated_minutes")
        if isinstance(policy, dict)
        else None
    )

    def numeric_covered(actual: int, scope_key: str, threshold_key: str) -> bool:
        budget = _reauth_numeric_budget(
            governing, scope, scope_key, policy, threshold_key
        )
        if budget is not None:
            return actual <= budget
        if not (scope_less and fresh):
            return False
        # A fresh scope-less approval clears exactly the extent recorded at
        # the pause it answers — unbounded for the receiver-side human,
        # within the receiver's admission caps for the sender.
        if governing == "receiver_human":
            return True
        cap = minutes_cap if threshold_key == "max_estimated_minutes" else files_cap
        return isinstance(cap, int) and actual <= cap

    def boundary_covered(key: str) -> bool:
        if key in boolean_grants:
            return True
        # A fresh scope-less approval also clears the boundary fields of
        # the pause it answers, within the channel's grant bounds; nothing
        # durable is recorded (scope stays None).
        if not (scope_less and fresh):
            return False
        if governing == "receiver_human":
            return True
        return _sender_may_grant_field(key, policy, envelope)

    uncovered: List[str] = []
    for field in breached_fields:
        if field == "actual_minutes":
            covered = numeric_covered(
                actual_minutes, "max_actual_minutes", "max_estimated_minutes"
            )
        elif field == "actual_files_touched":
            covered = numeric_covered(
                actual_files, "max_actual_files_touched", "max_expected_files_touched"
            )
        else:
            covered = boundary_covered(field.rpartition(".")[2])
        if not covered:
            uncovered.append(field)

    if uncovered:
        block["disposition"] = "insufficient" if fresh else "stale"
        return
    if fresh:
        cleared_at = answer["decided_at_utc"]
    elif _is_recorded_standing_answer(governing, answer, block["scope"], standing):
        cleared_at = paused_at
    elif _prospective_answer(
        answer, scope_less, standing, answer_floor_utc, work_started_utc
    ):
        cleared_at = paused_at
    else:
        raise ValueError(
            f"re-authorization on {governing} decided at "
            f"{answer['decided_at_utc']} precedes the pause it answers "
            f"(paused_at_utc {paused_at}) and is not the standing answer this "
            "record already carries, nor a prospective scoped answer newer than "
            "every answer it carries — a clear cannot predate its pause; record "
            "a fresh answer (oacp autonomy outcome, or a --checkpoint answer "
            "decided at or after the pause), or present the scoped budget the "
            "human granted since the last answer"
        )
    block["disposition"] = "resumed"
    block["cleared_paused_at_utc"] = cleared_at


def _prospective_answer(
    answer: Dict[str, Any],
    scope_less: bool,
    standing: Optional[Dict[str, Any]],
    answer_floor_utc: Optional[str] = None,
    work_started_utc: Optional[str] = None,
) -> bool:
    """Whether an answer decided before the pause it answers is prospective.

    A scoped answer is forward-looking by definition — a numeric budget or a
    boundary-action grant stands for the remainder of the task — so one the
    human decided before the breach was realized covers the pause the way a
    standing answer would. It must be strictly newer than every answer the
    record already carries (the standing answer, and ``answer_floor_utc``:
    the latest decision among the stored checkpoint answer, the retired
    pauses and the human outcome) and no earlier than work start: an older
    one is spent history re-presented, not a new grant. A scope-less answer
    is never prospective (it authorizes exactly the extent recorded at the
    pause it answers).
    """
    if scope_less:
        return False
    decided_at = _parse_clock(answer.get("decided_at_utc"))
    if decided_at is None:
        return False
    floors = [_parse_clock(answer_floor_utc)]
    if isinstance(standing, dict) and standing.get("disposition") == "resumed":
        floors.append(_parse_clock(standing.get("decided_at_utc")))
    if any(floor is not None and decided_at <= floor for floor in floors):
        return False
    started_at = _parse_clock(work_started_utc)
    return started_at is None or decided_at >= started_at


def _parse_clock(value: Any) -> Optional[dt.datetime]:
    if not isinstance(value, str):
        return None
    try:
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None


def evaluate_threshold_checkpoint(
    envelope: Optional[Dict[str, Any]],
    grant_result: Dict[str, Any],
    actuals: Optional[Dict[str, Any]],
    policy: Optional[Dict[str, Any]] = None,
    standing: Optional[Dict[str, Any]] = None,
    answer_floor_utc: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate one §E checkpoint against the envelope and grant.

    ``standing`` is the record's recorded governing answer (the
    ``threshold_checkpoint.reauthorization`` block that cleared its current
    pause), which a receiver may re-present against a later pause its
    durable scope covers. A scoped answer decided before the pause it
    answers is prospective and clears the pause at the pause's own stamp
    when it is newer than the standing answer and than ``answer_floor_utc``
    (the latest decision the record carries in any form) and no earlier
    than the actuals' ``work_started_at_utc``; any other answer decided
    before the pause is refused rather than recorded as a clear.
    """
    checkpoint: Dict[str, Any] = {
        "evaluated": False,
        "actual_minutes": None,
        "actual_files_touched": None,
        "side_effects_actual": {},
        "breached": False,
        "breached_fields": [],
        "declaration_errors": [],
        "breach_basis": None,
        "breach_sub_basis": None,
        "paused_at_utc": None,
        "action": "not_evaluated",
        "predicted_risk_materialized": False,
        "completed_at_utc": None,
        "reauthorization": _default_reauthorization_block(),
    }
    if not actuals or not envelope:
        return checkpoint

    actual_minutes = _actual_nonnegative_int(actuals, "actual_minutes")
    actual_files = _actual_nonnegative_int(actuals, "actual_files_touched")
    side_effects = _actual_side_effects(actuals)
    grant_scope = grant_result.get("scope") if grant_result.get("decision") == "accepted" else None

    max_minutes = envelope["estimated_minutes"]
    max_files = envelope["expected_files_touched"]
    if isinstance(grant_scope, dict):
        max_minutes = grant_scope["max_actual_minutes"]
        max_files = grant_scope["max_actual_files_touched"]

    intent_fields = _declared_intent_fields(actuals)

    breached_fields: List[str] = []
    declaration_errors: List[str] = []
    if actual_minutes > max_minutes:
        breached_fields.append("actual_minutes")
    if actual_files > max_files:
        breached_fields.append("actual_files_touched")
    for key, actual in side_effects.items():
        if not actual:
            continue
        if envelope_covers_effect(envelope, key):
            continue
        if isinstance(grant_scope, dict) and grant_scope.get(key) is True:
            continue
        field = f"side_effects_actual.{key}"
        breached_fields.append(field)
        declaration_errors.append(field)
    if intent_fields:
        # The prospective shape is all-or-nothing: a checkpoint labeled
        # declared_intent must not silently contain realized breach
        # sources, and a "correction" for a capability the envelope
        # already declares corrects nothing. Mixed inputs are rejected
        # before an ambiguous audit record can be written — record the
        # realized breach on its own, then re-evaluate the correction.
        if breached_fields:
            raise ValueError(
                "actuals.declared_intent_fields cannot combine with "
                f"realized breach sources ({', '.join(breached_fields)})"
            )
        realized_true = sorted(
            key for key, value in side_effects.items() if value
        )
        if realized_true:
            raise ValueError(
                "actuals.declared_intent_fields requires all-false "
                f"side_effects_actual (true: {', '.join(realized_true)})"
            )
        for field in intent_fields:
            key = field.partition(".")[2]
            already_authorized = envelope_covers_effect(envelope, key) or (
                isinstance(grant_scope, dict) and grant_scope.get(key) is True
            )
            if already_authorized:
                raise ValueError(
                    f"actuals.declared_intent_fields entry {field!r} is "
                    "already declared true in the envelope or covered by "
                    "an accepted continuation grant — nothing to correct "
                    "prospectively"
                )
        # Prospective corrections breach on the declared field itself —
        # the realized effects stay all-false (nothing materialized).
        for field in intent_fields:
            breached_fields.append(field)
            declaration_errors.append(field)

    breached = bool(breached_fields)

    action = "within_declared_envelope"
    if breached:
        action = "paused_for_reauthorization"
    elif isinstance(grant_scope, dict):
        action = "continued_with_grant"

    # The pause moment and the breach basis are only meaningful on a breach.
    # `paused_at_utc` is what human-decision latency measures from: the
    # receiver passes the moment the checkpoint actually fired (e.g. the
    # sender-notification timestamp) and the evaluator stamps "now" only as
    # the fallback. `breach_basis` follows the breach source: realized work
    # by default, `declared_intent` exactly when declared_intent_fields
    # drive the breach — a mismatched explicit basis is rejected rather
    # than recorded (the two shapes must stay distinguishable).
    explicit_basis = _breach_basis(actuals)
    if intent_fields and explicit_basis == "realized":
        raise ValueError(
            "actuals.breach_basis realized is inconsistent with "
            "declared_intent_fields"
        )
    if not intent_fields and explicit_basis == "declared_intent":
        raise ValueError(
            "actuals.breach_basis declared_intent requires "
            "declared_intent_fields"
        )
    paused_at = None
    basis = None
    if breached:
        paused_at = _actual_utc_text(actuals, "paused_at_utc") or utc_now_iso()
        basis = "declared_intent" if intent_fields else "realized"

    # A sub-basis refines a realized time-axis breach only: `waiting_on_peer`
    # says the clock overran while the receiver waited on a peer reply, not
    # while working. It is rejected anywhere it cannot mean that — on an
    # unbreached checkpoint, a prospective (declared_intent) breach, or a
    # breach that does not include the time axis — so the ledger can trust
    # the split instead of recording a stray label.
    sub_basis = _breach_sub_basis(actuals)
    if sub_basis is not None:
        if not breached:
            raise ValueError(
                "actuals.breach_sub_basis requires a breached checkpoint"
            )
        if basis != "realized":
            raise ValueError(
                "actuals.breach_sub_basis requires breach_basis realized"
            )
        if "actual_minutes" not in breached_fields:
            raise ValueError(
                f"actuals.breach_sub_basis {sub_basis} requires a time-axis "
                "breach (actual_minutes in breached_fields)"
            )

    # Re-authorization arbitration: channel answers presented by the
    # receiver are arbitrated against THIS pause. A resumed disposition is
    # the only one that clears the breach; everything else leaves the
    # checkpoint paused with the answers recorded.
    reauth_input = _parse_reauthorization(actuals)
    reauth_block = _default_reauthorization_block()
    reauth_block["presented"] = reauth_input is not None
    if reauth_input is None:
        if breached:
            reauth_block["disposition"] = "unanswered"
    elif not breached:
        reauth_block["disposition"] = "not_required"
    else:
        _arbitrate_reauthorization(
            reauth_input,
            reauth_block,
            breached_fields,
            actual_minutes,
            actual_files,
            paused_at,
            policy,
            envelope,
            standing=standing,
            answer_floor_utc=answer_floor_utc,
            work_started_utc=(actuals or {}).get("work_started_at_utc"),
        )
        if reauth_block["disposition"] == "resumed":
            action = "resumed_after_reauthorization"
        elif reauth_block["disposition"] == "declined":
            action = "reauthorization_declined"

    # A declared_intent breach is by definition caught BEFORE the risk
    # materialized — its materialization metric is pinned false and an
    # explicit true is rejected as self-contradictory. Realized breaches
    # keep the breach-derived default.
    predicted = actuals.get("predicted_risk_materialized")
    if intent_fields:
        if predicted is True:
            raise ValueError(
                "actuals.predicted_risk_materialized cannot be true on a "
                "declared_intent checkpoint — the correction was caught "
                "before the risk materialized"
            )
        predicted_value = False
    else:
        predicted_value = predicted if isinstance(predicted, bool) else breached

    checkpoint.update({
        "evaluated": True,
        "actual_minutes": actual_minutes,
        "actual_files_touched": actual_files,
        "side_effects_actual": side_effects,
        "breached": breached,
        "breached_fields": breached_fields,
        "declaration_errors": declaration_errors,
        "breach_basis": basis,
        "breach_sub_basis": sub_basis,
        "paused_at_utc": paused_at,
        "action": action,
        "predicted_risk_materialized": predicted_value,
        "completed_at_utc": _actual_utc_text(actuals, "completed_at_utc"),
        "reauthorization": reauth_block,
    })
    return checkpoint


def _base_result(
    final_state: str,
    completion_kind: str,
    checkpoint: Dict[str, Any],
) -> Dict[str, Any]:
    if final_state not in FINAL_STATES:
        raise ValueError(f"invalid final_state: {final_state}")
    if completion_kind not in PINNED_COMPLETION_KINDS:
        raise ValueError(f"unpinned completion_kind: {completion_kind}")
    return {
        "final_state": final_state,
        "completion_kind": completion_kind,
        "actual_minutes": checkpoint.get("actual_minutes"),
        "actual_files_touched": checkpoint.get("actual_files_touched"),
        "work_started_at_utc": None,
        "predicted_risk_materialized": bool(
            checkpoint.get("predicted_risk_materialized", False)
        ),
        # A live admission carries no completion stamp: `completed_at_utc` is
        # the finalizer's terminal write, never copied from checkpoint actuals
        # at birth (a stamped record reads as closed).
        "completed_at_utc": (
            None if final_state == "pending" else checkpoint.get("completed_at_utc")
        ),
        # Runtime adapters (envelope hooks) upgrade this to "hooks" after a
        # successful `oacp envelope compile`; "none" means pickup-gate-only
        # enforcement. Degradation must never be silent.
        "envelope_enforcement": "none",
        "threshold_checkpoint": checkpoint,
        "human_outcome": {
            "recorded": False,
            "actor": None,
            "decision": None,
            "decided_at_utc": None,
            "decision_latency_seconds": None,
            "pause_reason_codes": [],
            "grant": {
                "decision": "not_recorded",
                "request_present": False,
                "request_error": None,
                "requested_scope": None,
                "granted_scope": None,
            },
        },
    }


def evaluate_autonomy(
    message: Dict[str, Any],
    config: Dict[str, Any],
    actuals: Optional[Dict[str, Any]] = None,
    message_path: Optional[Path] = None,
    audit_dir: Optional[Path] = None,
    receiver: str = "codex",
    now_utc: Optional[dt.datetime] = None,
    policy_auth: Optional[Dict[str, Any]] = None,
    message_raw: Optional[bytes] = None,
    verified_review_intake: bool = False,
) -> Dict[str, Any]:
    """Evaluate a message/config pair and return a canonical decision dict.

    ``policy_auth`` is the policy-file authorization block produced by
    `policy_signing.verify_policy_data` on the receiver config snapshot.
    When supplied it is recorded into the decision, and an ``invalid``
    status fails closed before any gate consumes the (untrusted) config —
    the record then carries ``policy_auth_invalid``, distinguishable from
    both a missing policy and a merely malformed one. ``message_raw`` is
    the verified message snapshot; when supplied, the recorded
    ``message_sha256`` names those exact bytes.
    """
    msg_hash = message_sha256(message, message_path, message_raw)
    policy_hash = canonical_policy_sha256(config)
    body = str(message.get("body") or "")
    msg_type = str(message.get("type") or "")
    expected_declared, expected_codes, logged_notes = (
        _expected_pause_declaration(body)
    )
    review: Optional[Dict[str, Any]] = None
    profile_snapshot: Optional[Dict[str, Any]] = None
    envelope_source: Optional[str] = None
    # Resolved below; pre-bound so early pauses (malformed config) can
    # evaluate checkpoints with sender authority failing closed.
    policy: Optional[Dict[str, Any]] = None
    # The structured admission ledger. Stays `evaluated: false` on every
    # pause taken before a scope envelope exists — there is nothing to
    # evaluate against, and the record says so instead of reading as
    # "all passed".
    admission_axes: Dict[str, Any] = not_evaluated_admission_ledger()

    def finish(decision: Dict[str, Any]) -> Dict[str, Any]:
        reason_codes = list(decision.get("reason_codes") or [])
        co_occurring = list(decision.get("co_occurring_reason_codes") or [])
        unknown_codes = sorted(
            (set(reason_codes) | set(co_occurring)) - PINNED_REASON_CODES
        )
        if unknown_codes:
            raise ValueError(f"unpinned autonomy reason code(s): {', '.join(unknown_codes)}")
        decision["message_sha256"] = msg_hash
        decision["policy_sha256"] = policy_hash
        decision["schema_version"] = AUTONOMY_AUDIT_SCHEMA_VERSION
        decision["spec_version"] = SPEC_VERSION
        decision["evaluator"] = evaluator_provenance()
        if policy_auth is not None:
            # The authorized-policy identity: together with policy_sha256
            # this commits the record to WHO authorized the policy, not just
            # which bytes ran.
            decision["policy_auth"] = {
                key: policy_auth.get(key)
                for key in ("status", "signer_agent", "signer_kid", "reason")
            }
        decision["receiver"] = receiver
        for key, field in (
            ("sender", "from"),
            ("message_id", "id"),
            ("message_type", "type"),
            ("conversation_id", "conversation_id"),
            ("parent_message_id", "parent_message_id"),
        ):
            # An invalid message may hold a date or a list here. Records name
            # messages by text.
            value = message.get(field)
            decision[key] = value if value is None else str(value)
        if review is not None:
            decision["review"] = review
        decision.setdefault("task_profile", profile_snapshot)
        # Every envelope names where it came from; a null envelope (only
        # ever legitimate on a pause taken before construction) names
        # nothing.
        decision["scope_envelope_source"] = (
            envelope_source if decision.get("scope_envelope") is not None else None
        )
        decision.setdefault(
            "breached",
            reason_codes if decision.get("decision") == "paused" else [],
        )
        decision.setdefault("co_occurring_reason_codes", [])
        decision["admission_axes"] = admission_axes
        if decision.get("decision") == "paused":
            # Only the reasons that drove this pause are fired. Ledger,
            # co-occurring, and lexical evidence never add classification
            # inputs or alter admission/approval authority.
            decision.update(_classify_pause(reason_codes, expected_declared, expected_codes))
        decision["matched_patterns"] = _collect_lexical_provenance(
            body,
            profile_snapshot,
            decision.get("scope_envelope"),
            policy,
            msg_type,
        )
        return decision

    def paused(
        mode: str,
        reason_codes: List[str],
        completion_kind: str = "admission_paused",
        *,
        envelope: Optional[Dict[str, Any]] = None,
        grant_result: Optional[Dict[str, Any]] = None,
        matched_pattern: Optional[str] = None,
        validation_errors: Optional[List[str]] = None,
        checkpoint: Optional[Dict[str, Any]] = None,
        breached: Optional[List[str]] = None,
        co_occurring: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        grant = grant_result or {"present": False, "enabled": False}
        resolved_checkpoint = checkpoint or evaluate_threshold_checkpoint(
            envelope,
            grant,
            actuals,
            policy=policy,
        )
        decision: Dict[str, Any] = {
            "decision": "paused",
            "mode": mode,
            "reason_codes": reason_codes,
            "scope_envelope": envelope,
            "logged_notes": logged_notes,
            "continuation_grant": grant,
            "result": _base_result("paused", completion_kind, resolved_checkpoint),
        }
        if matched_pattern is not None:
            decision["matched_pattern"] = matched_pattern
        if validation_errors is not None:
            decision["message_validation_errors"] = validation_errors
        if breached is not None:
            decision["breached"] = breached
        if co_occurring:
            # Reasons that also held but did not drive the verdict: an
            # early-out must not make "not evaluated" indistinguishable
            # from "passed" in the record (threshold analytics read these).
            decision["co_occurring_reason_codes"] = sorted(
                set(co_occurring) - set(reason_codes)
            )
        return finish(decision)

    if policy_auth is not None and policy_auth.get("status") == "invalid":
        # Tampered policy fails closed before anything reads it — including
        # its own autonomy block and verify mode.
        return paused("always_pause", ["policy_auth_invalid"], "config_malformed")

    try:
        mode, policy = receiver_policy(config)
    except AutonomyConfigError:
        return paused("always_pause", ["config_malformed"], "config_malformed")

    # Keep the PR binding on manual review receipts too. A later opt-in
    # must not erase a human refusal, or reset reviews in a different thread.
    if msg_type in ("review_request", "review_addressed"):
        review_body = _review_fields(message)
        review = _review_binding(message, review_body)
    if mode == "always_pause":
        return paused(mode, ["mode_always_pause"])

    message_errors = validate_message_dict(message)
    if message_errors:
        return paused(
            mode,
            ["message_invalid"],
            validation_errors=message_errors,
        )

    if message_expired(message, now_utc):
        return paused(mode, ["message_expired"])

    if prior_auto_accept_exists(
        str(message.get("id") or ""), receiver, audit_dir,
        include_human_reviews=policy["allow_private_reviews"]
        and msg_type in ("review_request", "review_addressed"),
    ):
        return paused(mode, ["message_replayed"])

    if msg_type in REVIEW_LIFECYCLE_TYPES:
        # Lifecycle bodies quote arbitrary diffs. Their invocation authority
        # is resolved generically; task lexical/risk gates remain below.
        grant_result = evaluate_continuation_grant(
            message,
            None,
            bool(policy["continuation_grants_enabled"]),
            audit_dir=audit_dir,
            receiver=receiver,
            now_utc=now_utc,
        )
        # A failed or narrower thread grant never falls back to policy.
        # The opt-in covers requests only, not context or reviewer outputs.
        use_policy = (
            msg_type == "review_request" and policy["allow_private_reviews"]
            and grant_result["decision"] in ("missing_approval", "ignored_disabled")
            and not grant_result.get("request_present")
        )
        # A PR-wide refusal or spent slot also wins over an earlier
        # thread grant. Without the opt-in, generic grants are unchanged.
        check_grant = policy["allow_private_reviews"] and grant_result["decision"] == "accepted"
        if use_policy or check_grant:
            if (not verified_review_intake or not policy_auth
                    or policy_auth.get("status") != "verified" or message_raw is None):
                return paused(mode, ["private_review_unverified"], grant_result=grant_result)
            reason = _private_review_reason(
                message, review_body, review, policy, receiver, audit_dir, _aware_utc(now_utc),
                grant_result,
            )
            if reason:
                return paused(mode, [reason], grant_result=grant_result)
        if use_policy:
            assert review is not None
            envelope = _private_review_envelope(review, message["priority"], policy["thresholds"])
            envelope_source = "private_review"
        elif grant_result["decision"] == "accepted":
            envelope = continuation_scope_envelope(message, grant_result)
            envelope_source = "continuation_grant"
        else:
            return paused(mode, grant_result["reason_codes"], grant_result=grant_result)
        checkpoint = evaluate_threshold_checkpoint(
            envelope, grant_result, actuals, policy=policy
        )
        if (
            checkpoint["breached"]
            and checkpoint["action"] != "resumed_after_reauthorization"
        ):
            return paused(
                mode,
                ["threshold_checkpoint_breached"],
                "checkpoint_paused",
                envelope=envelope,
                grant_result=grant_result,
                checkpoint=checkpoint,
            )
        return finish(
            {
                "decision": "auto_accepted",
                "mode": mode,
                "reason_codes": [
                    "message_valid",
                    "message_not_expired",
                    "message_hash_recorded",
                    "private_review_accepted" if use_policy else "continuation_grant_accepted",
                    "workspace_check_required",
                ],
                "scope_envelope": envelope,
                "logged_notes": logged_notes,
                "continuation_grant": grant_result,
                "result": _base_result("pending", "auto_accepted", checkpoint),
            }
        )

    allow_without_profile = msg_type in policy["allow_without_task_profile"]

    profile, profile_error = extract_task_profile(body)
    profile_snapshot = profile
    if profile_error:
        return paused(mode, [profile_error])

    if profile is None and not allow_without_profile:
        reason = "risk_obvious_no_profile" if obvious_no_profile_risk(body) else "task_profile_missing"
        return paused(mode, [reason])

    envelope: Optional[Dict[str, Any]] = None
    profile_required_reason = "task_profile_present"
    if profile is None:
        # Admission-only exemption: the exempt type skips the authoring
        # requirement, never the bound — the receiver constructs the
        # documented default envelope instead of running unbounded.
        profile_required_reason = "task_profile_not_required"
        logged_notes.extend(side_effect_notes_for_allowed_type(body))
        envelope = default_scope_envelope(message)
        envelope_source = SCOPE_ENVELOPE_SOURCE_DEFAULT
    else:
        try:
            envelope = normalize_scope_envelope(profile)
        except TaskProfileError:
            return paused(mode, ["task_profile_unparsable"])
        envelope_source = SCOPE_ENVELOPE_SOURCE_PROFILE

    gate3_body = _gate3_body(body, logged_notes)

    grant_result: Dict[str, Any] = {"present": False, "enabled": False}
    if envelope is not None and envelope_source == SCOPE_ENVELOPE_SOURCE_PROFILE:
        # Continuation grants are a sender-declared surface; a default
        # envelope declares nothing, so grant interplay is reachable on
        # exempt types only through a voluntary profile (the supported
        # override path). Resolved ahead of Gate 3 because the ledger's
        # side-effect axis is grant-aware.
        grant_result = evaluate_continuation_grant(
            message,
            envelope,
            bool(policy["continuation_grants_enabled"]),
            audit_dir=audit_dir,
            receiver=receiver,
            now_utc=now_utc,
        )

    # Every envelope-derived admission axis is evaluated here, before any
    # Gate-3 early-out, and recorded as the admission ledger: a pause taken
    # for one reason (most often a lexical hard stop) must not leave another
    # axis unrecorded — record silence means "passed", never "not
    # evaluated". The ledger never changes the verdict: `reason_codes` keep
    # their pinned first-failure shape, and every other axis that held
    # lands in `co_occurring_reason_codes`.
    masked_admission_reasons: List[str] = []
    if envelope is not None:
        admission_axes = admission_ledger(envelope, policy, grant_result)
        masked_admission_reasons = admission_ledger_codes(admission_axes)

    # The one carve-out from the always-hard content-sensitivity class: a
    # complete profile declaring reply-only work with every other
    # side-effect flag false. For that shape the category records — every
    # matching term, as an advisory carrying the term — and never pauses.
    # Recorded here, ahead of every Gate-3 early return, so the advisory
    # survives whichever hard stop or axis governs the verdict; the
    # hard-stop branch below stays in place for every other shape.
    content_reply_only = _reply_only_profile_shape(profile, envelope)
    if content_reply_only:
        for label, pattern in CONTENT_SENSITIVITY_PATTERNS:
            if pattern.search(body):
                _record_lexical_note(
                    logged_notes, "lexical_advisory_reply_only", label
                )

    matched = first_match(DESTRUCTIVE_PATTERNS, body)
    if matched:
        return paused(
            mode,
            ["hard_stop_destructive_command"],
            envelope=envelope,
            grant_result=grant_result,
            matched_pattern=matched,
            co_occurring=masked_admission_reasons,
        )

    external_policy = str(policy["thresholds"]["external_side_effects"])
    if profile is not None:
        demote_side_effect = (
            _profile_is_complete(profile)
            and envelope is not None
            and not envelope["external_side_effects"]
        ) or (
            external_policy == "allow"
            and envelope is not None
            and envelope["external_side_effects"]
        )
        # An explicitly declared merge must reach the granular policy path
        # (merges_pr_pause on first admission; a human-approved continuation
        # grant covering merges_pr can admit the follow-up) — otherwise the
        # documented one-human-pass flow is unreachable whenever the task
        # uses the literal word "merge". Undeclared merge wording stays a
        # lexical hard stop.
        demote_labels: FrozenSet[str] = frozenset()
        if (
            _profile_is_complete(profile)
            and envelope is not None
            and envelope["merges_pr"]
        ):
            demote_labels = frozenset({"merge"})
        matched = _first_effective_match(
            SIDE_EFFECT_VERB_PATTERNS,
            gate3_body,
            logged_notes,
            demote_declared=demote_side_effect,
            demote_labels=demote_labels,
        )
        if matched:
            return paused(
                mode,
                ["hard_stop_external_side_effect"],
                envelope=envelope,
                grant_result=grant_result,
                matched_pattern=matched,
                co_occurring=masked_admission_reasons,
            )

    git_push_or_deploy_policy = str(policy["thresholds"]["git_push_or_deploy"])
    matched = None
    if git_push_or_deploy_policy == "pause":
        matched = _first_contextual_non_demotable_match(
            NON_DEMOTABLE_SIDE_EFFECT_PATTERNS,
            body,
            logged_notes,
            contextual_labels=frozenset({"install dependency"}),
            declared_labels=_declared_capability_labels(profile, envelope),
        )
    if matched:
        return paused(
            mode,
            ["hard_stop_external_side_effect"],
            envelope=envelope,
            grant_result=grant_result,
            matched_pattern=matched,
            co_occurring=masked_admission_reasons,
        )

    matched = _first_sensitive_match(gate3_body, logged_notes, profile, envelope)
    if matched:
        return paused(
            mode,
            ["hard_stop_sensitive_scope"],
            envelope=envelope,
            grant_result=grant_result,
            matched_pattern=matched,
            co_occurring=masked_admission_reasons,
        )

    matched = first_match(CONTENT_SENSITIVITY_PATTERNS, body)
    if matched and not content_reply_only:
        # Fence and negation never demote this class; only the declared
        # reply-only shape (recorded above) does.
        return paused(
            mode,
            ["hard_stop_content_sensitivity"],
            envelope=envelope,
            grant_result=grant_result,
            matched_pattern=matched,
            co_occurring=masked_admission_reasons,
        )

    matched = _first_contextual_non_demotable_match(
        NON_DEMOTABLE_SENSITIVE_PATTERNS,
        body,
        logged_notes,
        contextual_labels=frozenset({"public repo"}),
    )
    if matched:
        return paused(
            mode,
            ["hard_stop_sensitive_scope"],
            envelope=envelope,
            grant_result=grant_result,
            matched_pattern=matched,
            co_occurring=masked_admission_reasons,
        )

    matched = _first_effective_match(
        AMBIGUOUS_SCOPE_PATTERNS,
        gate3_body,
        logged_notes,
    )
    if matched:
        return paused(
            mode,
            ["file_scope_ambiguous"],
            envelope=envelope,
            grant_result=grant_result,
            matched_pattern=matched,
            co_occurring=masked_admission_reasons,
        )

    if envelope is not None:
        # Gate-2 admission verdict, read off the ledger in the pinned
        # evaluation order — the first failing axis names `reason_codes`;
        # every other axis that held is already in the ledger and lands in
        # `co_occurring_reason_codes`.
        if admission_axes["declaration"]:
            return paused(
                mode,
                ["declaration_error"],
                envelope=envelope,
                grant_result=grant_result,
                breached=[
                    entry["field"] for entry in admission_axes["declaration_errors"]
                ],
                co_occurring=masked_admission_reasons,
            )

        if "continuation_grant_scope_exceeded" in admission_axes["continuation_grant"]:
            return paused(
                mode,
                ["continuation_grant_scope_exceeded"],
                envelope=envelope,
                grant_result=grant_result,
                breached=continuation_scope_breaches(envelope, grant_result),
                co_occurring=masked_admission_reasons,
            )

        if admission_axes["declared_risk"]:
            # Declared-risk-flag pauses are admission pauses, not lexical
            # hard stops: the cause is already named by the per-knob reason
            # codes.
            return paused(
                mode,
                list(admission_axes["declared_risk"]),
                envelope=envelope,
                grant_result=grant_result,
                co_occurring=masked_admission_reasons,
            )

        reasons = [
            *admission_axes["continuation_grant"],
            *admission_axes["thresholds"],
            *admission_axes["side_effects"],
        ]
        if reasons:
            return paused(
                mode,
                reasons,
                envelope=envelope,
                grant_result=grant_result,
                co_occurring=masked_admission_reasons,
            )

    checkpoint = evaluate_threshold_checkpoint(
        envelope, grant_result, actuals, policy=policy
    )
    reauth_disposition = checkpoint["reauthorization"].get("disposition")
    if (
        checkpoint["evaluated"]
        and checkpoint["breached"]
        and reauth_disposition != "resumed"
    ):
        has_declaration_error = bool(checkpoint["declaration_errors"])
        reason = "declaration_error" if has_declaration_error else "threshold_checkpoint_breached"
        reasons = [reason]
        if reauth_disposition == "stale":
            # The pinned grant-reuse rejection: the only governing answer
            # on file was decided against an earlier pause and does not
            # cover this one.
            reasons.append("checkpoint_reauthorization_stale")
        return paused(
            mode,
            reasons,
            "checkpoint_paused",
            envelope=envelope,
            grant_result=grant_result,
            checkpoint=checkpoint,
            breached=list(checkpoint["breached_fields"]),
        )

    reason_codes = [
        "message_valid",
        "message_not_expired",
        "message_hash_recorded",
        profile_required_reason,
        "task_type_allowed",
        "hard_stops_clear",
        "workspace_check_required",
    ]
    if envelope is not None:
        reason_codes.insert(5, "risk_threshold_passed")
    if any(
        note.get("code", "").startswith("lexical_advisory")
        or note.get("code") == "guardrails_section_skipped"
        or note.get("code") == "side_effect_verb_demoted_for_profileless_type"
        for note in logged_notes
    ):
        reason_codes.insert(-1, "lexical_advisory")
    if grant_result.get("decision") == "accepted":
        reason_codes.append("continuation_grant_accepted")
    if reauth_disposition == "resumed":
        reason_codes.append("checkpoint_reauthorized")

    return finish({
        "decision": "auto_accepted",
        "mode": mode,
        "reason_codes": reason_codes,
        "scope_envelope": envelope,
        "logged_notes": logged_notes,
        "continuation_grant": grant_result,
        "result": _base_result("pending", "auto_accepted", checkpoint),
    })


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Exit codes: 0 decision evaluated (including fail-closed pauses) ·
    2 usage/IO error · 3 intake rejected under ``verify_mode: enforce``
    (message quarantined, nothing evaluated)."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--message", required=True, type=Path)
    parser.add_argument("--actuals", type=Path)
    parser.add_argument("--audit-dir", type=Path)
    parser.add_argument("--receiver", default="codex")
    parser.add_argument(
        "--oacp-dir",
        default=None,
        help="Override OACP home directory (keystore + policy trust anchor)",
    )
    args = parser.parse_args(argv)

    if args.audit_dir is not None:
        from _oacp_constants import audit_directory_warning

        warning = audit_directory_warning(args.audit_dir)
        if warning:
            print(f"WARNING: {warning}", file=sys.stderr)

    try:
        # Single-read snapshot discipline: every security-sensitive input
        # (config, message) is read exactly once into a bounded snapshot;
        # verification and evaluation both consume THAT snapshot. Nothing
        # after this point re-reads a path — a file swapped on disk after
        # its verification cannot reach the decision logic.
        import policy_signing
        from _oacp_env import resolve_oacp_home
        from message_verify import (
            intake_verify,
            read_message_bounded,
            verify_mode_from_config,
        )

        home = (
            resolve_oacp_home(args.oacp_dir)
            if args.oacp_dir
            else resolve_oacp_home()
        )
        # Policy authorization runs before ANYTHING parses the config: a
        # tampered config must not get to choose its own verify mode.
        config_context = policy_signing.derive_policy_context(
            args.config,
            home,
            receiver=args.receiver,
            kind=policy_signing.POLICY_KIND_RECEIVER_CONFIG,
        )
        config_raw = policy_signing.read_policy_bounded(args.config)
        policy_auth = policy_signing.verify_policy_data(
            config_raw, home, receiver=args.receiver, context=config_context
        )
        config = _parse_yaml_mapping(config_raw, args.config)
        # The auth trailer is authorization metadata, not policy content —
        # policy_sha256 must name the same bytes signed and unsigned.
        config.pop("auth", None)

        intake: Dict[str, Any] = {}
        message_raw = read_message_bounded(args.message)
        if policy_auth["status"] != policy_signing.POLICY_STATUS_INVALID:
            # Verified intake runs under the (now authorized) config
            # snapshot. A rejected message is quarantined, never evaluated.
            intake = intake_verify(
                args.message,
                args.config,
                receiver=args.receiver,
                oacp_dir=args.oacp_dir,
                message_raw=message_raw,
                verify_mode=verify_mode_from_config(config),
            )
            if intake["annotation"]:
                print(intake["annotation"], file=sys.stderr)
            if intake["action"] == "reject":
                print(
                    json.dumps(
                        {
                            "decision": "intake_rejected",
                            "verify_mode": intake["mode"],
                            "receiver": args.receiver,
                            "message_path": str(args.message),
                            "message_auth": intake["message_auth"],
                            "quarantine_copy": intake["quarantine_copy"],
                        },
                        indent=2,
                    )
                )
                return 3

        message = _parse_yaml_mapping(message_raw, args.message)
        actuals = load_yaml_file(args.actuals) if args.actuals else None
        # Serialize the PR-wide count and its reservation. The existing
        # identity transaction alone protects only one message ID.
        review_lock = contextlib.nullcontext()
        verified_review = False
        if args.audit_dir is not None and message.get("type") in ("review_request", "review_addressed"):
            args.audit_dir.mkdir(parents=True, exist_ok=True)
            review_lock = locked_audit(args.audit_dir / ".review_admissions")
            canonical = args.config.resolve().parent / "audit" / "autonomy_decisions"
            autonomy = config.get("autonomy")
            if isinstance(autonomy, dict) and autonomy.get("allow_private_reviews") is True:
                # Only parse the authenticated snapshots. Ambiguous mappings
                # cannot supply either the opt-in or the target.
                for raw in (config_raw, message_raw):
                    yaml.load(raw, Loader=bounded(_StrictYamlLoader))
            verified_review = (
                intake.get("mode") == "enforce"
                and (intake.get("message_auth") or {}).get("status") == "verified"
                and args.audit_dir.resolve() == canonical
            )
        with review_lock:
            decision = evaluate_autonomy(
                message,
                config,
                actuals,
                message_path=args.message,
                audit_dir=args.audit_dir,
                receiver=args.receiver,
                policy_auth=policy_auth,
                message_raw=message_raw,
                verified_review_intake=verified_review,
            )
            if args.audit_dir is not None and decision.get("reason_codes") != [
                "message_replayed"
            ]:
                # Re-evaluations supersede rather than duplicate: an identical
                # evaluation (same bytes, same policy, same verdict) adopts the
                # existing record, and a changed one closes every live
                # predecessor as superseded so exactly one evaluation per
                # logical message stays live. The whole sequence is one
                # logical-identity transaction inside persist_evaluation.
                outcome = persist_evaluation(
                    args.audit_dir,
                    decision,
                    config=config,
                    message=message,
                    message_path=args.message,
                    policy_path=args.config,
                    receiver=args.receiver,
                )
                decision["evaluation_id"] = outcome["evaluation_id"]
                if outcome["action"] == "adopted":
                    decision["adopted_audit_record"] = str(outcome["audit_path"])
                    print(
                        f"NOTE: adopted existing evaluation "
                        f"{outcome['evaluation_id']}; no duplicate record written",
                        file=sys.stderr,
                    )
                if outcome["superseded"]:
                    print(
                        f"NOTE: superseded {len(outcome['superseded'])} prior "
                        "evaluation(s) for this message",
                        file=sys.stderr,
                    )
            elif args.audit_dir is not None:
                print("NOTE: replay detected; audit record not written", file=sys.stderr)
        print(json.dumps(_json_ready(decision), indent=2))
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
