# Review Loop Protocol

## Purpose

Defines an inbox-based automated review loop for multi-agent code review. This protocol replaces manual review coordination with a structured message exchange that drives author-reviewer interaction through findings, fixes, and quality gate verification.

Use the [inbox and outbox](inbox_outbox.md) for all review results. In
0.5.5, both `review_feedback` and `review_lgtm` carry the full findings in
the message body, including deferred items. This copy governs if another
copy differs. A packet path is optional. GitHub copies require permission
and a private repository. Never silently shorten a finding. If complete
evidence exceeds the message limit, pause for a lossless delivery method.
For an older path-only message, verify the referenced packet against the
round and head or ask for the missing evidence.

The examples use realistic message formats with synthetic names and data.

## Relationship to Inbox/Outbox

The review loop adds four message types to the inbox protocol:

| Type | Direction | Purpose |
|------|-----------|---------|
| `review_request` | Author -> Reviewer | Request code review of a PR |
| `review_feedback` | Reviewer -> Author | Return review findings |
| `review_addressed` | Author -> Reviewer | Report that feedback was addressed |
| `review_lgtm` | Reviewer -> Author | Approve — quality gate passed |

All messages use standard inbox format (see `docs/protocol/inbox_outbox.md`) with type-specific body content described below.

When non-blocking findings are deferred, reviewers should record them in `review_lgtm.body.nits` (structured list). Agents may additionally mirror those items using `follow_up` messages and/or completion-notification `follow_ups:` shorthand for backward compatibility.

## Message Flow (Stateless Reviewer Rounds)

```
Author                                    Reviewer (invocation A)
  |                                              |
  |--- review_request --------------------------->|   (PR#, branch, summary, budgets)
  |                                              |
  |<-- review_feedback OR review_lgtm -----------|   (one terminal response)
  |                                              |
  |              reviewer invocation A exits      |
  |
  |--- review_addressed ------------------------->|   (commit SHA, addressed summary)
  |
  |--- review_request (round N+1) -------------->|   (explicit re-invocation)
  |
  |<-- review_feedback OR review_lgtm -----------|   (invocation B terminal response)
```

A single reviewer invocation handles one round and then exits. If a round returns `review_feedback`, the author addresses findings and explicitly re-invokes the reviewer with a new `review_request` for round N+1.

Coalesce `review_addressed` with the matching next `review_request` before
admission; the request owns the invocation. If the addressed message already
has a never-admitted `missing_approval` pause, close its audit through the
[message-supersession finalizer](autonomy.md#closing-a-sender-superseded-never-admitted-review)
after verifying that both messages concern the same repository, PR and next
invocation. This applies to archived requests from completed loops as well;
it does not admit a review or infer closure from age alone.

## Message Schemas

### `review_request`

Sent by the author to initiate (or re-initiate) a review invocation.

```yaml
id: "msg-20260213T1000Z-claude-001"
from: "claude"
to: "codex"
type: "review_request"
priority: "P1"
created_at_utc: "2026-02-13T10:00:00Z"
related_pr: "86"
conversation_id: "conv-20260213-author-86"
subject: "Review: review loop protocol (#86)"
body: |
  pr: 86
  repo: acme/widgets
  branch: claude/review-loop-protocol
  round: 1
  max_rounds: 3
  declared_head: 4f6c2a9d8e1b3c5a7f0d2e4b6a8c1e3f5a7b9d0c
  diff_summary: |
    Adds review loop protocol spec, reviewer workflow,
    reviewer runbook, 4 new message types in validate_message.py,
    tests, and CHANGELOG/inbox_outbox.md updates.
  handoff_ref: ""
  side_effects:
    - comments_on_github
  max_turns_reviewer: 8
  max_runtime_s_reviewer: 600
```

**Body fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `pr` | Yes | Pull request number |
| `branch` | Yes | Branch name under review |
| `diff_summary` | Yes | Brief summary of the changes |
| `repo` | No* | Repository slug (`owner/repo`). *Required for private review admission and granted rounds; the review workflow validates it against the approved thread's repository and PR before work |
| `round` | No* | 1-based review round of this request (default `1`). *Declare explicitly on granted follow-up rounds; the receiver floors it against its own audit trail |
| `max_rounds` | No | Round cap the author declares for this review: `3` by default for new requests, with lower limits honored (see Round Limits). A request past the cap carries `human_direction` |
| `declared_head` | No | Full commit SHA the author believes is the PR head. Advisory only — the reviewer never trusts it (see Exact-Head Validation) |
| `side_effects` | No* | GitHub actions the round needs beyond the defaults (`writes_findings_packet`, `sends_oacp_reply`), from `comments_on_github` and `submits_github_review`. *Required whenever the round expects any GitHub action: omission declares the defaults only, and the reviewer withholds every undeclared action (reported in `withheld_side_effects`) — on a repository whose ruleset requires a submitted review, an undeclared `submits_github_review` costs a round |
| `human_direction` | No* | Who sanctioned a round past `max_rounds`, when, and its scope. *Required on such a round (see Escalation) |
| `supersedes_message_id` | No | `id` of an earlier `review_request` this one replaces (see Superseding a request) |
| `supersede_reason` | No* | Why the earlier request is replaced. *Required with `supersedes_message_id` |
| `handoff_ref` | No | Reference to a handoff packet if this review follows a handoff |
| `max_turns_reviewer` | No | Hard turn budget for reviewer invocation (default `8`) |
| `max_runtime_s_reviewer` | No | Hard runtime budget in seconds for reviewer invocation (default `600`) |

### `review_feedback`

Sent by the reviewer after examining the PR.

```yaml
id: "msg-20260213T1030Z-codex-001"
from: "codex"
to: "claude"
type: "review_feedback"
priority: "P1"
created_at_utc: "2026-02-13T10:30:00Z"
related_pr: "86"
subject: "Review feedback: round 1 (#86)"
body: |
  findings:
    - id: F-001
      severity: P1
      blocking: true
      status: open
      area: review
      file: scripts/review.py
      line: 42
      repro: Run the reviewer with an empty diff.
      expected: Return a clear no-change result.
      evidence: Selecting the first path raises IndexError.
      recommendation: Check for empty input before indexing and test that case.
    - id: F-002
      severity: P1
      blocking: true
      status: open
      area: review
      file: scripts/review.py
      line: 53
      repro: Omit the round limit and return three blocking verdicts.
      expected: Escalate after round three.
      evidence: The default of five schedules a fourth review.
      recommendation: Default to three and test escalation.
  validated_head: 4f6c2a9d8e1b3c5a7f0d2e4b6a8c1e3f5a7b9d0c
  round: 1
  blocking_count: 2
  withheld_side_effects: []
  telemetry:
    model: gpt-5
    turns: 6
    input_tokens: 210000
    output_tokens: 9000
    wall_time_s: 142
    est_cost_usd: 0.18
```

**Body fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `findings` | Yes | All findings with location, observed behavior, reproduction, expected behavior and a concrete remedy. Use `[]` if none. |
| `findings_packet` | No | Supplemental packet path relative to the project workspace |
| `validated_head` | Yes | Full SHA of the live PR head the findings bind to — the exact-head resolution, never the request's `declared_head` (see Exact-Head Validation) |
| `round` | Yes | Current review round number (1-based) |
| `blocking_count` | Yes | Number of blocking findings in this round |
| `withheld_side_effects` | No | Declared or granted effects the reviewer did not perform this round (`[]` when it performed every declared effect); see Continuation Grants |
| `escalation` | No | Escalation marker (for example `max_rounds_exceeded` or `reviewer_budget_exceeded`) |
| `telemetry` | No | Optional telemetry map with `model`, `turns`, `input_tokens`, `output_tokens`, `wall_time_s`, `est_cost_usd` |

The findings use the fields in `templates/findings_packet.template.yaml`.

Finding `id` values (`F-NNN`) are per round. A packet may give each finding a
stable `fingerprint` — a hash of the file plus the rule class or normalized
title, in the shape of SARIF `partialFingerprints` — so a delta-round packet
can tie a row to its origin without restating rows; it is optional. OACP
bundles no packet validator: the per-finding fields and the status values
that close a finding are the owning review workflow's. The template seeds
`status: open`, and the closure vocabulary in use is `fixed` and `wont_fix`
(carried over from the bundled evaluator OACP no longer ships); a workflow
that adopts another set maps these two in its validator before its reviewers
emit the new values.

### `review_addressed`

Sent by the author after fixing issues raised in `review_feedback`.

```yaml
id: "msg-20260213T1100Z-claude-002"
from: "claude"
to: "codex"
type: "review_addressed"
priority: "P1"
created_at_utc: "2026-02-13T11:00:00Z"
related_pr: "86"
subject: "Feedback addressed: round 1 (#86)"
body: |
  repo: acme/widgets
  pr: 86
  commit_sha: 9b1d7e3f5a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b
  changes_summary: |
    Fixed both blocking issues:
    - Added missing error handling for empty diff
    - Corrected max_rounds default from 5 to 3
  round: 1
  touched_files:
    - docs/protocol/review_loop.md
    - docs/protocol/inbox_outbox.md
  addressed_finding_ids:
    - F-001
    - F-002
```

**Body fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `commit_sha` | Yes | Full SHA of the commit containing the fixes |
| `changes_summary` | Yes | Summary of what was changed to address the feedback |
| `round` | Yes | The round number whose feedback is being addressed |
| `validated_head` | No | Full PR head SHA after the fixes were pushed, when it is not `commit_sha` itself (a follow-up or squashed commit); the next round still resolves the live head |
| `touched_files` | No | List of files edited to address findings |
| `addressed_finding_ids` | No | List of finding IDs the author considers addressed |
| `human_direction` | No* | Who sanctioned the round that follows, when, and its scope. *Required when the next `review_request` runs past `max_rounds` (see Escalation) |

### `review_lgtm`

Sent by the reviewer when the quality gate passes and the PR is merge-ready.

```yaml
id: "msg-20260213T1130Z-codex-002"
from: "codex"
to: "claude"
type: "review_lgtm"
priority: "P1"
created_at_utc: "2026-02-13T11:30:00Z"
related_pr: "86"
subject: "LGTM: review loop protocol (#86)"
body: |
  quality_gate_result: pass
  merge_ready: true
  validated_head: 9b1d7e3f5a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b
  withheld_side_effects: []
  findings:
    - id: F-004
      severity: P3
      blocking: false
      status: open
      area: docs
      file: docs/protocol/review_loop.md
      line: 22
      repro: Read the fallback instructions after a timeout.
      expected: Name the escalation recipient.
      evidence: The text just says to escalate.
      recommendation: Identify the coordinator in the fallback step.
  nits:
    - nit_id: NIT-001
      tier: P3
      summary: "Clarify timeout fallback wording in docs/protocol/review_loop.md"
      owner: claude
      next_action: "Open doc cleanup PR after merge"
      tracking_ref: "#156"
      source: "F-004"
      expires_at_utc: "2026-03-15T00:00:00Z"
  telemetry:
    model: gpt-5
    turns: 4
    input_tokens: 98000
    output_tokens: 3200
    wall_time_s: 88
    est_cost_usd: 0.07
```

**Body fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `findings` | Yes | Full findings including any deferred nits, or `[]` when none remain |
| `findings_packet` | No | Supplemental packet path |
| `quality_gate_result` | Yes | Result of the quality gate check (`pass` or `fail`) |
| `merge_ready` | Yes | Whether the PR is ready to merge (`true` or `false`) |
| `validated_head` | Yes | Full SHA of the live PR head the approval binds to; the author's completion check compares it with the live head before merging, and any later head change needs a fresh round (see Exact-Head Validation) |
| `withheld_side_effects` | No | Declared or granted effects the reviewer did not perform this round (`[]` when it performed every declared effect); see Continuation Grants |
| `nits` | No | Structured list of deferred non-blocking items (`P2`/`P3`) tracked after merge readiness |
| `follow_ups` | No | Legacy shorthand list of deferred items; may mirror `nits` during migration |
| `telemetry` | No | Optional telemetry map with `model`, `turns`, `input_tokens`, `output_tokens`, `wall_time_s`, `est_cost_usd` |

**`nits` item schema:**

| Field | Required | Description |
|-------|----------|-------------|
| `nit_id` | Yes | Stable identifier unique within the PR (for example `NIT-001`) |
| `tier` | Yes | Non-blocking severity (`P2` or `P3`) |
| `summary` | Yes | One-line description of the deferred item |
| `owner` | Yes | Agent responsible for driving the post-merge follow-up (default: PR author) |
| `next_action` | Yes | Concrete next step after merge |
| `tracking_ref` | No | Follow-up issue/task reference once batched |
| `source` | No | Origin pointer (finding ID, file path, or short ref) |
| `expires_at_utc` | No | UTC staleness deadline (`YYYY-MM-DDTHH:MM:SSZ`); default policy applies if omitted |

## Protocol Rules

### Stateless Reviewer Invocations

- Reviewer runtime **MUST** terminate after producing one terminal response (`review_feedback` or `review_lgtm`).
- Reviewer runtime **MUST NOT** wait in-session for `review_addressed`.
- Author runtime **SHOULD** coordinate multi-round progression by re-invoking reviewer for round N+1.

### Exact-Head Validation

The live PR head is authoritative in every round; a sender-declared head is
context, never evidence:

- The reviewer **MUST** fetch the live PR ref and resolve the actual head
  commit before reviewing. The reviewed head in the message and any packet
  is taken verbatim from that live resolution, never from the
  request.
- A missing or mismatched `declared_head` **MUST** be recorded and resolved
  through the exact-head fetch before any terminal verdict
  (`review_feedback` or `review_lgtm`). Comparison is exact full-string
  equality of complete SHAs — a declared value that shares a prefix with
  the live head, or a truncated declaration, is a mismatch, not a match.
- A mismatch does not abort the round: the reviewer reviews the live head
  and approves only what it actually validated.
- Every terminal verdict names the head it validated in `validated_head`,
  taken verbatim from the live resolution. The author's completion check
  compares that value with the live head before merging.
- Head drift after approval or PR comment invalidates completion: an LGTM
  binds to the exact head it validated, and any later head change requires
  a fresh round.

### Superseding a Request

An author replaces a request the reviewer cannot act on — a wrong or moved
head, a wrong repository, a body that misstates the ask — by sending a new
`review_request` in the same conversation, threaded on the old one, with
`supersedes_message_id` naming the old request and `supersede_reason`
saying why. The replacement is an ordinary request: it is admitted on its
own and inherits no authority from the one it replaces. The reviewer's
workflow establishes the supersession, acts on the replacement only, and
closes a never-admitted original through the
[sender-superseded review](autonomy.md#closing-a-sender-superseded-never-admitted-review)
terminal path; an original already admitted is cancelled by its own rules.
The kernel does not read these fields.

### Continuation Grants (Auto-Continued Rounds)

By default every reviewer invocation requires explicit human confirmation.
A receiver can opt in to [private reviews](autonomy.md#private-reviews)
in a signed policy. This allows even the first verified `review_request`
on a listed private PR. Include `conversation_id`, `related_pr`, `repo`,
`pr` and the intended effects. A human no or hold still wins. Only
`review_request` starts work under this rule.

A human may separately grant a bounded, revocable
`approved_thread_continuation` for the approved review thread, with
`review_request` in its flat scope's `allowed_types`. A fresh in-scope
same-thread request then auto-invokes the reviewer. List `review_addressed`
explicitly only when it should start a manual continuation; reviewer-output
types cannot start work. The grant authorizes running the round, never its
verdict or trust in a declared head. Scope shape, arbitration, revocation,
and audit recording use the generic
[Continuation Grants](autonomy.md#continuation-grants) contract.
Grant recognition is enabled
by receiver config (`autonomy.continuation_grants.enabled`), which by
itself never creates standing authority.

The review workflow **MUST** establish the repository and PR from the
approved thread and validate each request against that identity before
side effects. With private reviews enabled the gate also binds `repo` and `pr`
across threads. Include both on a standalone granted `review_addressed`.
The gate never compares head SHAs. The review skill performs
and records the [Exact-Head Validation](#exact-head-validation) checks,
including missing or mismatched declared heads. An unrelated PR cannot
inherit review authority merely by reusing the thread identifier.

All guards in this protocol are unchanged under a grant: stateless
one-round invocations, exact-head validation, head-drift invalidation,
round limits, and budget controls. For rounds beyond the protocol default
below, a valid in-scope continuation grant counts as recorded current
human direction; without one, the escalation gate applies unchanged. The
generic `max_round` floor counts the receiver's actual invocations of all
types listed by the governing grant, including task invocations in a mixed
grant. It cannot be reset by a lower declared review round or a new grant.

The flat scope's effect booleans bind the invocation, not just its
admission: the dispatcher passes the accepted scope to the
reviewer as its bound, and the reviewer **MUST NOT** perform an outward
action whose entry is `false` — GitHub status comments and GitHub review
submission are skipped (and recorded as withheld in the OACP reply) when
not permitted. `comments_on_github` and `submits_github_review` are separate
permissions; `writes_findings_packet` and `sends_oacp_reply` are the baseline
effects a review grant is expected to permit. A round that cannot complete
without a forbidden effect pauses instead of performing it. Time, file,
and effect limits remain enforceable through the accepted invocation's
concrete scope envelope, checkpoint actuals, and terminal finalization.

Legacy nested review scopes require fresh human approval of a complete flat
scope; historical audit evidence is preserved. See the
[migration contract](autonomy.md#migration-from-legacy-scopes).

### Round Limits

- New PR review requests default to three rounds. Honor a lower `max_rounds`, project `max_review_rounds` or agreed limit, including existing two-round reviews.
- Count private policy starts per receiver and base repository/PR across threads and new heads. A third blocking result requires human direction before another review.
- After reaching the maximum round count without passing the quality gate, the reviewer sends a final `review_feedback` with an escalation note in the body indicating the round limit was reached.

### Budget Controls

Reviewer invocation budgets are carried in `review_request`:

- `max_turns_reviewer` (default `8`)
- `max_runtime_s_reviewer` (default `600`)

When a budget is exhausted before review completion, reviewer sends `review_feedback` with escalation `reviewer_budget_exceeded` and exits.

### Shell-Only Polling Rule

Any wait state (inbox polling, timeouts, reminders) **MUST** use shell or script loops. Periodic idle polling **MUST NOT** consume LLM turns. An event-driven wakeup (an inbox watcher such as `oacp watch` starting a fresh invocation when a message lands) satisfies this rule; a loop that re-reads the inbox inside LLM turns does not.

### Timeout Behavior

Timeout ownership is on the author coordinator:

- If no reviewer response arrives within policy timeout, author may send reminder `notification`.
- If stale beyond escalation threshold, author escalates via `notification` (for example to project coordinator).
- Stale reviews do not block other work; author may resume by sending `review_request` again.

### Scoped Re-Review

Reviewer should prioritize re-review scope in this order:

1. Files listed in `review_addressed.touched_files`
2. Files referenced by unresolved findings
3. Files implicated by validation failures or other regression signals

Reviewer may expand to full diff inspection when regression signals appear.

### Escalation

Escalation occurs when:

1. **Max rounds exceeded**: reviewer sends `review_feedback` with `escalation: max_rounds_exceeded`.
2. **Reviewer budget exceeded**: reviewer sends `review_feedback` with `escalation: reviewer_budget_exceeded`.
3. **Unresolvable disagreement**: either party sends a `question` message to coordinator/team lead.
4. **Staleness/timeout**: author escalates via `notification`.

A round past `max_rounds` runs only on recorded human direction. The
`review_request` that opens it, and the `review_addressed` that precedes it,
carry `human_direction`: who sanctioned the round, when, and its scope. The
sanction covers that round alone; a further round needs a fresh one. A valid
in-scope continuation grant counts as recorded direction within the private
review ceiling. The private rule cannot authorize a fourth round.

### Risk-Tiered Finding Outcomes (#155)

Issue #155 research recommends deterministic triage and risk-tiered gates. This protocol maps that approach onto inbox severity levels:

- High-risk review outcomes map to blocking severities (`P0`/`P1`)
- Medium-risk outcomes map to reviewer-judgment severity (`P2`)
- Low-risk outcomes map to non-blocking severity (`P3`)

| Tier | Merge impact | Exit path |
|------|--------------|-----------|
| `P0` | Always blocking | Reviewer sends `review_feedback`; must be fixed before `review_lgtm` |
| `P1` | Blocking | Reviewer sends `review_feedback`; must be fixed before `review_lgtm` |
| `P2` | Reviewer judgment | Treat as blocking (`review_feedback`) when risk is material; otherwise defer in `review_lgtm.nits` |
| `P3` | Non-blocking | Do not hold the loop open; capture in `review_lgtm.nits`, then proceed to `review_lgtm` if gate passes |

When only `P3` findings remain, reviewer should approve with `review_lgtm` and record deferred items in `nits` (optionally mirrored via `follow_up`/`follow_ups`), instead of sending another blocking round.

### Post-LGTM Nit Lifecycle

Post-LGTM nits are tracked as structured `review_lgtm.body.nits` entries and move through this lifecycle:

1. **Capture (reviewer, pre-merge)**: Reviewer includes every deferred `P2`/`P3` item in `nits` with `nit_id`, `owner`, and `next_action`.
2. **Adopt (author, at merge)**: Author confirms nit ownership and preserves the `nits` list in merge context (PR comment, merge summary, or completion notification).
3. **Batch (author, within 24h post-merge)**: Author opens or updates tracking per batching policy and adds `tracking_ref` for each nit.
4. **Resolve or expire (author/dispatcher)**: Items are closed when fixed, or explicitly marked stale per the staleness policy below.

#### Ownership Model

| Role | Responsibility |
|------|----------------|
| Reviewer | Captures deferred non-blocking findings in `nits` before sending `review_lgtm`; assigns initial `owner` (default: author). |
| Author | Primary owner after merge; must batch tracked nits and drive closure/update status. |
| Dispatcher | Escalation owner for stale nits; reassigns owner or converts stale items into `task_request` when thresholds are exceeded. |

#### Batching Strategy

Recommended default is **one follow-up issue per PR** (for example, `Post-LGTM nits: PR #123`) with a checklist keyed by `nit_id`.

Use a **standing nit backlog** only when all of the following are true:

- nits are repetitive maintenance items in the same subsystem,
- ownership is stable, and
- each backlog entry still records `source PR` and `nit_id` for traceability.

#### Expiration / Staleness Policy

- If `expires_at_utc` is omitted, default to **30 days after merge**.
- At **14 days unresolved**, owner should send/update a `notification` with current plan.
- At **30 days unresolved** (or `expires_at_utc`, whichever is earlier), dispatcher should either:
  - convert the nit to a scoped `task_request` (`P2` by default), or
  - mark it closed as stale/accepted-risk with rationale in the tracking artifact.
- Nits must not remain indefinitely in an unowned/untracked state.

### Quality Gate

The quality gate determines whether reviewer sends `review_lgtm` or another `review_feedback`. The gate passes when:

- No unresolved P0 findings
- No unresolved blocking findings (`P1` and blocking `P2`)
- Deferred non-blocking findings (`P2`/`P3`) are captured in structured `review_lgtm.nits` tracking (optionally mirrored via `follow_up`/`follow_ups`)
- All validation commands recorded with passing outcomes

This aligns with existing merge-readiness criteria in the shared workspace protocol.

The owning review workflow evaluates these criteria with its versioned
validator before sending a verdict or authorizing side effects. OACP no longer
bundles a findings-policy evaluator or a `make quality` target.
`scripts/preflight.py` remains the repository check for conflict markers,
linting, packaging, and tests.

## Comparison with background review automation

The inbox-based review loop and project-specific background review automation are complementary:

| Aspect | Review Loop (Inbox) | Background PR poller |
|--------|----------------------|--------------------------|
| Trigger | Explicit `review_request` message | GitHub PR comment/review detection |
| Communication | Inbox YAML messages | GitHub API + runtime-specific automation |
| Reviewer runtime model | Stateless one-invocation-per-round | Fresh process per poll cycle |
| State tracking | Message chain in inbox/outbox | External state file |
| Runtime | Any (Claude, Codex, Cursor, Gemini, manual) | Runtime-specific |
| Best for | Structured multi-round reviews, explicit round controls | Continuous background monitoring, quick automated fixes |

Both can coexist. Use background polling for lightweight monitoring and the review loop protocol for explicit quality gate sign-off and cross-agent coordination.

## Example: Stateless Multi-Round Exchange

### Round 1

**1. Author sends `review_request`:**

```yaml
id: "msg-20260213T0900Z-claude-001"
from: "claude"
to: "gemini"
type: "review_request"
priority: "P1"
created_at_utc: "2026-02-13T09:00:00Z"
related_pr: "90"
subject: "Review: new logging module (#90)"
body: |
  pr: 90
  repo: acme/widgets
  branch: claude/jsonl-logging
  max_rounds: 3
  diff_summary: |
    Adds structured JSONL logging to all scripts.
    New file: scripts/logger.py (200 lines).
    Modified: 5 existing scripts to use new logger.
  max_turns_reviewer: 8
  max_runtime_s_reviewer: 600
```

**2. Reviewer invocation A sends `review_feedback` and exits:**

```yaml
id: "msg-20260213T0945Z-gemini-001"
from: "gemini"
to: "claude"
type: "review_feedback"
priority: "P1"
created_at_utc: "2026-02-13T09:45:00Z"
related_pr: "90"
subject: "Review feedback: round 1 (#90)"
body: |
  findings:
    - id: F-001
      severity: P1
      blocking: true
      status: open
      area: logging
      file: scripts/logger.py
      line: 36
      repro: Write past the configured rotation limit.
      expected: Rotate the log when it reaches the limit.
      evidence: Every write appends to the same file indefinitely.
      recommendation: Add bounded rotation and verify the retained file count.
  validated_head: 2c8e4a6f0b1d3e5a7c9f1b3d5e7a9c1e3f5b7d9a
  round: 1
  blocking_count: 1
```

**3. Author sends `review_addressed`:**

```yaml
id: "msg-20260213T1015Z-claude-002"
from: "claude"
to: "gemini"
type: "review_addressed"
priority: "P1"
created_at_utc: "2026-02-13T10:15:00Z"
related_pr: "90"
subject: "Feedback addressed: round 1 (#90)"
body: |
  commit_sha: 7d1f3b5a9c2e4f6a8b0d2c4e6f8a0b2d4c6e8f0a
  changes_summary: |
    Fixed blocking P1: added file rotation to prevent unbounded log growth.
  round: 1
  touched_files:
    - scripts/logger.py
  addressed_finding_ids:
    - F-001
```

### Round 2

**4. Author re-invokes reviewer with a new `review_request`:**

```yaml
id: "msg-20260213T1018Z-claude-003"
from: "claude"
to: "gemini"
type: "review_request"
priority: "P1"
created_at_utc: "2026-02-13T10:18:00Z"
related_pr: "90"
subject: "Re-review: round 2 (#90)"
body: |
  pr: 90
  repo: acme/widgets
  round: 2
  branch: claude/jsonl-logging
  diff_summary: |
    Round 2 re-review after addressing F-001.
```

**5. Reviewer invocation B sends `review_lgtm` and exits:**

```yaml
id: "msg-20260213T1045Z-gemini-002"
from: "gemini"
to: "claude"
type: "review_lgtm"
priority: "P1"
created_at_utc: "2026-02-13T10:45:00Z"
related_pr: "90"
subject: "LGTM: new logging module (#90)"
body: |
  quality_gate_result: pass
  merge_ready: true
  validated_head: 7d1f3b5a9c2e4f6a8b0d2c4e6f8a0b2d4c6e8f0a
  findings: []
  nits: []
```

The author may merge once authorized and all required checks pass on this head.
