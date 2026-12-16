# Architecture

The framework is a local Python package with a CLI and small modules behind
explicit boundaries. Each phase builds on the gates of the phases before it;
no later phase weakens an earlier approval requirement.

## Phase 1 foundation

- `intake`: validates and records a program URL and policy reference. It does
  not fetch the URL.
- `scope`: parses YAML safely, validates entry syntax and status, and exposes
  only explicitly `verified` entries as an allowlist. Extracted and excluded
  entries are retained for review but never authorize work.
- `safety`: blocks unknown and prohibited activity and stores human approval
  decisions as local JSONL audit events.
- `planner`: creates offline recommendations from verified asset types.
- `adapters`: defines a future protocol and inventory. All adapters are
  disabled; there is no process execution or scan capability in Phase 1.
- `evidence` and `report`: append local evidence records and write draft
  Markdown reports. No report submission exists.
- `config`: resolves a local workspace (`.bbf` by default, overridable with
  `BBF_WORKSPACE` or `--workspace`).

## Phase 2 policy intake and scope snapshots

- `policy.retrieval`: retrieves one explicit policy URL using DNS validation,
  pinned public IP connections, bounded HTTP handling, and manually validated
  redirects.
- `policy.parser`: converts retrieved HTML/plain text to visible text and
  heuristic candidate facts with excerpts and provenance. It has no network
  client.
- `policy.repository`: stores source bytes, metadata, candidate review state,
  and JSONL audit events under permission-restricted local directories.
- `policy.snapshots`: writes versioned, canonical-JSON scope snapshots and
  validates SHA-256 hashes before showing or approving them.

Snapshot files are immutable application artifacts. Their SHA-256 covers the
serialized snapshot body; approval events live in the append-only audit log and
reference that exact hash, action, typed target list, source policy, and
reviewer. The CLI composes those immutable events when showing approval state,
without rewriting the snapshot (which would change its hash).

## Phase 3 registry and job orchestration

`ProgramRegistry` stores program metadata, policy-version rows, and scope
bindings in `framework.sqlite3`. Each distinct linked policy record receives a
version and SHA-256 digest. A newly linked version marks the program for review;
old scope approvals remain historical and are never copied forward. Binding a
snapshot checks its hash, source-policy digest, complete scope approval, and
current policy version.

`JobStore` persists jobs, dependency-aware task state, state events, and task
logs in the same SQLite database. `JobEngine` runs tasks sequentially with
bounded retries and revalidates approval before starting or resuming. Built-in
tasks are limited to scope verification and offline plan generation. On
interruption, running jobs become paused and in-flight tasks return to pending;
an interrupted task may therefore execute again (at-least-once recovery).
SQLite logs are not tamper-proof.

## Phase 4 workers and tool adapters

`WorkerEngine` claims one task per SQLite transaction, writes a stable
`job-id:task-name` idempotency key, and tracks a renewable expiring lease plus
worker heartbeat. Expired leases return in-flight tasks to pending. Job
approval is revalidated before a worker invokes its handler. Stop is requested
through persistent worker status and takes effect at the next task boundary.
Crash recovery is at-least-once: an external tool can have started before a
worker dies, so successful completion is not guaranteed to be exactly once.

`ExecutionManager` stores explicit per-tool enablement in permission-restricted
workspace configuration. Its preview binds an exact tool, target, scope hash,
and action-specific approval. Source tools additionally require a local Git
checkout whose origin matches the exact approved repository URL. Tool commands
are built as argument arrays, never shell strings; version checks and runs have
timeouts, bounded structured output, filtered environment variables, and an
audit event with command, parameters, status, and output digest. Source tools
may run repository build/test logic. Burp Suite and ZAP are inventoried and
checked but remain preview-only; no DAST or production request execution is
implemented in Phase 4.

No trusted production sandbox backend exists yet, so the execution manager's
trust check rejects every backend and tool execution stays disabled. See the
sandbox status in [README.md](README.md) and [SAFETY.md](SAFETY.md).

## Phase 5 local source-analysis pipeline

`pipeline` accepts a Phase 3 job bound to a verified repository target and
snapshot hash. Planning checks local repository type, tool compatibility,
availability, configuration, repository origin, and target-specific
`source-analysis` approval; missing or disabled tools appear as non-selectable
candidates. The selected tool list is fixed by the plan hash, so changing it
requires a new plan and a new human approval.

Execution is sequential through the Phase 4 worker lease system and rechecks
current scope approval before each run, binding it to the exact snapshot and
repository origin. CodeQL and Semgrep support source repositories; Slither and
Mythril require Solidity; Foundry requires `foundry.toml`; Echidna requires a
Solidity `echidna_` property. Burp Suite and ZAP cannot be selected for
automatic execution. Raw tool outputs are stored separately from normalized
findings, and every generated finding starts as `unverified`.

## Phase 6 finding registry and review

`findings` imports Phase 5 results into a persistent registry. New results
remain `new`; matching occurrences are recorded as `duplicate` and linked to
the first primary record. Matching uses normalized title, scanner
rule/category, file, location, and an evidence fingerprint, so similar titles
alone never merge records.

Human decisions require a reviewer and notes and are retained in an
append-only review history. Only `accepted` findings can be marked
`confirmed`; direct confirmation from a scanner result is rejected, and
`rejected`/`false_positive` decisions require review first. Severity
adjustments preserve the original scanner severity and require a
justification. Duplicate occurrences cannot be validated independently.
Validation never modifies evidence or raw outputs.

## Phase 7 versioned reporting

`reporting` generates reports only from completed assessment jobs and
references the exact approved scope snapshot hash. Each report ID is stable
for its job; regeneration creates a new immutable JSON and Markdown revision
and never transfers approval. Reports group findings by severity and carry
classification, confidence, code location, evidence fingerprints, and tool
execution provenance, explicitly calling out missing impact, attack-scenario,
reproduction, or remediation information instead of inventing it.

The framework recomputes the report fingerprint from current finding, review,
evidence, and scope data before approval or export; changed or missing data
invalidates prior approval. Export requires approval of the latest fresh
revision and writes local files only. No report is submitted automatically.

## Phase 8 workflow orchestration

`workflow` is a structured JSON orchestration layer over the earlier policy,
scope, registry, job, worker, finding, and report commands. It composes the
existing gates and adds none of its own shortcuts: program URL metadata and
the explicitly supplied policy URL stay separate values, retrieval fetches
only the supplied policy URL, a snapshot needs human scope acceptance before
program/job binding, source-analysis approval and exact-plan approval are
distinct human decisions, and report export requires approval of the exact
current revision. Changed policy or scope requires a new workflow; a failed
job retry creates a new job and requires fresh plan approval.

The CLI is an orchestration layer only. Future resumable VPS jobs should use a
durable job store and explicit states, persist approvals and scope snapshots,
and make each job resumable/idempotent. Adapter workers should receive only
approved, verified targets and produce provenance-linked outputs.
