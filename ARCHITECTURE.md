# Architecture

The framework is a local Python package with a CLI and small modules behind
explicit boundaries:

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

The CLI is an orchestration layer only. Future resumable VPS jobs should use a
durable job store and explicit states, persist approvals and scope snapshots,
and make each job resumable/idempotent. Adapter workers should receive only
approved, verified targets and produce provenance-linked outputs.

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
