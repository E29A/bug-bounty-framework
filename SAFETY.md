# Safety model

- A program URL is metadata, never proof of authorization.
- Phase 1 does not retrieve policy pages or perform external scanning.
- Scope is an explicit YAML allowlist. Entries marked `extracted`, `excluded`,
  or `unverified` cannot enter plans. Only `verified` entries with a source
  reference are allowlisted.
- Wildcards are rejected. Subdomains and discovered assets are never inferred
  from a parent domain. Each asset must be explicitly listed and verified.
- The default workflow is offline/passive. Active production work requires an
  approval event naming a human approver and reason; explicit denials are also
  recorded and do not authorize work. Phase 1 records the
  approval but cannot execute active tests.
- Destructive testing, DoS, brute force, phishing, persistence, unauthorized
  data access, and real-fund movement are prohibited and cannot be approved.
- Security tool adapters are disabled by default. `tool check` performs a
  non-executing PATH lookup; version probes are blocked unless a trusted
  production sandbox exists. Enabling an adapter does not grant approval.
  Source tools require a complete approved snapshot, an exact in-scope
  repository URL, a local checkout whose origin matches that URL, enablement,
  and an action-specific `source-analysis` approval. The manager builds fixed
  argv lists and never uses a shell. Burp Suite and ZAP are preview-only in
  Phase 4; they do not issue target requests and are excluded from Phase 5
  automatic execution.
- Evidence is local JSONL with timestamp, source, description, optional asset,
  and optional SHA-256 of supplied content. Raw content is not stored by the
  evidence helper.
- Reports are drafts only and must be validated and submitted manually.
- The local audit log is append-only by application behavior, not tamper-proof.
  Protect workspace permissions and preserve independent backups where needed.

Users remain responsible for confirming program terms, asset ownership, and
authorization before any future active testing.

Phase 3 jobs require a current policy version and a complete approval for the
exact hash of a snapshot bound to that version. Linking a new policy marks the
program for review; prior approvals are not transferred. Built-in tasks only
perform local checks and offline planning. There is no Phase 3 scanning,
security-tool, shell-command, active-testing, or report-submission path. Job
events and task logs are stored locally in SQLite and are not tamper-proof.

Phase 4 workers claim tasks using expiring SQLite leases and stable
`job-id:task-name` idempotency keys. Successful tasks cannot be claimed again;
expired or interrupted tasks can be retried, so execution is at-least-once
across a crash window. Worker stop requests are graceful at task boundaries.
Local source tools can execute project tests/build logic (not just parse files),
so users must review the repository and its dependencies before approving them.
No trusted production sandbox backend exists in this project. All security-tool
execution remains disabled, including when an arbitrary backend or test mock is
provided. The backend interface is not a trust mechanism; only a future
framework-controlled implementation can be trusted. There is no host-process
fallback. Timeout and bounded-output controls remain in place for any future
trusted backend. Audit records retain
the command, parameters, status, and output hash, and redact common secret-shaped
values; logs are not a secret-storage mechanism or tamper-proof.

## Phase 2 policy handling

- `policy fetch` makes one bounded GET request to the URL explicitly supplied
  by the user. It never crawls links, executes scripts, sends cookies, retries
  authentication, or bypasses access controls or bot protections. A local
  document can be imported when retrieval is unavailable.
- Redirect destinations are revalidated. DNS results must all be globally
  routable, the selected address is pinned to the connection, only ports 80
  and 443 are allowed, HTTPS cannot downgrade, and loopback, private,
  link-local, reserved, and other non-global addresses are blocked.
- DNS and socket operations have timeouts; response size is capped at 2 MB.
  Only HTML, XHTML, plain text, Markdown, and JSON are accepted. Other content
  types and encodings fail safely. Retrieved bytes are stored as data and never
  executed.
- Known credential-like query keys and URL userinfo are rejected and redacted
  from failure records. No headers or browser session state are accepted.
- Extraction is heuristic. Every asset retains the source URL, excerpt,
  extraction time/method, confidence, and policy disposition. Ambiguity and
  conflicting statements remain visible. Out-of-scope and wildcard assets
  cannot be promoted into the snapshot allowlist.
- Every candidate, including exclusions, needs a human decision before a
  snapshot can be created. Only accepted, explicitly in-scope candidates enter
  its target list. A separate approval event must match the snapshot hash,
  action, and exact typed target. A new snapshot never inherits old approval.
- Snapshot hashes detect later content modification. File modes and the local
  append-only audit log are not tamper-proof controls; the user remains
  responsible for protecting the workspace. A framework approval record is
  not independent proof of legal authorization.

## Phase 5 local source analysis

Assessment plans bind the selected tool list, local repository path and origin,
program, and exact approved scope snapshot hash. A separate human approval is
bound to the complete plan hash before tool tasks are added to a job. Each task
rechecks the current registry binding and scope approval. Only CodeQL, Semgrep,
Slither, Foundry, Echidna, and Mythril are eligible, and only for compatible
local source types. Foundry and Echidna can execute project logic, so repository
review and explicit plan approval are required. Raw outputs are stored
separately; normalized findings always start as `unverified` and are never
automatically confirmed. Production scanning, exploitation, destructive
testing, credentialed access, fund movement, and report submission are not
pipeline operations. Worker leases offer at-least-once recovery, so a crash may
cause a tool to run again before its completion record is committed.

## Phase 6 finding review

Scanner findings enter the registry as `new` or `duplicate`, never `confirmed`.
Deduplication requires a matching normalized title, scanner-derived category,
affected file and location, and evidence fingerprint; similar titles alone do
not merge records. Human decisions require a reviewer and notes and are retained
in a separate review history. Confirmation is allowed only from `accepted`,
after the record has entered review. Severity adjustments preserve the original
scanner severity and require a justification. Evidence and raw outputs are
referenced read-only; validation does not replace them. This workflow performs
no exploitation, production scanning, private-data access, or automatic report
submission.

## Phase 7 report approval

Reports are generated only from completed jobs and reference the exact approved
scope snapshot hash. JSON and Markdown revisions are stored separately and are
not overwritten. Human approval is bound to one report revision and content
fingerprint. The framework recomputes that fingerprint from current finding,
review, evidence, and scope data before approval or export; changed or missing
data invalidates the prior approval. Export requires approval of the latest
fresh revision and writes local files only. No report is sent to a program or
platform by the framework.

## Phase 8 orchestration

The workflow CLI coordinates existing gates; it does not approve candidates,
scope snapshots, tool plans, findings, or reports automatically. Program URL
metadata and the explicitly supplied policy URL are separate values. Retrieval
fetches only the supplied policy URL. A snapshot must receive human scope
acceptance before program/job binding, a distinct source-analysis approval is
required before approving an analysis plan, and the exact plan must be approved
before worker execution. Changed policy or scope requires a new workflow; a
failed job retry creates a new job and requires a fresh plan approval. Expired
leases recover through the existing worker engine. Human-authored impact,
scenario, reproduction, and remediation details are revisioned with authorship
and invalidate report fingerprints. Reproduction steps require explicit
references to existing evidence records; the framework does not certify that
human-authored steps are technically supported. Report export is local and requires exact
current report approval. No workflow submits reports or performs target tests.
