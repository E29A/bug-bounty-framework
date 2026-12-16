# Usage

## Policy intake and reviewed scope (Phase 2)

Use an explicitly supplied official policy URL. This performs only a bounded
policy-page retrieval, not target discovery:

```sh
bbf policy fetch 'https://policy.example.org/program/policy'
```

The command prints a policy ID, source/final URL, status, timestamp, type,
redirects, and content hash. If safe retrieval fails, the failure is logged and
the CLI directs you to manually import the policy document or supply another
supported URL:

```sh
bbf policy import examples/policy.txt \
  --source-url 'https://policy.example.org/program/policy' --content-type text/plain
```

Importing does not verify the document or source. Both paths create a policy
record. Parse and inspect it:

```sh
bbf policy parse POLICY_ID
bbf policy review POLICY_ID
bbf policy text POLICY_ID
```

`policy review` shows candidate dispositions, source excerpts, restrictions,
exclusions, disclosure text, and reward text. The heuristic output is always
unverified. Decide each candidate individually; use its exact ID from review:

```sh
bbf policy candidate POLICY_ID CANDIDATE_ID --decision accepted --reviewer 'Reviewer'
bbf policy candidate POLICY_ID CANDIDATE_ID --decision rejected --reviewer 'Reviewer' \
  --note 'Policy explicitly excludes this asset'
bbf policy candidate POLICY_ID CANDIDATE_ID --decision accepted --resolve-as in_scope \
  --reviewer 'Reviewer' --note 'Manually resolved against the cited policy excerpt'
```

The last form is required for an ambiguous candidate. Out-of-scope and wildcard
entries cannot be accepted. Every candidate, including exclusions, must have a
review decision before snapshot creation.

Create the snapshot, then copy its exact ID and full SHA-256 into the approval
command. Target notation includes its type to avoid ambiguity:

```sh
bbf scope snapshot POLICY_ID
bbf scope approve POLICY_ID SNAPSHOT_ID --snapshot-hash FULL_SHA256 \
  --action scope-acceptance --target 'domain=app.example.org' \
  --approver 'Reviewer' --reason 'Reviewed source policy, restrictions, and exclusions'
bbf scope show POLICY_ID SNAPSHOT_ID
```

Approvals can be rejected with `--decision rejected`. Any changed policy or
candidate set requires a new snapshot and fresh approval. `scope show` displays
current authorized targets only for exact targets with a matching current
scope-acceptance approval. This record does not independently establish legal
authorization.

The dummy policy at `examples/policy.txt` uses reserved example domains and is
safe for parser and workflow tests. No network request is needed to import it.

Install the package in a virtual environment as described in
[INSTALLATION.md](INSTALLATION.md). Commands store local state in `.bbf/` by
default. Use `--workspace PATH` or `BBF_WORKSPACE` for another location.

```sh
bbf intake 'https://example.org/program' --name 'Example Program'
cp examples/scope.yaml /tmp/example-scope.yaml
# Review official terms manually; replace sample entries and mark only verified
# assets as status: verified, with their exact official policy source.
bbf scope-check /tmp/example-scope.yaml
bbf plan /tmp/example-scope.yaml
bbf approve active-production --approver 'Reviewer Name' \
  --reason 'Approval reference and reviewed scope'
# A denial is also auditable: add --decision denied
bbf evidence --source 'manual review' --description 'Observation summary' \
  --asset 'https://app.example.org'
bbf draft-report --findings findings.jsonl --program 'Example Program' \
  --output draft-report.md
```

`intake` stores the submitted URL as an unverified program-page reference and
makes no HTTP request. It does not identify the official policy URL. Scope checking fails
unless at least one entry is explicitly verified. `plan` produces offline
recommendations only. Approval is audited but does not enable tool execution.
Evidence content is optional; when supplied, only its SHA-256 is stored. Draft
report generation reads a JSONL file of finding objects matching the finding
fields in `bbf.models.Finding`.

## Program registry and offline jobs (Phase 3)

Register a program locally. Its URL is metadata and is not fetched by these
commands:

```sh
bbf program add --name 'Example Program' \
  --url 'https://policy.example.org/program' --platform 'Example Platform'
bbf program list
bbf program show PROGRAM_ID
bbf program update PROGRAM_ID --status paused
```

After policy retrieval/import and human review, link the stored policy record.
Each new policy version marks the program for review and does not inherit an
older scope approval:

```sh
bbf program policy link PROGRAM_ID POLICY_ID
bbf program policy history PROGRAM_ID
```

Once an exact snapshot has a complete `scope-acceptance` approval, bind it to
the current policy version with its full SHA-256 hash:

```sh
bbf program policy link PROGRAM_ID POLICY_ID \
  --snapshot-id SNAPSHOT_ID --snapshot-hash FULL_SHA256
```

Create and manage an offline job:

```sh
bbf job create PROGRAM_ID --snapshot-id SNAPSHOT_ID --snapshot-hash FULL_SHA256
bbf job list --program-id PROGRAM_ID
bbf job show JOB_ID
bbf job task status JOB_ID
bbf job start JOB_ID
bbf job pause JOB_ID
bbf job resume JOB_ID
bbf job cancel JOB_ID
```

Jobs persist in `.bbf/framework.sqlite3`. Starting/resuming rechecks current
policy and approval. The built-in tasks verify the scope binding and create an
offline plan; they do not access targets or invoke scanners, tools, or external
commands. Interrupted jobs recover as paused with in-flight tasks reset to
pending. Program and job commands only update local registry/job state; policy
documents and scope snapshot files remain separate records.

## Workers and tool adapters (Phase 4)

Adapters are disabled unless explicitly enabled. Inventory and PATH detection
do not launch tools. A version probe would execute the binary, so it is blocked
unless a trusted production sandbox is available. In the current build,
execution and version probes remain disabled; a detected executable is reported
as detected but unavailable for safe use:

```sh
bbf tool list
bbf tool check
bbf tool check semgrep
bbf tool configure semgrep --config '{"rules_file":"rules.yml"}'
bbf tool enable semgrep
bbf tool disable semgrep
```

CodeQL uses a prebuilt local database and local query suite; Phase 4 does not
create the database or download query packs. Its `output_file` must name a new
`.sarif` file in an existing directory under the checked-out repository:

```sh
bbf tool configure codeql --config \
  '{"database":"codeql-db","query_pack":"queries.qls","output_file":"results.sarif"}'
```

Configuration keys are adapter-specific: CodeQL accepts `database`,
`query_pack`, and `output_file`; Semgrep accepts `rules_file`; Slither, Echidna,
and Mythril accept `contract`; Foundry accepts no options; Burp and ZAP accept
no options. Values are local paths where applicable. This validates the
adapter's argument shape, not the installed tool's compatibility or version.

Tool configuration is stored under the workspace. Enabling a tool is not
authorization to execute it. For source tools, the selected local checkout's
Git origin must match an exact repository target in the approved snapshot, and
the snapshot must have a target-specific `source-analysis` approval. Use
`bbf assessment preview JOB_ID --tool semgrep --target
'repository=https://github.com/example/project' --source-path ./project` to
inspect the command before any use through the Python execution manager. Source
tools can execute project build or test logic; review repositories and their
dependencies first. Burp Suite and ZAP can be inspected/configured but are
preview-only and do not issue HTTP requests. No production-trusted sandbox is
shipped, so source tool execution and version probes are disabled even after
enablement and approval. Tool-specific version compatibility has not been
verified in this environment.

Workers run in the foreground and persist status in SQLite. A separate CLI
invocation can request shutdown; it completes the current task first:

```sh
bbf worker start --lease-seconds 60 --poll-seconds 1
bbf worker status
bbf worker stop WORKER_ID
```

Use `--max-tasks` or `--idle-timeout` for bounded worker runs. Expired leases
make in-flight tasks recoverable. Retried tasks can run again after a crash,
so the guarantee is at-least-once rather than exactly-once. `worker start`
processes tasks registered in the job engine; assessment tasks are added only
after a plan is explicitly approved.

## Local source assessment pipeline (Phase 5)

The pipeline accepts a Phase 3 job bound to a verified repository target and
snapshot hash. Configure and enable desired local tools, then create and review
a plan. Planning checks local repository type, tool compatibility, availability,
configuration, repository origin, and target-specific `source-analysis`
approval. Missing or disabled tools are shown as non-selectable candidates.

```sh
bbf assessment plan JOB_ID --source-path ./checkout --select semgrep
bbf assessment approve JOB_ID --plan-hash PLAN_SHA256 --approver "Reviewer"
bbf assessment run JOB_ID
bbf assessment status JOB_ID
bbf assessment results JOB_ID
```

Tool selection is fixed by the plan hash; changing it requires a new plan and a
new approval. Execution is sequential through the existing worker lease system.
It rechecks current scope approval and binds each run to the exact snapshot and
repository origin. CodeQL and Semgrep support source repositories; Slither and
Mythril require Solidity; Foundry requires `foundry.toml`; Echidna requires a
Solidity `echidna_` property. Tool outputs are stored separately from
normalized findings. Every generated finding is `unverified`; the summary
reports zero confirmed findings until a human validates them. No reports are
submitted. Tool output and command artifacts are local and should be reviewed.

Burp Suite and ZAP cannot be selected for automatic execution. The pipeline
does not test production URLs, install tools, or run assessments during plan
approval.

## Finding review and validation (Phase 6)

Phase 5 findings are imported into a persistent registry when created or when
you list findings. New results remain `new`; matching occurrences are recorded
as `duplicate` and linked to the first primary record. Matching uses normalized
title, scanner rule/category, file, location, and an evidence fingerprint, so
similar titles alone are not enough to merge findings.

```sh
bbf findings list --status new
bbf findings show FINDING_ID
bbf findings review FINDING_ID --reviewer "Reviewer" --notes "Reviewed the code path"
bbf findings validate FINDING_ID --status accepted --reviewer "Reviewer" \
  --notes "Manual source review supports the finding"
bbf findings validate FINDING_ID --status confirmed --reviewer "Reviewer" \
  --notes "Independent human validation completed"
bbf findings duplicates FINDING_ID
bbf findings statistics
```

Only `accepted` findings can be marked `confirmed`; direct confirmation from a
scanner result is rejected. `rejected` and `false_positive` decisions require
review first. To adjust severity, pass `--severity` and a specific
`--justification`; the original scanner severity is preserved along with the
review history. Confidence is tracked separately. Duplicate occurrences cannot
be validated independently; review their linked primary. `show` includes the
raw output reference, a bounded excerpt, evidence metadata, execution
provenance, and the append-only human review history. Evidence is not changed
by validation.

## Versioned report generation and approval (Phase 7)

Generate from a completed assessment job. This creates a new immutable JSON and
Markdown revision under the local workspace. Preview and inspect it, then
approve the exact latest revision before export:

```sh
bbf reports generate JOB_ID
bbf reports list
bbf reports preview REPORT_ID
bbf reports show REPORT_ID --revision 1
bbf reports approve REPORT_ID --revision 1 --approver "Reviewer" \
  --reason "Reviewed this exact report revision"
bbf reports export REPORT_ID --output-dir ./approved-report
```

Reports include the program and approved scope snapshot hash, findings grouped
by severity, classification, confidence, code location, evidence fingerprints,
and tool execution provenance. The report explicitly calls out missing impact,
attack-scenario, reproduction, or code-specific remediation information rather
than inventing it. Reproduction steps are included only if a future finding
source supplies structured evidence for them; current Phase 6 records do not.

Each report ID is stable for its assessment job. Regeneration creates a new
revision and never transfers approval. Changes to finding status, review notes,
severity, evidence hashes/content, or approved scope invalidate approval of an
older revision when the report is next inspected, approved, or exported. Export
requires a human approval of the current latest revision and writes local files
only. The framework never submits reports; submission remains manual. The
legacy `draft-report` command for user-supplied JSONL is unchanged.

## Muse end-to-end workflow (Phase 8)

`workflow` is a structured JSON orchestration layer over the earlier policy,
scope, registry, job, worker, finding, and report commands. It never accepts a
program URL as proof of authorization. Supply the policy URL separately; the
workflow fetches only that explicit URL and never follows links discovered in
the policy. If retrieval fails, `workflow show WORKFLOW_ID` reports the failed
step and allows a manually imported policy to be attached.

```sh
bbf workflow start --name Example \
  --program-url 'https://platform.example/program' \
  --policy-url 'https://policy.example/program/policy'
bbf workflow show WORKFLOW_ID
bbf policy review POLICY_ID
bbf policy candidate POLICY_ID CANDIDATE_ID --decision accepted \
  --reviewer 'Reviewer' --note 'Checked the official policy'
bbf workflow snapshot WORKFLOW_ID
bbf scope approve POLICY_ID SNAPSHOT_ID --snapshot-hash SNAPSHOT_SHA256 \
  --action scope-acceptance --target repository=https://github.com/example/project \
  --approver 'Reviewer' --reason 'Reviewed exact policy scope' \
  --confirm-restrictions --confirm-exclusions
bbf workflow bind-scope WORKFLOW_ID SNAPSHOT_ID --snapshot-hash SNAPSHOT_SHA256
```

Configure tools locally, then generate a plan. Source-analysis scope approval
and approval of the complete exact tool plan are separate human decisions:

```sh
bbf tool configure semgrep --config '{"rules_file":"rules.yml"}'
bbf tool enable semgrep
bbf workflow plan WORKFLOW_ID --source-path ./checkout --select semgrep
bbf scope approve POLICY_ID SNAPSHOT_ID --snapshot-hash SNAPSHOT_SHA256 \
  --action source-analysis --target repository=https://github.com/example/project \
  --approver 'Reviewer' --reason 'Approved local source analysis' \
  --confirm-restrictions --confirm-exclusions
bbf workflow approve-plan WORKFLOW_ID --plan-hash PLAN_SHA256 --approver 'Reviewer'
bbf workflow run WORKFLOW_ID
```

Inspect and disposition findings before report generation. Human-authored report
details are append-only revisions attributed to an author; provide only impact,
scenarios, reproductions, and remediation that have actually been reviewed.
Each reproduction step must be paired with an existing evidence ID from the
finding's evidence view. The framework records that reference; it does not
judge whether the human-authored step is technically supported.

```sh
bbf workflow findings WORKFLOW_ID
bbf findings review FINDING_ID --reviewer 'Reviewer' --notes 'Reviewed the code path'
bbf findings author FINDING_ID --author 'Reviewer' \
  --impact 'Describe the validated impact' \
  --attack-scenario 'Describe a supported attack scenario' \
  --reproduction-step 'Only a verified reproduction step' \
  --reproduction-evidence EXISTING_EVIDENCE_ID \
  --remediation 'Describe the reviewed code-specific fix'
bbf findings validate FINDING_ID --status accepted --reviewer 'Reviewer' \
  --notes 'Accepted after manual review'
bbf findings validate FINDING_ID --status confirmed --reviewer 'Reviewer' \
  --notes 'Confirmed through human validation'
bbf workflow report WORKFLOW_ID
bbf workflow approve-report WORKFLOW_ID --revision 1 --approver 'Reviewer' \
  --reason 'Reviewed this exact report revision'
bbf workflow export WORKFLOW_ID --output-dir ./approved-report
```

`workflow show` reports current state, candidate scope, job task state, plan and
report fingerprints, pending approval gates, and next action as JSON. Policy or
scope changes require a new workflow; plan changes require a new exact plan
approval. Expired worker leases recover through the existing worker engine.
Failed jobs can be replaced with `workflow retry-failed WORKFLOW_ID`; this
creates a new job and requires a new plan and approval. It does not rerun failed
tasks automatically. Export remains local; report submission is always manual.
