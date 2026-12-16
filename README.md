# Bug Bounty Framework

An offline-first, safety-gated foundation for organizing authorized bug bounty
assessments. A program URL is metadata only: it does not grant authorization.

## What it does

- **Phase 1** — Local intake, YAML scope, offline assessment planning,
  approval audit records, JSONL evidence, and draft reports.
- **Phase 2** — Explicit policy retrieval, heuristic candidate extraction,
  human review, and immutable hash-addressed scope snapshots.
- **Phase 3** — A local SQLite program registry and resumable offline
  assessment jobs. Each job binds to the exact approved scope snapshot hash
  for the current policy version. Built-in tasks only verify the binding and
  generate an offline plan; they do not access targets or run tools.
- **Phase 4** — Leased workers and disabled-by-default tool adapters.
- **Phase 5** — An approval-bound local source-analysis pipeline for CodeQL,
  Semgrep, Slither, Foundry, Echidna, and Mythril. Burp and ZAP remain
  excluded from automatic execution. Tool results remain unverified evidence.
- **Phase 6** — A persistent finding registry with conservative
  evidence-aware deduplication and a human-reviewed lifecycle. Scanner output
  cannot confirm a finding automatically; confirmation requires an explicit
  human validation decision.
- **Phase 7** — Versioned Markdown and JSON reports generated from completed
  assessment jobs. Reports remain drafts until a human approves an exact
  revision, and export is local only; no report is submitted automatically.
- **Phase 8** — A JSON-oriented `workflow` CLI for coordinating policy intake,
  human scope review, approved local analysis, finding authoring, and report
  approval. It composes existing gates and does not grant authorization or
  submit reports.

No production scanning, automatic exploitation, tool installation, or report
submission is performed by default. A program or policy URL is not
authorization. See [docs/USAGE.md](docs/USAGE.md) for the full command
reference.

## Install

Python 3.11+ is required. On Ubuntu, create a virtual environment and install:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[dev]'
```

Android/Termux is not a supported primary environment. The Python-only core may
work there, but tool support, filesystem behavior, and future integrations are
not verified on Termux. Ubuntu is the supported target; do not infer tool
availability from this framework.

## Production sandbox status

Security-tool execution remains disabled. The framework does not ship a
production-trusted sandbox backend, and its trust check intentionally rejects
all injected backends, including mocks and third-party implementations. Tool
availability checks therefore cannot launch a tool, and approved scope or
plan records do not enable host execution.

The current runtime is Android/Termux on Linux. Although `unshare` is present,
harmless probes to create user and combined user/mount/PID/network namespaces
both fail (`Invalid argument`). This environment does not provide a verified
mechanism for a filesystem jail, network denial, process isolation, privilege
drop, syscall filtering, and CPU/memory/process limits together. The presence
of a command or a backend's own availability response is not treated as proof
of isolation. No fallback to host execution is permitted.

Production execution can only be enabled after a reviewed framework-owned
backend enforces and verifies all of those controls on a supported OS. Until
then, keep execution disabled; local source-analysis previews and existing
scope and human-approval checks remain separate gates and are not evidence that
execution is sandboxed.

## Getting started

### 1. Record the program and review its policy

Record the program URL as unverified metadata, then fetch only the policy URL
you explicitly supply, or import a policy document you already have:

```sh
bbf intake 'https://example.org/program' --name Example
bbf policy fetch 'https://policy.example.org/program/policy'
bbf policy import examples/policy.txt \
  --source-url 'https://policy.example.org/program/policy' --content-type text/plain
```

Use the returned policy ID with `bbf policy parse ID` and `bbf policy review ID`.
The parser extracts literal candidate assets and policy excerpts; its heuristic
output is not verified scope. Review all candidates, restrictions, and
exclusions. Accept or reject each candidate with `bbf policy candidate`; an
ambiguous candidate requires `--resolve-as in_scope` and a review note. An
explicitly excluded or wildcard asset cannot be accepted.

### 2. Approve an exact scope snapshot

After every candidate has a review decision, create a pending snapshot with
`bbf scope snapshot POLICY_ID`. Approve exact targets with `bbf scope approve`,
providing the snapshot ID, complete SHA-256 hash, action, typed target values,
reviewer, and reason. `bbf scope show` displays the immutable snapshot and its
linked audit decisions. A later policy or scope change creates a new hash and
does not inherit prior approval.

Scope manifests use an explicit allowlist. Wildcard domains are rejected;
subdomains and discovered assets are never inferred as authorized. Phase 1 does
not execute active testing even when an approval is recorded.

### 3. Plan, record evidence, and draft reports

1. Review the official policy yourself and create a scope manifest from
   `examples/scope.yaml`. Extracted entries are not verified entries.
2. Mark only entries confirmed against the official policy as `verified`, then
   run `bbf scope-check examples/scope.yaml`.
3. Generate an offline plan with `bbf plan examples/scope.yaml`.
4. Record approvals with `bbf approve active-production --approver 'Reviewer' --reason '...'`.
5. Append evidence and draft reports locally. Reports require human review and
   must be submitted manually.

Retrieved pages are not executed. Fetching is limited to explicitly supplied
HTTP(S) URLs, public DNS addresses, standard web ports, bounded timeouts and
response size, supported text types, and validated redirects. The parser never
fetches links found in policy content. See [SAFETY.md](SAFETY.md) for the full
SSRF and approval model.

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — module boundaries and phase design.
- [SAFETY.md](SAFETY.md) — the full safety, SSRF, and approval model.
- [docs/INSTALLATION.md](docs/INSTALLATION.md) — installation details.
- [docs/USAGE.md](docs/USAGE.md) — command reference for every phase.
- [skills/bug-bounty/SKILL.md](skills/bug-bounty/SKILL.md) — agent workflow
  guide built on top of this framework.

## License

MIT. See [LICENSE](LICENSE).
