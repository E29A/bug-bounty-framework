"""Command-line interface."""

import argparse
import json
import logging
import sys
from pathlib import Path

from bbf.config import Settings
from bbf.errors import FrameworkError, ValidationError
from bbf.evidence import append_evidence
from bbf.findings import FindingRegistry, SEVERITIES
from bbf.intake import record_program
from bbf.jobs import JobEngine
from bbf.logging_config import configure_logging
from bbf.planner import make_plan
from bbf.pipeline import AUTO_TOOLS, AssessmentPipeline
from bbf.policy.repository import PolicyRepository
from bbf.policy.retrieval import MAX_RESPONSE_BYTES
from bbf.policy.service import fetch_policy, parse_stored_policy
from bbf.policy.snapshots import ScopeSnapshots
from bbf.report import write_draft
from bbf.registry import ProgramRegistry
from bbf.reporting import ReportManager
from bbf.safety import record_approval, require_action
from bbf.scope import load_manifest, verified_allowlist
from bbf.tools import ExecutionManager, TOOL_SPECS
from bbf.workers import WorkerEngine
from bbf.workflow import WorkflowManager

logger = logging.getLogger("bbf")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="bbf", description="Offline-first bug bounty workflow")
    root.add_argument("--workspace", help="Local data directory (default: .bbf or BBF_WORKSPACE)")
    root.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    commands = root.add_subparsers(dest="command", required=True)
    intake = commands.add_parser("intake", help="Record program URL and policy reference locally")
    intake.add_argument("url")
    intake.add_argument("--name", required=True)
    check = commands.add_parser("scope-check", help="Validate manifest and verified allowlist")
    check.add_argument("manifest", type=Path)
    plan = commands.add_parser("plan", help="Generate offline plan from verified scope")
    plan.add_argument("manifest", type=Path)
    approval = commands.add_parser("approve", help="Record human approval in local audit log")
    approval.add_argument("action", choices=["passive-recon", "source-analysis", "active-production"])
    approval.add_argument("--approver", required=True)
    approval.add_argument("--reason", required=True)
    approval.add_argument("--decision", choices=["approved", "denied"], default="approved")
    evidence = commands.add_parser("evidence", help="Append a local evidence record")
    evidence.add_argument("--source", required=True)
    evidence.add_argument("--description", required=True)
    evidence.add_argument("--asset")
    evidence.add_argument("--content", help="Optional content to hash; raw content is not stored")
    report = commands.add_parser("draft-report", help="Draft markdown from findings JSONL")
    report.add_argument("--findings", type=Path, required=True)
    report.add_argument("--program", required=True)
    report.add_argument("--output", type=Path, required=True)

    policy = commands.add_parser("policy", help="Retrieve, parse, and review a supplied policy URL")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    fetch = policy_commands.add_parser("fetch", help="Fetch one explicit policy URL safely")
    fetch.add_argument("url")
    policy_import = policy_commands.add_parser("import", help="Import a manually supplied policy document")
    policy_import.add_argument("document", type=Path)
    policy_import.add_argument("--source-url", required=True)
    policy_import.add_argument("--content-type", required=True,
                               choices=["text/html", "application/xhtml+xml", "text/plain",
                                        "text/markdown", "application/json"])
    parse = policy_commands.add_parser("parse", help="Extract candidate facts from a stored policy")
    parse.add_argument("policy_id")
    review = policy_commands.add_parser("review", help="Review policy provenance and candidates")
    review.add_argument("policy_id")
    policy_text = policy_commands.add_parser("text", help="Display extracted visible policy text")
    policy_text.add_argument("policy_id")
    candidate = policy_commands.add_parser("candidate", help="Accept, reject, or mark a candidate ambiguous")
    candidate.add_argument("policy_id")
    candidate.add_argument("candidate_id")
    candidate.add_argument("--decision", required=True, choices=["accepted", "rejected", "ambiguous"])
    candidate.add_argument("--reviewer", required=True)
    candidate.add_argument("--note", default="")
    candidate.add_argument("--resolve-as", choices=["in_scope"])

    scope = commands.add_parser("scope", help="Create and approve immutable scope snapshots")
    scope_commands = scope.add_subparsers(dest="scope_command", required=True)
    snapshot = scope_commands.add_parser("snapshot", help="Create a pending immutable snapshot")
    snapshot.add_argument("policy_id")
    approve = scope_commands.add_parser("approve", help="Approve or reject exact snapshot targets")
    approve.add_argument("policy_id")
    approve.add_argument("snapshot_id")
    approve.add_argument("--snapshot-hash", required=True)
    approve.add_argument("--action", required=True,
                         choices=["scope-acceptance", "passive-recon", "source-analysis",
                                  "active-production"])
    approve.add_argument("--target", action="append", required=True,
                         help="Exact asset as TYPE=VALUE; repeat for multiple targets")
    approve.add_argument("--approver", required=True)
    approve.add_argument("--reason", required=True)
    approve.add_argument("--confirm-restrictions", action="store_true", required=True,
                         help="Confirm the extracted testing restrictions were reviewed")
    approve.add_argument("--confirm-exclusions", action="store_true", required=True,
                         help="Confirm all explicit exclusions were reviewed")
    approve.add_argument("--decision", choices=["approved", "rejected"], default="approved")
    show = scope_commands.add_parser("show", help="Show snapshot hash and linked approval state")
    show.add_argument("policy_id")
    show.add_argument("snapshot_id")

    program = commands.add_parser("program", help="Manage programs and linked policy versions")
    program_commands = program.add_subparsers(dest="program_command", required=True)
    program_add = program_commands.add_parser("add", help="Register a bug bounty program")
    program_add.add_argument("--name", required=True)
    program_add.add_argument("--url", required=True)
    program_add.add_argument("--platform")
    program_add.add_argument("--status", choices=["active", "paused", "archived"], default="active")
    program_add.add_argument("--metadata", default="{}", help="Additional metadata as a JSON object")
    program_commands.add_parser("list", help="List registered programs")
    program_show = program_commands.add_parser("show", help="Show a program and linked versions")
    program_show.add_argument("program_id")
    program_update = program_commands.add_parser("update", help="Update program metadata or status")
    program_update.add_argument("program_id")
    program_update.add_argument("--name")
    program_update.add_argument("--url")
    program_update.add_argument("--platform")
    program_update.add_argument("--status", choices=["active", "paused", "archived"])
    program_update.add_argument("--metadata", help="Metadata JSON object to merge")
    program_policy = program_commands.add_parser("policy", help="Manage policy links for a program")
    program_policy_commands = program_policy.add_subparsers(dest="program_policy_command", required=True)
    history = program_policy_commands.add_parser("history", help="List policy versions")
    history.add_argument("program_id")
    policy_link = program_policy_commands.add_parser("link", help="Link a stored policy version")
    policy_link.add_argument("program_id")
    policy_link.add_argument("policy_id")
    policy_link.add_argument("--snapshot-id")
    policy_link.add_argument("--snapshot-hash")

    job = commands.add_parser("job", help="Create and manage offline assessment jobs")
    job_commands = job.add_subparsers(dest="job_command", required=True)
    job_create = job_commands.add_parser("create", help="Create a job bound to approved scope")
    job_create.add_argument("program_id")
    job_create.add_argument("--snapshot-id", required=True)
    job_create.add_argument("--snapshot-hash", required=True)
    job_list = job_commands.add_parser("list", help="List jobs")
    job_list.add_argument("--program-id")
    for action in ("show", "start", "pause", "resume", "cancel"):
        job_action = job_commands.add_parser(action, help=f"{action.title()} a job")
        job_action.add_argument("job_id")
    job_task = job_commands.add_parser("task", help="Inspect task status")
    job_task_commands = job_task.add_subparsers(dest="job_task_command", required=True)
    job_task_status = job_task_commands.add_parser("status", help="Show task statuses and logs")
    job_task_status.add_argument("job_id")
    job_task_status.add_argument("task_name", nargs="?")

    worker = commands.add_parser("worker", help="Run and manage persistent local workers")
    worker_commands = worker.add_subparsers(dest="worker_command", required=True)
    worker_start = worker_commands.add_parser("start", help="Run a worker in the foreground")
    worker_start.add_argument("--lease-seconds", type=int, default=60)
    worker_start.add_argument("--poll-seconds", type=float, default=1.0)
    worker_start.add_argument("--idle-timeout", type=float)
    worker_start.add_argument("--max-tasks", type=int)
    worker_start.add_argument("--worker-id")
    worker_status = worker_commands.add_parser("status", help="Show worker status")
    worker_status.add_argument("--id")
    worker_stop = worker_commands.add_parser("stop", help="Request graceful worker shutdown")
    worker_stop.add_argument("worker_id")

    tool = commands.add_parser("tool", help="Inspect and configure disabled tool adapters")
    tool_commands = tool.add_subparsers(dest="tool_command", required=True)
    tool_commands.add_parser("list", help="List supported adapters")
    tool_check = tool_commands.add_parser("check", help="Check tool availability and version")
    tool_check.add_argument("tool", choices=sorted(TOOL_SPECS), nargs="?")
    for action in ("enable", "disable"):
        tool_toggle = tool_commands.add_parser(action, help=f"{action.title()} an adapter")
        tool_toggle.add_argument("tool", choices=sorted(TOOL_SPECS))
    tool_config = tool_commands.add_parser("configure", help="Set adapter configuration as JSON")
    tool_config.add_argument("tool", choices=sorted(TOOL_SPECS))
    tool_config.add_argument("--config", required=True, help="Adapter-specific JSON object")

    findings = commands.add_parser("findings", help="Review and manage assessment findings")
    findings_commands = findings.add_subparsers(dest="findings_command", required=True)
    finding_list = findings_commands.add_parser("list", help="List findings")
    finding_list.add_argument("--status", choices=["new", "duplicate", "needs_review",
                                                      "false_positive", "accepted", "confirmed", "rejected"])
    finding_list.add_argument("--severity", choices=sorted(SEVERITIES))
    finding_list.add_argument("--tool", choices=sorted(AUTO_TOOLS))
    finding_list.add_argument("--job-id")
    finding_show = findings_commands.add_parser("show", help="Show finding evidence and provenance")
    finding_show.add_argument("finding_id")
    finding_review = findings_commands.add_parser("review", help="Move a finding into human review")
    finding_review.add_argument("finding_id")
    finding_review.add_argument("--reviewer", required=True)
    finding_review.add_argument("--notes", required=True)
    finding_author = findings_commands.add_parser("author", help="Append human-authored report details")
    finding_author.add_argument("finding_id")
    finding_author.add_argument("--author", required=True)
    finding_author.add_argument("--impact")
    finding_author.add_argument("--attack-scenario")
    finding_author.add_argument("--reproduction-step", action="append")
    finding_author.add_argument("--reproduction-evidence", action="append")
    finding_author.add_argument("--remediation")
    finding_validate = findings_commands.add_parser("validate", help="Record a human validation decision")
    finding_validate.add_argument("finding_id")
    finding_validate.add_argument("--status", required=True,
                                  choices=["accepted", "confirmed", "rejected", "false_positive"])
    finding_validate.add_argument("--reviewer", required=True)
    finding_validate.add_argument("--notes", required=True)
    finding_validate.add_argument("--severity", choices=sorted(SEVERITIES))
    finding_validate.add_argument("--justification")
    finding_duplicates = findings_commands.add_parser("duplicates", help="List duplicate links")
    finding_duplicates.add_argument("finding_id", nargs="?")
    findings_commands.add_parser("statistics", help="Summarize status, severity, and confidence")

    reports = commands.add_parser("reports", help="Generate, review, approve, and export reports")
    reports_commands = reports.add_subparsers(dest="reports_command", required=True)
    reports_commands.add_parser("list", help="List report IDs and latest revision states")
    report_generate = reports_commands.add_parser("generate", help="Generate a new report revision from a completed job")
    report_generate.add_argument("job_id")
    for action in ("show", "preview"):
        report_view = reports_commands.add_parser(action, help=f"{action.title()} a report revision")
        report_view.add_argument("report_id")
        report_view.add_argument("--revision", type=int)
    report_approve = reports_commands.add_parser("approve", help="Approve the exact current report revision")
    report_approve.add_argument("report_id")
    report_approve.add_argument("--revision", type=int, required=True)
    report_approve.add_argument("--approver", required=True)
    report_approve.add_argument("--reason", required=True)
    report_export = reports_commands.add_parser("export", help="Export a current approved report locally")
    report_export.add_argument("report_id")
    report_export.add_argument("--output-dir", type=Path, required=True)

    workflow = commands.add_parser("workflow", help="Orchestrate the human-gated end-to-end workflow")
    workflow_commands = workflow.add_subparsers(dest="workflow_command", required=True)
    workflow_start = workflow_commands.add_parser("start", help="Fetch one explicitly supplied policy URL")
    workflow_start.add_argument("--name", required=True)
    workflow_start.add_argument("--program-url", required=True)
    workflow_start.add_argument("--policy-url", required=True)
    workflow_commands.add_parser("list", help="List workflow states and pending gates")
    for action in ("show", "snapshot", "findings", "report"):
        workflow_action = workflow_commands.add_parser(action, help=f"{action.title()} workflow state")
        workflow_action.add_argument("workflow_id")
    attach = workflow_commands.add_parser("attach-policy", help="Attach an imported local policy document")
    attach.add_argument("workflow_id")
    attach.add_argument("policy_id")
    bind = workflow_commands.add_parser("bind-scope", help="Bind the exact human-approved scope snapshot")
    bind.add_argument("workflow_id")
    bind.add_argument("snapshot_id")
    bind.add_argument("--snapshot-hash", required=True)
    workflow_plan = workflow_commands.add_parser("plan", help="Generate a source-analysis plan")
    workflow_plan.add_argument("workflow_id")
    workflow_plan.add_argument("--source-path", type=Path, required=True)
    workflow_plan.add_argument("--select", action="append", choices=sorted(AUTO_TOOLS))
    workflow_plan_approve = workflow_commands.add_parser("approve-plan", help="Approve the exact tool plan")
    workflow_plan_approve.add_argument("workflow_id")
    workflow_plan_approve.add_argument("--plan-hash", required=True)
    workflow_plan_approve.add_argument("--approver", required=True)
    workflow_run = workflow_commands.add_parser("run", help="Run approved assessment tasks through workers")
    workflow_run.add_argument("workflow_id")
    workflow_run.add_argument("--max-tasks", type=int)
    workflow_commands.add_parser("retry-failed", help="Replace a failed job with a new approval-bound job").add_argument("workflow_id")
    workflow_report_approve = workflow_commands.add_parser("approve-report", help="Approve the exact report revision")
    workflow_report_approve.add_argument("workflow_id")
    workflow_report_approve.add_argument("--revision", type=int, required=True)
    workflow_report_approve.add_argument("--approver", required=True)
    workflow_report_approve.add_argument("--reason", required=True)
    workflow_export = workflow_commands.add_parser("export", help="Export an approved report locally")
    workflow_export.add_argument("workflow_id")
    workflow_export.add_argument("--output-dir", type=Path, required=True)

    assessment = commands.add_parser("assessment", help="Plan and run approved local source analysis")
    assessment_commands = assessment.add_subparsers(dest="assessment_command", required=True)
    preview = assessment_commands.add_parser("preview", help="Preview exact tool and scope binding")
    preview.add_argument("job_id")
    preview.add_argument("--tool", choices=sorted(TOOL_SPECS), required=True)
    preview.add_argument("--target", required=True, help="Exact approved TYPE=VALUE target")
    preview.add_argument("--source-path", type=Path)
    assessment_plan = assessment_commands.add_parser("plan", help="Create a reviewable source-analysis plan")
    assessment_plan.add_argument("job_id")
    assessment_plan.add_argument("--source-path", type=Path, required=True)
    assessment_plan.add_argument("--select", action="append", choices=sorted(AUTO_TOOLS))
    assessment_approve = assessment_commands.add_parser("approve", help="Approve the exact complete plan")
    assessment_approve.add_argument("job_id")
    assessment_approve.add_argument("--plan-hash", required=True)
    assessment_approve.add_argument("--approver", required=True)
    for action in ("run", "status", "results"):
        item = assessment_commands.add_parser(action, help=f"{action.title()} an assessment job")
        item.add_argument("job_id")
    return root


def run(args: argparse.Namespace, settings: Settings) -> int:
    if args.command == "intake":
        path = record_program(args.url, args.name, settings.workspace)
        print(path)
    elif args.command == "scope-check":
        manifest = load_manifest(args.manifest)
        assets = verified_allowlist(manifest)
        print(json.dumps({"program": manifest["program"], "verified_allowlist": assets}, indent=2))
    elif args.command == "plan":
        print(json.dumps(make_plan(load_manifest(args.manifest)), indent=2))
    elif args.command == "approve":
        event = record_approval(args.action, args.approver, args.reason, settings.audit_path,
                                args.decision)
        print(json.dumps(event, indent=2))
        if args.action == "active-production":
            print("Approval recorded; Phase 1 does not execute active testing.", file=sys.stderr)
    elif args.command == "evidence":
        path = settings.workspace / "evidence.jsonl"
        print(json.dumps(append_evidence(path, args.source, args.description, args.asset, args.content).__dict__))
    elif args.command == "draft-report":
        print(write_draft(args.findings, args.output, args.program))
    elif args.command == "policy":
        repository = PolicyRepository(settings)
        if args.policy_command == "fetch":
            policy_id, retrieved = fetch_policy(args.url, repository)
            print(json.dumps({"policy_id": policy_id, "status": "retrieved",
                              "original_url": retrieved.original_url,
                              "final_url": retrieved.final_url,
                              "retrieved_at": retrieved.retrieved_at,
                              "http_status": retrieved.http_status,
                              "content_type": retrieved.content_type,
                              "content_sha256": retrieved.content_sha256,
                              "redirect_history": [row.__dict__ for row in retrieved.redirect_history]},
                             indent=2))
        elif args.policy_command == "import":
            try:
                with args.document.open("rb") as stream:
                    content = stream.read(MAX_RESPONSE_BYTES + 1)
            except OSError as exc:
                raise ValidationError(f"Cannot read supplied policy document: {exc}") from exc
            policy_id = repository.record_import(args.source_url, args.content_type, content)
            print(json.dumps({"policy_id": policy_id, "status": "imported",
                              "source_url": args.source_url,
                              "notice": "Imported content is not independently verified."}, indent=2))
        elif args.policy_command == "parse":
            print(json.dumps(parse_stored_policy(repository, args.policy_id), indent=2))
        elif args.policy_command == "review":
            extraction = repository.extraction(args.policy_id)
            visible_text = extraction.pop("visible_policy_text", "")
            print(json.dumps({"retrieval": repository.metadata(args.policy_id),
                              "extraction": extraction,
                              "visible_text_available": bool(visible_text),
                              "notice": "Candidates are unverified; none are authorized targets."}, indent=2))
        elif args.policy_command == "text":
            extraction = repository.extraction(args.policy_id)
            print(extraction.get("visible_policy_text", ""))
        elif args.policy_command == "candidate":
            item = repository.save_candidate_review(args.policy_id, args.candidate_id,
                                                    args.decision, args.note, args.reviewer,
                                                    args.resolve_as)
            print(json.dumps({**item,
                              "authorization": "not_authorized_until_snapshot_approval"}, indent=2))
    elif args.command == "scope":
        repository = PolicyRepository(settings)
        snapshots = ScopeSnapshots(settings, repository)
        if args.scope_command == "snapshot":
            print(json.dumps({**snapshots.create(args.policy_id),
                              "notice": "Snapshot targets are human-reviewed candidates, not authorized "
                                       "until explicit matching approval."}, indent=2))
        elif args.scope_command == "approve":
            targets = []
            for raw_target in args.target:
                if "=" not in raw_target:
                    raise ValidationError("Each --target must use TYPE=VALUE")
                kind, value = raw_target.split("=", 1)
                targets.append({"type": kind, "value": value})
            event = snapshots.approve(args.policy_id, args.snapshot_id, args.snapshot_hash,
                                      args.action, targets, args.approver, args.reason,
                                      args.decision, args.confirm_restrictions,
                                      args.confirm_exclusions)
            print(json.dumps(event, indent=2))
        elif args.scope_command == "show":
            result = snapshots.show(args.policy_id, args.snapshot_id)
            result["notice"] = (
                "Only exact targets in authorized_targets have a current scope-acceptance "
                "approval. This framework record is not independent proof of legal authorization."
            )
            print(json.dumps(result, indent=2))
    elif args.command == "program":
        registry = ProgramRegistry(settings)
        if args.program_command == "add":
            try:
                metadata = json.loads(args.metadata)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"--metadata must be valid JSON: {exc}") from exc
            print(json.dumps(registry.add(args.name, args.url, args.platform,
                                          metadata, args.status), indent=2))
        elif args.program_command == "list":
            print(json.dumps(registry.list(), indent=2))
        elif args.program_command == "show":
            print(json.dumps(registry.show(args.program_id), indent=2))
        elif args.program_command == "update":
            metadata = None
            if args.metadata is not None:
                try:
                    metadata = json.loads(args.metadata)
                except json.JSONDecodeError as exc:
                    raise ValidationError(f"--metadata must be valid JSON: {exc}") from exc
            print(json.dumps(registry.update(args.program_id, name=args.name,
                                             program_url=args.url, platform=args.platform,
                                             status=args.status, metadata=metadata), indent=2))
        elif args.program_command == "policy":
            if args.program_policy_command == "history":
                print(json.dumps(registry.policy_history(args.program_id), indent=2))
            elif args.program_policy_command == "link":
                version = registry.link_policy(args.program_id, args.policy_id)
                output = {"policy_version": version}
                if args.snapshot_id or args.snapshot_hash:
                    if not args.snapshot_id or not args.snapshot_hash:
                        raise ValidationError("--snapshot-id and --snapshot-hash must be supplied together")
                    output["scope_binding"] = registry.link_scope(
                        args.program_id, args.policy_id, args.snapshot_id, args.snapshot_hash)
                print(json.dumps(output, indent=2))
    elif args.command == "job":
        engine = JobEngine(settings)
        if args.job_command == "create":
            print(json.dumps(engine.create(args.program_id, args.snapshot_id,
                                           args.snapshot_hash), indent=2))
        elif args.job_command == "list":
            print(json.dumps(engine.store.list(args.program_id), indent=2))
        elif args.job_command == "show":
            print(json.dumps(engine.store.get(args.job_id), indent=2))
        elif args.job_command == "start":
            print(json.dumps(engine.start(args.job_id), indent=2))
        elif args.job_command == "resume":
            print(json.dumps(engine.resume(args.job_id), indent=2))
        elif args.job_command == "pause":
            print(json.dumps(engine.pause(args.job_id), indent=2))
        elif args.job_command == "cancel":
            print(json.dumps(engine.cancel(args.job_id), indent=2))
        elif args.job_command == "task" and args.job_task_command == "status":
            print(json.dumps(engine.store.task_status(args.job_id, args.task_name), indent=2))
    elif args.command == "worker":
        engine = JobEngine(settings)
        AssessmentPipeline(engine)
        workers = WorkerEngine(engine)
        if args.worker_command == "start":
            print(json.dumps(workers.start(lease_seconds=args.lease_seconds,
                                           poll_seconds=args.poll_seconds,
                                           idle_timeout=args.idle_timeout,
                                           max_tasks=args.max_tasks,
                                           worker_id=args.worker_id), indent=2))
        elif args.worker_command == "status":
            print(json.dumps(workers.status(args.id), indent=2))
        elif args.worker_command == "stop":
            print(json.dumps(workers.request_stop(args.worker_id), indent=2))
    elif args.command == "tool":
        manager = ExecutionManager(settings, ScopeSnapshots(settings))
        if args.tool_command == "list":
            print(json.dumps(manager.inventory(), indent=2))
        elif args.tool_command == "check":
            print(json.dumps(manager.inventory(check=True, tool=args.tool), indent=2))
        elif args.tool_command in {"enable", "disable"}:
            print(json.dumps(manager.enable(args.tool, args.tool_command == "enable"), indent=2))
        elif args.tool_command == "configure":
            try:
                config = json.loads(args.config)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"--config must be valid JSON: {exc}") from exc
            print(json.dumps(manager.configure(args.tool, config), indent=2))
    elif args.command == "assessment":
        engine = JobEngine(settings)
        pipeline = AssessmentPipeline(engine)
        if args.assessment_command == "preview":
            job = engine.store.get(args.job_id)
            if "=" not in args.target:
                raise ValidationError("--target must use TYPE=VALUE")
            kind, value = args.target.split("=", 1)
            manager = ExecutionManager(settings, engine.snapshots)
            print(json.dumps(manager.preview(args.tool, job["policy_id"], job["snapshot_id"],
                                             job["snapshot_hash"], {"type": kind, "value": value},
                                             args.source_path), indent=2))
        elif args.assessment_command == "plan":
            print(json.dumps(pipeline.plan(args.job_id, args.source_path, args.select), indent=2))
        elif args.assessment_command == "approve":
            print(json.dumps(pipeline.approve(args.job_id, args.plan_hash, args.approver), indent=2))
        elif args.assessment_command == "run":
            job = engine.store.get(args.job_id)
            with engine.database.connect() as connection:
                plan_row = connection.execute("SELECT state FROM assessment_plans WHERE job_id=? "
                                              "ORDER BY created_at DESC LIMIT 1", (args.job_id,)).fetchone()
            if plan_row is None or plan_row["state"] not in {"approved", "running"}:
                raise ValidationError("Create and explicitly approve a complete assessment plan before running")
            task_count = sum(task["state"] != "completed" for task in job["tasks"])
            if not task_count:
                raise ValidationError("Approved assessment plan has no selected tools")
            result = WorkerEngine(engine).start(idle_timeout=0.1, max_tasks=task_count,
                                                job_id=args.job_id)
            print(json.dumps({"worker": result, "assessment": pipeline.status(args.job_id)}, indent=2))
        elif args.assessment_command == "status":
            print(json.dumps(pipeline.status(args.job_id), indent=2))
        elif args.assessment_command == "results":
            print(json.dumps(pipeline.results(args.job_id), indent=2))
    elif args.command == "findings":
        finding_registry = FindingRegistry(settings)
        if args.findings_command == "list":
            print(json.dumps(finding_registry.list(status=args.status, severity=args.severity,
                                                   tool=args.tool, job_id=args.job_id), indent=2))
        elif args.findings_command == "show":
            print(json.dumps(finding_registry.show(args.finding_id), indent=2))
        elif args.findings_command == "review":
            print(json.dumps(finding_registry.review(args.finding_id, args.reviewer, args.notes), indent=2))
        elif args.findings_command == "author":
            print(json.dumps(finding_registry.author(
                args.finding_id, args.author, impact=args.impact,
                attack_scenario=args.attack_scenario,
                reproduction_steps=args.reproduction_step,
                reproduction_evidence_ids=args.reproduction_evidence,
                remediation=args.remediation), indent=2))
        elif args.findings_command == "validate":
            print(json.dumps(finding_registry.validate(args.finding_id, args.status, args.reviewer,
                                                       args.notes, args.severity, args.justification), indent=2))
        elif args.findings_command == "duplicates":
            print(json.dumps(finding_registry.duplicates(args.finding_id), indent=2))
        elif args.findings_command == "statistics":
            print(json.dumps(finding_registry.statistics(), indent=2))
    elif args.command == "reports":
        report_manager = ReportManager(settings)
        if args.reports_command == "list":
            print(json.dumps(report_manager.list(), indent=2))
        elif args.reports_command == "generate":
            print(json.dumps(report_manager.generate(args.job_id), indent=2))
        elif args.reports_command == "show":
            print(json.dumps(report_manager.show(args.report_id, args.revision), indent=2))
        elif args.reports_command == "preview":
            print(json.dumps(report_manager.preview(args.report_id, args.revision), indent=2))
        elif args.reports_command == "approve":
            print(json.dumps(report_manager.approve(args.report_id, args.revision,
                                                    args.approver, args.reason), indent=2))
        elif args.reports_command == "export":
            print(json.dumps(report_manager.export(args.report_id, args.output_dir), indent=2))
    elif args.command == "workflow":
        workflow_manager = WorkflowManager(settings)
        if args.workflow_command == "start":
            print(json.dumps(workflow_manager.start(args.name, args.program_url, args.policy_url), indent=2))
        elif args.workflow_command == "list":
            print(json.dumps(workflow_manager.list(), indent=2))
        elif args.workflow_command == "show":
            print(json.dumps(workflow_manager.show(args.workflow_id), indent=2))
        elif args.workflow_command == "attach-policy":
            print(json.dumps(workflow_manager.attach_policy(args.workflow_id, args.policy_id), indent=2))
        elif args.workflow_command == "snapshot":
            print(json.dumps(workflow_manager.create_snapshot(args.workflow_id), indent=2))
        elif args.workflow_command == "bind-scope":
            print(json.dumps(workflow_manager.bind_scope(args.workflow_id, args.snapshot_id,
                                                         args.snapshot_hash), indent=2))
        elif args.workflow_command == "plan":
            print(json.dumps(workflow_manager.plan(args.workflow_id, args.source_path, args.select), indent=2))
        elif args.workflow_command == "approve-plan":
            print(json.dumps(workflow_manager.approve_plan(args.workflow_id, args.plan_hash,
                                                           args.approver), indent=2))
        elif args.workflow_command == "run":
            print(json.dumps(workflow_manager.run(args.workflow_id, max_tasks=args.max_tasks), indent=2))
        elif args.workflow_command == "retry-failed":
            print(json.dumps(workflow_manager.retry_failed(args.workflow_id), indent=2))
        elif args.workflow_command == "findings":
            print(json.dumps(workflow_manager.findings(args.workflow_id), indent=2))
        elif args.workflow_command == "report":
            print(json.dumps(workflow_manager.generate_report(args.workflow_id), indent=2))
        elif args.workflow_command == "approve-report":
            print(json.dumps(workflow_manager.approve_report(
                args.workflow_id, args.revision, args.approver, args.reason), indent=2))
        elif args.workflow_command == "export":
            print(json.dumps(workflow_manager.export_report(args.workflow_id, args.output_dir), indent=2))
    return 0


def main() -> None:
    args = parser().parse_args()
    configure_logging(args.log_level)
    settings = Settings.load(args.workspace)
    try:
        if args.command == "plan":
            require_action("passive-recon")
        raise_code = run(args, settings)
    except FrameworkError as exc:
        logger.error("%s", exc)
        raise SystemExit(2) from exc
    raise SystemExit(raise_code)


if __name__ == "__main__":
    main()
