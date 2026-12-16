"""Human-gated end-to-end orchestration for the existing workflow services."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

from bbf.config import Settings
from bbf.database import StateDatabase
from bbf.errors import SafetyError, ValidationError
from bbf.findings import FindingRegistry
from bbf.jobs import JobEngine
from bbf.models import utc_now
from bbf.pipeline import AssessmentPipeline
from bbf.policy.repository import PolicyRepository
from bbf.policy.retrieval import PolicyRetriever
from bbf.policy.service import fetch_policy, parse_stored_policy
from bbf.policy.snapshots import ScopeSnapshots
from bbf.registry import ProgramRegistry
from bbf.reporting import ReportManager
from bbf.tools import ExecutionManager
from bbf.workers import WorkerEngine


class WorkflowManager:
    """Coordinates existing phases without making scope, plan, or report decisions."""

    def __init__(self, settings: Settings, database: StateDatabase | None = None,
                 tool_manager: ExecutionManager | None = None) -> None:
        self.settings = settings
        self.database = database or StateDatabase(settings.database_path)
        self.policies = PolicyRepository(settings)
        self.snapshots = ScopeSnapshots(settings, self.policies)
        self.programs = ProgramRegistry(settings, self.database, self.policies, self.snapshots)
        self.jobs = JobEngine(settings, self.programs, self.snapshots, self.database)
        self.tools = tool_manager or ExecutionManager(settings, self.snapshots)
        self.pipeline = AssessmentPipeline(self.jobs, self.tools)
        self._findings = FindingRegistry(settings, self.database)
        self.reports = ReportManager(settings, self.database)

    def start(self, name: str, program_url: str, policy_url: str,
              retriever: PolicyRetriever | None = None) -> dict[str, Any]:
        if not name.strip():
            raise ValidationError("Workflow program name is required")
        # Program URLs remain metadata. The policy URL is separately supplied
        # and is the only URL fetched by this operation.
        from bbf.intake import validate_http_url

        validate_http_url(program_url, "Program URL")
        validate_http_url(policy_url, "Explicit policy URL")
        workflow_id = str(uuid4())
        timestamp = utc_now()
        with self.database.connect() as connection:
            connection.execute("INSERT INTO workflows(workflow_id,name,program_url,policy_url,state,created_at,updated_at) "
                               "VALUES(?,?,?,?,?,?,?)",
                               (workflow_id, name.strip(), program_url, policy_url,
                                "retrieving_policy", timestamp, timestamp))
            self._event(connection, workflow_id, "workflow_started",
                        {"program_url": program_url, "policy_url": policy_url})
        try:
            policy_id, _ = fetch_policy(policy_url, self.policies, retriever)
            extraction = parse_stored_policy(self.policies, policy_id)
        except Exception as exc:
            with self.database.connect() as connection:
                connection.execute("UPDATE workflows SET state='policy_retrieval_failed',updated_at=? "
                                   "WHERE workflow_id=?", (utc_now(), workflow_id))
                self._event(connection, workflow_id, "policy_retrieval_failed",
                            {"error": f"{type(exc).__name__}: {exc}"})
            return self.show(workflow_id)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET policy_id=?,state='policy_review',updated_at=? "
                               "WHERE workflow_id=?", (policy_id, utc_now(), workflow_id))
            self._event(connection, workflow_id, "policy_retrieved_and_parsed",
                        {"policy_id": policy_id, "candidate_count": len(extraction["candidates"])})
        return self.show(workflow_id)

    def attach_policy(self, workflow_id: str, policy_id: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if workflow["snapshot_id"] or workflow["program_id"]:
            raise SafetyError("A policy cannot be replaced after scope binding has begun")
        extraction = parse_stored_policy(self.policies, policy_id)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET policy_id=?,state='policy_review',updated_at=? "
                               "WHERE workflow_id=?", (policy_id, utc_now(), workflow_id))
            self._event(connection, workflow_id, "policy_attached",
                        {"policy_id": policy_id, "candidate_count": len(extraction["candidates"])})
        return self.show(workflow_id)

    def create_snapshot(self, workflow_id: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["policy_id"]:
            raise SafetyError("Retrieve or attach a policy before creating a snapshot")
        snapshot = self.snapshots.create(workflow["policy_id"])
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET snapshot_id=?,snapshot_hash=?,state='scope_approval',updated_at=? "
                               "WHERE workflow_id=?",
                               (snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                                utc_now(), workflow_id))
            self._event(connection, workflow_id, "scope_snapshot_created",
                        {"snapshot_id": snapshot["snapshot"]["snapshot_id"],
                         "snapshot_hash": snapshot["snapshot_sha256"]})
        return self.show(workflow_id)

    def bind_scope(self, workflow_id: str, snapshot_id: str, snapshot_hash: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if workflow["policy_id"] is None:
            raise SafetyError("Workflow has no policy document")
        if (workflow["snapshot_id"] != snapshot_id or workflow["snapshot_hash"] != snapshot_hash):
            raise SafetyError("Snapshot reference does not match the workflow's pending snapshot")
        view = self.snapshots.show(workflow["policy_id"], snapshot_id)
        if view["snapshot_sha256"] != snapshot_hash or view["scope_approval_state"] != "approved":
            raise SafetyError("A human-approved exact scope snapshot is required before program registration")
        program = self.programs.add(workflow["name"], workflow["program_url"])
        self.programs.link_policy(program["program_id"], workflow["policy_id"])
        self.programs.link_scope(program["program_id"], workflow["policy_id"], snapshot_id, snapshot_hash)
        job = self.jobs.create(program["program_id"], snapshot_id, snapshot_hash)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET program_id=?,job_id=?,state='assessment_plan',updated_at=? "
                               "WHERE workflow_id=?", (program["program_id"], job["job_id"],
                                                        utc_now(), workflow_id))
            self._event(connection, workflow_id, "approved_scope_bound",
                        {"program_id": program["program_id"], "job_id": job["job_id"],
                         "snapshot_id": snapshot_id, "snapshot_hash": snapshot_hash})
        return self.show(workflow_id)

    def plan(self, workflow_id: str, source_path: Path,
             selected_tools: list[str] | None = None) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["job_id"]:
            raise SafetyError("Approve and bind scope before creating an assessment plan")
        plan = self.pipeline.plan(workflow["job_id"], source_path, selected_tools)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET plan_hash=?,state='plan_approval',updated_at=? "
                               "WHERE workflow_id=?", (plan["plan_hash"], utc_now(), workflow_id))
            self._event(connection, workflow_id, "assessment_plan_created",
                        {"plan_hash": plan["plan_hash"], "plan_id": plan["plan_id"],
                         "tools": [item["name"] for item in plan["tools"]]})
        return {"workflow": self.show(workflow_id), "assessment_plan": plan}

    def approve_plan(self, workflow_id: str, plan_hash: str, approver: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if plan_hash != workflow["plan_hash"]:
            raise SafetyError("Plan hash does not match the workflow's current plan")
        job = self.jobs.store.get(workflow["job_id"])
        snapshot = self.snapshots.load(job["policy_id"], job["snapshot_id"])["snapshot"]
        repositories = [target for target in snapshot["targets"] if target["type"] == "repository"]
        if len(repositories) != 1 or not self.snapshots.is_authorized(
                job["policy_id"], job["snapshot_id"], job["snapshot_hash"],
                "source-analysis", repositories[0]["type"], repositories[0]["value"]):
            raise SafetyError("Explicit source-analysis scope approval for the exact repository is required")
        decision = self.pipeline.approve(job["job_id"], plan_hash, approver)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET state='assessment_execution',updated_at=? WHERE workflow_id=?",
                               (utc_now(), workflow_id))
            self._event(connection, workflow_id, "assessment_plan_approved", decision)
        return self.show(workflow_id)

    def run(self, workflow_id: str, *, max_tasks: int | None = None) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["job_id"] or not workflow["plan_hash"]:
            raise SafetyError("Assessment job and reviewed plan are required before worker execution")
        with self.database.connect() as connection:
            plan = connection.execute("SELECT state FROM assessment_plans WHERE job_id=? AND plan_hash=?",
                                      (workflow["job_id"], workflow["plan_hash"])).fetchone()
        if plan is None or plan["state"] not in {"approved", "running"}:
            raise SafetyError("Exact assessment plan requires human approval before execution")
        job = self.jobs.store.get(workflow["job_id"])
        if job["state"] in {"failed", "cancelled", "awaiting_approval"}:
            raise SafetyError(f"Job state {job['state']} requires review before it can run")
        binding = self.programs.current_binding(job["program_id"], job["snapshot_id"], job["snapshot_hash"])
        if binding["policy_id"] != job["policy_id"]:
            raise SafetyError("Policy version changed; start a new workflow and approve its scope and plan")
        scope = self.snapshots.show(job["policy_id"], job["snapshot_id"])
        repositories = [target for target in scope["snapshot"]["targets"] if target["type"] == "repository"]
        if (scope["scope_approval_state"] != "approved" or len(repositories) != 1
                or not self.snapshots.is_authorized(job["policy_id"], job["snapshot_id"],
                                                   job["snapshot_hash"], "source-analysis",
                                                   repositories[0]["type"], repositories[0]["value"])):
            raise SafetyError("Scope or source-analysis approval changed; renew the exact approvals before running")
        outstanding = sum(task["state"] != "completed" for task in job["tasks"])
        if max_tasks is not None:
            if max_tasks < 1:
                raise ValidationError("--max-tasks must be positive")
            outstanding = min(outstanding, max_tasks)
        if outstanding < 1:
            return self.show(workflow_id)
        worker = WorkerEngine(self.jobs).start(max_tasks=outstanding, idle_timeout=0.1,
                                               job_id=workflow["job_id"])
        with self.database.connect() as connection:
            self._event(connection, workflow_id, "worker_run_finished",
                        {"worker_id": worker["worker_id"], "worker_state": worker["state"],
                         "job_state": self.jobs.store.get(workflow["job_id"])["state"]})
        return {"workflow": self.show(workflow_id), "worker": worker}

    def retry_failed(self, workflow_id: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["job_id"]:
            raise SafetyError("Workflow has no failed assessment job")
        previous = self.jobs.store.get(workflow["job_id"])
        if previous["state"] != "failed":
            raise SafetyError("Only a failed job can be retried as a new job")
        binding = self.programs.current_binding(previous["program_id"], previous["snapshot_id"],
                                               previous["snapshot_hash"])
        if binding["policy_id"] != previous["policy_id"]:
            raise SafetyError("Policy changed; start a new workflow to renew scope authorization")
        new_job = self.jobs.create(previous["program_id"], previous["snapshot_id"],
                                   previous["snapshot_hash"])
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET job_id=?,plan_hash=NULL,report_id=NULL,"
                               "state='assessment_plan',updated_at=? WHERE workflow_id=?",
                               (new_job["job_id"], utc_now(), workflow_id))
            self._event(connection, workflow_id, "failed_job_replaced",
                        {"previous_job_id": previous["job_id"], "new_job_id": new_job["job_id"],
                         "note": "New plan and human approvals are required; no failed tool is rerun automatically"})
        return self.show(workflow_id)

    def findings(self, workflow_id: str) -> list[dict[str, Any]]:
        workflow = self._get(workflow_id)
        if not workflow["job_id"]:
            raise SafetyError("Workflow has no assessment job yet")
        return self._findings.list(job_id=workflow["job_id"])

    def generate_report(self, workflow_id: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["job_id"]:
            raise SafetyError("Workflow has no assessment job")
        job = self.jobs.store.get(workflow["job_id"])
        if job["state"] != "completed":
            raise SafetyError("Assessment job must be completed before report generation")
        unreviewed = [item["finding_id"] for item in self._findings.list(job_id=workflow["job_id"])
                      if item["status"] in {"new", "needs_review"}]
        if unreviewed:
            raise SafetyError("Review every finding before report generation: " + ", ".join(unreviewed))
        report = self.reports.generate(workflow["job_id"])
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET report_id=?,state='report_approval',updated_at=? "
                               "WHERE workflow_id=?", (report["summary"]["report_id"],
                                                        utc_now(), workflow_id))
            self._event(connection, workflow_id, "report_revision_generated",
                        {"report_id": report["summary"]["report_id"],
                         "revision": report["summary"]["revision"],
                         "content_sha256": report["summary"]["content_sha256"]})
        return {"workflow": self.show(workflow_id), "report": report}

    def approve_report(self, workflow_id: str, revision: int, approver: str,
                       reason: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["report_id"]:
            raise SafetyError("Generate a report revision before approval")
        result = self.reports.approve(workflow["report_id"], revision, approver, reason)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET state='report_export',updated_at=? WHERE workflow_id=?",
                               (utc_now(), workflow_id))
            self._event(connection, workflow_id, "report_approved", result)
        return self.show(workflow_id)

    def export_report(self, workflow_id: str, output_dir: Path) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        if not workflow["report_id"]:
            raise SafetyError("Workflow has no report to export")
        exported = self.reports.export(workflow["report_id"], output_dir)
        with self.database.connect() as connection:
            connection.execute("UPDATE workflows SET state='completed',updated_at=? WHERE workflow_id=?",
                               (utc_now(), workflow_id))
            self._event(connection, workflow_id, "approved_report_exported", exported)
        return {"workflow": self.show(workflow_id), "export": exported}

    def list(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            ids = [row["workflow_id"] for row in connection.execute(
                "SELECT workflow_id FROM workflows ORDER BY created_at").fetchall()]
        return [self.show(identifier) for identifier in ids]

    def show(self, workflow_id: str) -> dict[str, Any]:
        workflow = self._get(workflow_id)
        candidates = self.policies.extraction(workflow["policy_id"]) if workflow["policy_id"] else None
        snapshot = (self.snapshots.show(workflow["policy_id"], workflow["snapshot_id"])
                    if workflow["policy_id"] and workflow["snapshot_id"] else None)
        job = self.jobs.store.get(workflow["job_id"]) if workflow["job_id"] else None
        plan = None
        if workflow["job_id"]:
            with self.database.connect() as connection:
                row = connection.execute("SELECT plan_hash,state,created_at,plan_json FROM assessment_plans "
                                         "WHERE job_id=? ORDER BY created_at DESC LIMIT 1",
                                         (workflow["job_id"],)).fetchone()
            if row:
                plan_json = json.loads(row["plan_json"])
                plan = {"plan_hash": row["plan_hash"], "state": row["state"],
                        "created_at": row["created_at"],
                        "selected_tools": [item["name"] for item in plan_json["tools"]],
                        "snapshot_hash": plan_json["snapshot_hash"]}
        report = self.reports.show(workflow["report_id"])["summary"] if workflow["report_id"] else None
        next_step = self._next_step(workflow, snapshot, job, plan, report, candidates)
        with self.database.connect() as connection:
            events = connection.execute("SELECT * FROM workflow_events WHERE workflow_id=? "
                                        "ORDER BY timestamp,event_id", (workflow_id,)).fetchall()
        return {"workflow_id": workflow_id, "name": workflow["name"],
                "program_url": workflow["program_url"], "explicit_policy_url": workflow["policy_url"],
                "policy_id": workflow["policy_id"], "policy_candidates": candidates.get("candidates", [])
                if candidates else [], "snapshot": snapshot, "program_id": workflow["program_id"],
                "job": {"job_id": job["job_id"], "state": job["state"],
                        "tasks": job["tasks"], "error": job["error"]} if job else None,
                "plan": plan, "report": report, "state": next_step["state"],
                "pending_approval": next_step["approval"], "next_action": next_step["action"],
                "events": [{**dict(row), "details": json.loads(row["details_json"])} for row in events]}

    def _next_step(self, workflow: dict[str, Any], snapshot: dict[str, Any] | None,
                   job: dict[str, Any] | None, plan: dict[str, Any] | None,
                   report: dict[str, Any] | None, candidates: dict[str, Any] | None) -> dict[str, Any]:
        if not workflow["policy_id"]:
            return {"state": workflow["state"], "approval": None, "action": "attach or retrieve an explicit policy URL"}
        if not workflow["snapshot_id"]:
            return {"state": "policy_review", "approval": None,
                    "action": "review every policy candidate, then create a scope snapshot"}
        if snapshot and snapshot["scope_approval_state"] != "approved":
            return {"state": "scope_approval", "approval": {"type": "scope-acceptance",
                    "snapshot_hash": workflow["snapshot_hash"]},
                    "action": "review restrictions and exclusions, then explicitly approve exact targets"}
        if not workflow["job_id"]:
            return {"state": "scope_registration", "approval": None,
                    "action": "bind the approved snapshot to a registered program and job"}
        if plan is None:
            return {"state": "assessment_plan", "approval": None,
                    "action": "inspect local source and generate a tool selection plan"}
        if plan["state"] == "draft":
            return {"state": "plan_approval", "approval": {"type": "assessment-plan",
                    "plan_hash": plan["plan_hash"], "tools": plan["selected_tools"]},
                    "action": "approve source-analysis scope and this exact complete tool plan"}
        if job and job["state"] == "failed":
            return {"state": "failed_tasks", "approval": None,
                    "action": "inspect failed task logs; retry as a new job, then create and approve a new plan"}
        if job and plan["state"] in {"approved", "running"}:
            try:
                binding = self.programs.current_binding(job["program_id"], job["snapshot_id"],
                                                        job["snapshot_hash"])
                scope_ok = binding["policy_id"] == job["policy_id"]
                snapshot_data = self.snapshots.load(job["policy_id"], job["snapshot_id"])["snapshot"]
                repos = [item for item in snapshot_data["targets"] if item["type"] == "repository"]
                source_ok = len(repos) == 1 and self.snapshots.is_authorized(
                    job["policy_id"], job["snapshot_id"], job["snapshot_hash"],
                    "source-analysis", repos[0]["type"], repos[0]["value"])
            except (SafetyError, ValidationError):
                scope_ok = source_ok = False
            if not scope_ok or not source_ok:
                return {"state": "scope_reapproval", "approval": {"type": "scope-and-plan"},
                        "action": "policy, scope, or action approval changed; start a new workflow to renew approval"}
        if job and job["state"] != "completed":
            return {"state": "assessment_execution", "approval": None,
                    "action": "run or inspect worker tasks; failed or held tasks require review"}
        if job:
            pending = [row for row in self._findings.list(job_id=job["job_id"])
                       if row["status"] in {"new", "needs_review"}]
            if pending:
                return {"state": "finding_review", "approval": None,
                        "action": "review and disposition every finding before report generation"}
        if not workflow["report_id"]:
            return {"state": "report_generation", "approval": None,
                    "action": "generate a report revision from the reviewed findings"}
        if report and report["state"] in {"draft", "invalidated"}:
            action = "regenerate the invalidated report" if report["state"] == "invalidated" else "review and approve the exact report revision"
            return {"state": "report_approval", "approval": {"type": "report-revision",
                    "revision": report["revision"], "content_sha256": report["content_sha256"]},
                    "action": action}
        if report and report["state"] == "approved" and report["ready_for_submission"]:
            if workflow["state"] == "completed":
                return {"state": "completed", "approval": None,
                        "action": "workflow complete; report was exported locally, never submitted"}
            return {"state": "report_export", "approval": None,
                    "action": "export approved local report files; submit manually if appropriate"}
        if workflow["state"] == "completed":
            return {"state": "completed", "approval": None,
                    "action": "workflow complete; report was exported locally, never submitted"}
        return {"state": "report_approval", "approval": None,
                "action": "inspect report freshness and approval state"}

    def _get(self, workflow_id: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM workflows WHERE workflow_id=?", (workflow_id,)).fetchone()
        if row is None:
            raise ValidationError(f"Workflow {workflow_id} does not exist")
        return dict(row)

    @staticmethod
    def _event(connection: sqlite3.Connection, workflow_id: str, event: str,
               details: dict[str, Any]) -> None:
        connection.execute("INSERT INTO workflow_events VALUES(?,?,?,?,?)",
                           (str(uuid4()), workflow_id, event,
                            json.dumps(details, sort_keys=True), utc_now()))
