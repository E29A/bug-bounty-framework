import hashlib
import subprocess

import pytest

from conftest import MockSandbox

from bbf.config import Settings
from bbf.errors import SafetyError
from bbf.findings import FindingRegistry
from bbf.jobs import JobEngine
from bbf.policy.retrieval import RetrievedPolicy
from bbf.policy.snapshots import ScopeSnapshots
from bbf.tools import ExecutionManager
from bbf.workflow import WorkflowManager
from test_workers_tools import approved_source_project


class LocalPolicy:
    def fetch(self, url):
        assert url == "https://policy.example/program"
        content = b"In scope repository: https://github.com/acme/project"
        return RetrievedPolicy(url, url, "2026-12-16T00:00:00+00:00", 200, "text/plain",
                              hashlib.sha256(content).hexdigest(), content,
                              content.decode(), ())


def test_workflow_full_local_gated_path_with_report_authoring(tmp_path, monkeypatch, allow_mock_sandbox):
    settings = Settings.load(str(tmp_path / "workspace"))
    snapshots = ScopeSnapshots(settings)
    monkeypatch.setattr("bbf.tools.shutil.which", lambda _name: "/mock/semgrep")

    def runner(command, **kwargs):
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, "Semgrep 9.2", "")
        output = '{"results":[{"check_id":"python.authz","path":"src/app.py",' \
                 '"start":{"line":14},"extra":{"message":"Missing authorization check",' \
                 '"severity":"HIGH","confidence":"MEDIUM"}}]}'
        return subprocess.CompletedProcess(command, 0, output, "")

    tools = ExecutionManager(settings, snapshots, sandbox=MockSandbox(runner))
    workflow = WorkflowManager(settings, tool_manager=tools)
    started = workflow.start("Example", "https://platform.example/program",
                             "https://policy.example/program", LocalPolicy())
    workflow_id = started["workflow_id"]
    assert started["state"] == "policy_review"
    assert len(started["policy_candidates"]) == 1
    policy_id = started["policy_id"]
    candidate = started["policy_candidates"][0]
    workflow.policies.save_candidate_review(policy_id, candidate["candidate_id"],
                                            "accepted", "Verified listed repository", "Reviewer")
    pending_snapshot = workflow.create_snapshot(workflow_id)
    snapshot_id = pending_snapshot["snapshot"]["snapshot"]["snapshot_id"]
    snapshot_hash = pending_snapshot["snapshot"]["snapshot_sha256"]
    target = {"type": "repository", "value": "https://github.com/acme/project"}
    with pytest.raises(SafetyError, match="human-approved"):
        workflow.bind_scope(workflow_id, snapshot_id, snapshot_hash)
    workflow.snapshots.approve(policy_id, snapshot_id, snapshot_hash, "scope-acceptance",
                               [target], "Reviewer", "Reviewed exact repository",
                               reviewed_restrictions=True, reviewed_exclusions=True)
    registered = workflow.bind_scope(workflow_id, snapshot_id, snapshot_hash)
    job_id = registered["job"]["job_id"]

    source = tmp_path / "checkout"
    (source / ".git").mkdir(parents=True)
    (source / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/acme/project.git\n', encoding="utf-8")
    (source / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    (source / "app.py").write_text("def handler(): pass\n", encoding="utf-8")
    tools.configure("semgrep", {"rules_file": "rules.yml"})
    tools.enable("semgrep", True)
    proposed = workflow.plan(workflow_id, source, ["semgrep"])
    plan_hash = proposed["assessment_plan"]["plan_hash"]
    with pytest.raises(SafetyError, match="Exact assessment plan requires human approval"):
        workflow.run(workflow_id)
    with pytest.raises(SafetyError, match="Plan hash does not match"):
        workflow.approve_plan(workflow_id, "0" * 64, "Reviewer")
    with pytest.raises(SafetyError, match="source-analysis scope approval"):
        workflow.approve_plan(workflow_id, plan_hash, "Reviewer")
    workflow.snapshots.approve(policy_id, snapshot_id, snapshot_hash, "source-analysis",
                               [target], "Reviewer", "Approved local source analysis",
                               reviewed_restrictions=True, reviewed_exclusions=True)
    approved = workflow.approve_plan(workflow_id, plan_hash, "Reviewer")
    assert approved["pending_approval"] is None
    executed = workflow.run(workflow_id)
    assert executed["workflow"]["job"]["state"] == "completed"
    finding = workflow.findings(workflow_id)[0]
    assert finding["status"] == "new"

    finding_registry = FindingRegistry(settings)
    finding_registry.review(finding["finding_id"], "Reviewer", "Reviewed source path")
    finding_registry.validate(finding["finding_id"], "accepted", "Reviewer",
                              "Accepted after manual review")
    finding_registry.validate(finding["finding_id"], "confirmed", "Reviewer",
                              "Confirmed after manual validation")
    authored = finding_registry.author(
        finding["finding_id"], "Security Reviewer", impact="An unauthorized user may reach protected code.",
        attack_scenario="An unauthenticated caller invokes the affected route.",
        reproduction_steps=["Send the documented request to the local test fixture."],
        reproduction_evidence_ids=[finding_registry.show(finding["finding_id"])["evidence_ref"]],
        remediation="Enforce authorization before invoking the handler.")
    assert authored["authored_content"]["revision"] == 1
    report_result = workflow.generate_report(workflow_id)
    report = report_result["report"]
    item = report["data"]["findings"][0]
    assert item["impact"].startswith("An unauthorized user")
    assert item["reproduction_steps"]
    assert item["authored_content"]["author"] == "Security Reviewer"
    report_id = report["summary"]["report_id"]
    with pytest.raises(SafetyError, match="human-approved"):
        workflow.reports.export(report_id, tmp_path / "unapproved")
    workflow.approve_report(workflow_id, report["summary"]["revision"],
                            "Approver", "Reviewed exact report")

    finding_registry.author(finding["finding_id"], "Security Reviewer",
                            remediation="Apply the validated authorization check.")
    invalidated = workflow.show(workflow_id)
    assert invalidated["report"]["state"] == "invalidated"
    with pytest.raises(SafetyError):
        workflow.export_report(workflow_id, tmp_path / "invalidated")
    new_report = workflow.generate_report(workflow_id)["report"]
    assert new_report["summary"]["revision"] == 2
    workflow.approve_report(workflow_id, 2, "Approver", "Reviewed revised authored details")
    exported = workflow.export_report(workflow_id, tmp_path / "approved-export")
    assert exported["export"]["submission"] == "not_submitted; manual submission required"
    assert exported["workflow"]["state"] == "completed"
    assert exported["workflow"]["job"]["job_id"] == job_id


def test_workflow_retries_failed_job_only_as_new_unapproved_job(tmp_path):
    settings, snapshots, program, snapshot, _, _ = approved_source_project(tmp_path)
    workflow = WorkflowManager(settings)
    jobs = JobEngine(settings, snapshots=snapshots)
    job = jobs.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                      snapshot["snapshot_sha256"])
    jobs.store.transition(job["job_id"], "running")
    jobs.store.transition(job["job_id"], "failed", error="mock tool failure")
    with workflow.database.connect() as connection:
        connection.execute("INSERT INTO workflows(workflow_id,name,program_url,policy_url,policy_id,"
                           "snapshot_id,snapshot_hash,program_id,job_id,state,created_at,updated_at) "
                           "VALUES('wf-test','Test','https://example.test','https://policy.example.test',?,?,?,?,?,"
                           "'failed_tasks','now','now')",
                           (snapshot["snapshot"]["policy_id"], snapshot["snapshot"]["snapshot_id"],
                            snapshot["snapshot_sha256"], program["program_id"], job["job_id"]))
    retried = workflow.retry_failed("wf-test")
    assert retried["job"]["job_id"] != job["job_id"]
    assert retried["job"]["state"] == "pending"
    assert retried["plan"] is None
    with pytest.raises(SafetyError, match="plan are required"):
        workflow.run("wf-test")
