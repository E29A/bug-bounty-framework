import json
import subprocess

import pytest

from conftest import MockSandbox

from bbf.errors import SafetyError, ValidationError
from bbf.findings import FindingRegistry
from bbf.jobs import JobEngine
from bbf.pipeline import AssessmentPipeline
from bbf.reporting import ReportManager
from bbf.tools import ExecutionManager
from bbf.workers import WorkerEngine
from test_workers_tools import approved_source_project


def _completed_job(tmp_path, monkeypatch):
    settings, snapshots, program, snapshot, _, project = approved_source_project(tmp_path)
    (project / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setattr("bbf.tools.shutil.which", lambda _name: "/mock/semgrep")

    def runner(command, **kwargs):
        if "--version" in command:
            output = "Semgrep 9.0"
        else:
            output = json.dumps({"results": [{
                "check_id": "python.authz", "path": "src/app.py", "start": {"line": 21},
                "extra": {"message": "Authorization check is missing on this path.",
                           "severity": "HIGH", "confidence": "MEDIUM"},
            }]})
        return subprocess.CompletedProcess(command, 0, output, "")

    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    manager = ExecutionManager(settings, snapshots, sandbox=MockSandbox(runner))
    manager.configure("semgrep", {"rules_file": "rules.yml"})
    manager.enable("semgrep", True)
    pipeline = AssessmentPipeline(engine, manager)
    plan = pipeline.plan(job["job_id"], project, ["semgrep"])
    pipeline.approve(job["job_id"], plan["plan_hash"], "Reviewer")
    WorkerEngine(engine).start(max_tasks=3, poll_seconds=0.05,
                               worker_id="report-worker", job_id=job["job_id"])
    return settings, engine, program, snapshot, job, pipeline


def test_report_content_approval_export_and_revision_invalidation(tmp_path, monkeypatch, allow_mock_sandbox):
    settings, engine, program, snapshot, job, _ = _completed_job(tmp_path, monkeypatch)
    findings = FindingRegistry(settings)
    finding = findings.list(job_id=job["job_id"])[0]
    findings.review(finding["finding_id"], "Reviewer", "Reviewed the affected path")
    findings.validate(finding["finding_id"], "accepted", "Reviewer", "Accepted after review")
    findings.validate(finding["finding_id"], "confirmed", "Reviewer", "Confirmed manually")

    reports = ReportManager(settings, engine.database)
    first = reports.generate(job["job_id"])
    report_id = first["summary"]["report_id"]
    assert first["summary"]["revision"] == 1
    assert first["data"]["program"]["program_id"] == program["program_id"]
    assert first["data"]["scope"]["snapshot_id"] == snapshot["snapshot"]["snapshot_id"]
    assert first["data"]["scope"]["snapshot_hash"] == job["snapshot_hash"]
    reported = first["data"]["findings"][0]
    assert reported["classification"] == "Confirmed"
    assert reported["provenance"]["execution_id"]
    assert reported["provenance"]["tool_version"] == "Semgrep 9.0"
    assert reported["evidence"]["integrity_matches"] is True
    assert reported["reproduction_steps"] == []
    assert "impact" in reported["missing_information"]
    assert "attack_scenario" in reported["missing_information"]
    assert "specific_remediation" in reported["missing_information"]
    assert "No reproduction steps" in first["markdown"]
    assert "**Confirmed**" in first["markdown"]
    assert "does not submit" in first["markdown"]

    approved = reports.approve(report_id, 1, "Approver", "Reviewed exact report revision")
    assert approved["ready_for_submission"] is True
    exported = reports.export(report_id, tmp_path / "export")
    exported_json = json.loads(__import__("pathlib").Path(exported["json"]).read_text())
    assert exported_json["report"]["state"] == "approved"
    assert exported_json["report"]["approval"]["approver"] == "Approver"
    assert exported["submission"] == "not_submitted; manual submission required"

    raw_path = settings.workspace / first["data"]["findings"][0]["evidence"]["raw_output_reference"]
    raw_path.write_text(raw_path.read_text() + "tampered", encoding="utf-8")
    stale = reports.preview(report_id)
    assert stale["summary"]["state"] == "invalidated"
    assert stale["summary"]["fresh"] is False
    with pytest.raises(SafetyError, match="approved report revision"):
        reports.export(report_id, tmp_path / "stale-export")

    second = reports.generate(job["job_id"])
    assert second["summary"]["report_id"] == report_id
    assert second["summary"]["revision"] == 2
    assert [item["state"] for item in second["revision_history"]] == ["invalidated", "draft"]
    assert second["data"]["findings"][0]["evidence"]["integrity_matches"] is False
    assert "evidence_integrity_verification" in second["data"]["findings"][0]["missing_information"]
    reports.approve(report_id, 2, "Approver", "Reviewed regenerated evidence reference")

    findings.review(finding["finding_id"], "Reviewer", "Reopened after additional review")
    changed = reports.show(report_id)
    assert changed["summary"]["state"] == "invalidated"
    assert changed["summary"]["fresh"] is False
    third = reports.generate(job["job_id"])
    assert third["summary"]["revision"] == 3
    assert reports.list()[0]["latest_revision"] == 3


def test_report_generation_rejects_incomplete_jobs(tmp_path):
    from bbf.config import Settings

    reports = ReportManager(Settings.load(str(tmp_path / "workspace")))
    with pytest.raises(ValidationError, match="does not exist"):
        reports.generate("missing-job")
