import json
import subprocess
from uuid import uuid4

import pytest

from conftest import MockSandbox

from bbf.errors import SafetyError
from bbf.findings import FindingRegistry
from bbf.jobs import JobEngine
from bbf.pipeline import AssessmentPipeline, normalize_findings
from bbf.tools import ExecutionManager
from bbf.workers import WorkerEngine
from test_workers_tools import approved_source_project


def test_pipeline_plan_approval_worker_run_results_and_provenance(tmp_path, monkeypatch, allow_mock_sandbox):
    settings, snapshots, program, snapshot, target, project = approved_source_project(tmp_path)
    (project / "rules.yml").write_text("rules: []\n", encoding="utf-8")

    def runner(command, **kwargs):
        if "--version" in command:
            return subprocess.CompletedProcess(command, 0, "Semgrep 9.0", "")
        return subprocess.CompletedProcess(command, 0, json.dumps({"results": [
            {"check_id": "python.test", "path": "app.py", "start": {"line": 7},
             "extra": {"message": "review this", "severity": "WARNING"}}
        ]}), "")

    monkeypatch.setattr("bbf.tools.shutil.which", lambda _name: "/mock/semgrep")

    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    manager = ExecutionManager(settings, snapshots, sandbox=MockSandbox(runner))
    manager.configure("semgrep", {"rules_file": "rules.yml"})
    manager.enable("semgrep", True)
    pipeline = AssessmentPipeline(engine, manager)
    plan = pipeline.plan(job["job_id"], project, ["semgrep"])
    assert plan["snapshot_hash"] == job["snapshot_hash"]
    assert plan["tools"][0]["name"] == "semgrep"
    with pytest.raises(SafetyError, match="does not exist"):
        pipeline.approve(job["job_id"], "0" * 64, "Reviewer")
    approved = pipeline.approve(job["job_id"], plan["plan_hash"], "Reviewer")
    assert approved["approved_tools"] == ["semgrep"]
    worker_result = WorkerEngine(engine).start(max_tasks=3, poll_seconds=0.05,
                                               worker_id="phase5-test", job_id=job["job_id"])
    assert worker_result["state"] == "stopped"
    result = pipeline.results(job["job_id"])
    assert result["job_state"] == "completed"
    assert result["summary"] == {"tools_run": 1, "findings": 1, "confirmed_findings": 0}
    finding = result["findings"][0]
    assert finding["validation_status"] == "unverified"
    assert finding["file"] == "app.py"
    assert finding["evidence_ref"]
    assert finding["provenance"]["snapshot_hash"] == job["snapshot_hash"]
    run = result["runs"][0]
    assert (settings.workspace / "evidence.jsonl").is_file()
    assert __import__("pathlib").Path(run["raw_path"]).is_file()
    managed = FindingRegistry(settings)
    stored = managed.list(job_id=job["job_id"])[0]
    assert stored["status"] == "new"
    assert stored["original_severity"] == "warning"
    assert stored["severity"] == "Low"
    assert stored["confidence"] == "Unclassified"
    evidence_before = (settings.workspace / "evidence.jsonl").read_bytes()
    reviewed = managed.review(stored["finding_id"], "Reviewer", "Reviewed source and context")
    assert reviewed["status"] == "needs_review"
    with pytest.raises(SafetyError, match="Invalid finding transition"):
        managed.validate(stored["finding_id"], "confirmed", "Reviewer", "Direct confirmation blocked")
    accepted = managed.validate(stored["finding_id"], "accepted", "Reviewer",
                                "Reproduced by code inspection", "High", "Impact is broader than scanner estimate")
    assert accepted["status"] == "accepted"
    assert accepted["severity"] == "High"
    confirmed = managed.validate(stored["finding_id"], "confirmed", "Reviewer",
                                 "Independent manual review confirms the issue")
    assert confirmed["status"] == "confirmed"
    assert confirmed["original_severity"] == "warning"
    assert confirmed["severity_justification"] == "Impact is broader than scanner estimate"
    assert len(confirmed["reviews"]) == 3
    assert confirmed["evidence"] is not None
    assert confirmed["raw_output_excerpt"]
    assert (settings.workspace / "evidence.jsonl").read_bytes() == evidence_before
    assert managed.statistics()["confirmed"] == 1


def test_pipeline_rejects_incompatible_tools_and_unapproved_execution(tmp_path, allow_mock_sandbox):
    settings, snapshots, program, snapshot, _, project = approved_source_project(tmp_path)
    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    pipeline = AssessmentPipeline(engine)
    with pytest.raises(SafetyError, match="Incompatible"):
        pipeline.plan(job["job_id"], project, ["foundry"])
    assert not (settings.workspace / "assessment-results").exists()


def test_pipeline_rejects_repository_symlink_escaping_checkout(tmp_path, allow_mock_sandbox):
    settings, snapshots, program, snapshot, _, project = approved_source_project(tmp_path)
    outside = tmp_path / "outside.sol"
    outside.write_text("contract Outside {}", encoding="utf-8")
    (project / "linked.sol").symlink_to(outside)
    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    with pytest.raises(SafetyError, match="symlink escapes"):
        AssessmentPipeline(engine).plan(job["job_id"], project, [])


def test_finding_normalization_keeps_results_unverified_and_provenance():
    findings = normalize_findings("semgrep", "1", {"results": [{
        "check_id": "sample", "path": "src/a.py", "start": {"line": 3},
        "extra": {"message": "candidate", "severity": "HIGH"},
    }]}, {"snapshot_hash": "abc"}, "evidence-1")
    assert findings[0]["severity"] == "high"
    assert findings[0]["evidence_ref"] == "evidence-1"
    assert findings[0]["provenance"]["snapshot_hash"] == "abc"


def test_finding_dedup_links_occurrences_with_same_evidence_location_and_category(tmp_path, monkeypatch, allow_mock_sandbox):
    settings, snapshots, program, snapshot, target, project = approved_source_project(tmp_path)
    (project / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    monkeypatch.setattr("bbf.tools.shutil.which", lambda _name: "/mock/semgrep")

    def runner(command, **kwargs):
        output = "Semgrep 9.0" if "--version" in command else json.dumps({"results": [{
            "check_id": "python.test", "path": "app.py", "start": {"line": 7},
            "extra": {"message": "same evidence", "severity": "WARNING"},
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
                               worker_id="duplicate-test", job_id=job["job_id"])
    run = pipeline.status(job["job_id"])["runs"][0]
    registry = FindingRegistry(settings)
    primary = registry.list(job_id=job["job_id"])[0]
    duplicate_source_id = str(uuid4())
    with engine.database.connect() as connection:
        original = connection.execute("SELECT * FROM assessment_findings WHERE run_id=?", (run["run_id"],)).fetchone()
        connection.execute("INSERT INTO assessment_findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (duplicate_source_id, original["run_id"], original["tool"], original["version"],
                            original["title"], original["description"], original["severity"],
                            original["file"], original["location"], original["evidence_ref"],
                            original["confidence"], original["validation_status"],
                            original["provenance_json"]))
        distinct_evidence_id = str(uuid4())
        connection.execute("INSERT INTO assessment_findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (distinct_evidence_id, original["run_id"], original["tool"], original["version"],
                            original["title"], "different evidence excerpt", original["severity"],
                            original["file"], original["location"], original["evidence_ref"],
                            original["confidence"], original["validation_status"],
                            original["provenance_json"]))
    assert registry.sync_run(run["run_id"]) == 2
    records = registry.list(job_id=job["job_id"])
    duplicate = next(item for item in records if item["status"] == "duplicate")
    assert duplicate["primary_finding_id"] == primary["finding_id"]
    distinct = next(item for item in records if item["description"] == "different evidence excerpt")
    assert distinct["status"] == "new"
    assert registry.duplicates(primary["finding_id"])[0]["finding_id"] == primary["finding_id"]
    assert len(registry.duplicates(primary["finding_id"])) == 2
    registry.review(distinct["finding_id"], "Reviewer", "Reviewing separate evidence")
    false_positive = registry.validate(distinct["finding_id"], "false_positive", "Reviewer",
                                       "Manual review found no issue")
    assert false_positive["status"] == "false_positive"
