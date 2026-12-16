import hashlib
import subprocess
from pathlib import Path

import pytest

from conftest import MockSandbox

from bbf.config import Settings
from bbf.cli import parser
from bbf.errors import SafetyError, ValidationError
from bbf.jobs import JobEngine, TaskDefinition
from bbf.policy.repository import PolicyRepository
from bbf.policy.retrieval import RetrievedPolicy
from bbf.policy.service import parse_stored_policy
from bbf.policy.snapshots import ScopeSnapshots
from bbf.registry import ProgramRegistry
from bbf.tools import ExecutionManager, TOOL_SPECS, ToolAdapter
from bbf.workers import WorkerEngine


def approved_source_project(tmp_path, include_source_approval=True):
    settings = Settings.load(str(tmp_path / "workspace"))
    repository = PolicyRepository(settings)
    policy_text = (b"In scope repository: https://github.com/acme/project\n"
                   b"In scope: https://app.example.org")
    digest = hashlib.sha256(policy_text).hexdigest()
    document = RetrievedPolicy("https://policy.example.org/program",
                               "https://policy.example.org/program",
                               "2026-01-01T00:00:00+00:00", 200, "text/plain", digest,
                               policy_text, policy_text.decode(), ())
    policy_id = repository.record_retrieval(document)
    extraction = parse_stored_policy(repository, policy_id)
    for candidate in extraction["candidates"]:
        repository.save_candidate_review(policy_id, candidate["candidate_id"], "accepted", "",
                                         "Reviewer")
    snapshots = ScopeSnapshots(settings, repository)
    snapshot = snapshots.create(policy_id)
    target = {"type": "repository", "value": "https://github.com/acme/project"}
    web_target = {"type": "url", "value": "https://app.example.org"}
    snapshots.approve(policy_id, snapshot["snapshot"]["snapshot_id"],
                      snapshot["snapshot_sha256"], "scope-acceptance", [target, web_target],
                      "Reviewer", "Reviewed all listed scope", reviewed_restrictions=True,
                      reviewed_exclusions=True)
    if include_source_approval:
        snapshots.approve(policy_id, snapshot["snapshot"]["snapshot_id"],
                          snapshot["snapshot_sha256"], "source-analysis", [target], "Reviewer",
                          "Approved exact local repository analysis", reviewed_restrictions=True,
                          reviewed_exclusions=True)
    registry = ProgramRegistry(settings, policies=repository, snapshots=snapshots)
    program = registry.add("Example", "https://policy.example.org/program")
    registry.link_policy(program["program_id"], policy_id)
    registry.link_scope(program["program_id"], policy_id,
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"])
    project = tmp_path / "checkout"
    (project / ".git").mkdir(parents=True)
    (project / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/acme/project.git\n', encoding="utf-8")
    (project / "sample.sol").write_text("contract Sample {}\n", encoding="utf-8")
    return settings, snapshots, program, snapshot, target, project


def test_worker_claim_lease_renewal_expiry_recovery_and_idempotency(tmp_path):
    settings, snapshots, program, snapshot, _, _ = approved_source_project(tmp_path)
    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    workers = WorkerEngine(engine)
    worker_id = "worker-test"
    now = "2026-12-16T08:00:00+00:00"
    with engine.database.connect() as connection:
        connection.execute("INSERT INTO workers(worker_id,state,started_at,heartbeat_at) "
                           "VALUES(?,'running',?,?)", (worker_id, now, now))
        connection.execute("INSERT INTO workers(worker_id,state,started_at,heartbeat_at) "
                           "VALUES(?,'running',?,?)", ("worker-contender", now, now))
    first = workers.claim(worker_id, lease_seconds=30)
    assert first is not None
    assert first["idempotency_key"] == f"{job['job_id']}:{first['task']['name']}"
    assert workers.claim("worker-contender", lease_seconds=30) is None
    renewed_until = workers.renew(worker_id, first["idempotency_key"], 30)
    assert renewed_until > first["lease_until"]
    with engine.database.connect() as connection:
        connection.execute("UPDATE worker_task_leases SET lease_until='2000-01-01T00:00:00+00:00' "
                           "WHERE idempotency_key=?", (first["idempotency_key"],))
    assert workers.recover_expired() == 1
    second = workers.claim("worker-contender", lease_seconds=30)
    assert second is not None
    assert second["idempotency_key"] == first["idempotency_key"]
    assert second["task"]["attempts"] == 2
    with pytest.raises(SafetyError, match="not owned"):
        workers.release("somebody-else", second["idempotency_key"])
    workers.release("worker-contender", second["idempotency_key"], "test release")
    assert engine.store.get(job["job_id"])["tasks"][0]["state"] == "pending"


def test_worker_runs_persistent_tasks_and_gracefully_stops(tmp_path):
    settings, snapshots, program, snapshot, _, _ = approved_source_project(tmp_path)
    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    status = WorkerEngine(engine).start(max_tasks=2, poll_seconds=0.05, worker_id="worker-run")
    assert status["state"] == "stopped"
    assert engine.store.get(job["job_id"])["state"] == "completed"
    assert engine.store.get(job["job_id"])["tasks"][0]["attempts"] == 1
    with engine.database.connect() as connection:
        leases = connection.execute("SELECT * FROM worker_task_leases").fetchall()
    assert len(leases) == 2
    assert {lease["lease_state"] for lease in leases} == {"completed"}


def test_worker_recovers_interrupted_job_and_retries_with_same_key(tmp_path):
    settings, snapshots, program, snapshot, _, _ = approved_source_project(tmp_path)
    attempts = {"count": 0}

    def transient(_context):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RuntimeError("temporary tool failure")
        return {"ok": True}

    engine = JobEngine(settings, snapshots=snapshots, handlers={"transient": transient})
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"],
                        [TaskDefinition("first", "transient", retry_limit=1),
                         TaskDefinition("second", "scope_checkpoint", ("first",))])
    with engine.database.connect() as connection:
        connection.execute("UPDATE jobs SET state='running',runner_pid=? WHERE job_id=?",
                           (99999999, job["job_id"]))
        connection.execute("UPDATE job_tasks SET state='running' WHERE job_id=? AND name='first'",
                           (job["job_id"],))
    recovered_engine = JobEngine(settings, snapshots=snapshots,
                                 handlers={"transient": transient})
    recovered = recovered_engine.store.get(job["job_id"])
    assert recovered["state"] == "paused"
    assert recovered["tasks"][0]["state"] == "pending"
    result = WorkerEngine(recovered_engine).start(max_tasks=3, poll_seconds=0.05,
                                                  worker_id="recovery-worker")
    assert result["state"] == "stopped"
    assert recovered_engine.store.get(job["job_id"])["state"] == "completed"
    assert attempts["count"] == 2


def test_worker_stop_request_and_cancelled_jobs_are_not_claimed(tmp_path):
    settings, snapshots, program, snapshot, _, _ = approved_source_project(tmp_path)
    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    engine.cancel(job["job_id"])
    workers = WorkerEngine(engine)
    now = "2026-12-16T10:00:00+00:00"
    with engine.database.connect() as connection:
        connection.execute("INSERT INTO workers(worker_id,state,started_at,heartbeat_at) "
                           "VALUES(?,'running',?,?)", ("stop-me", now, now))
    assert workers.request_stop("stop-me")["state"] == "stopping"
    with engine.database.connect() as connection:
        connection.execute("UPDATE workers SET state='running' WHERE worker_id='stop-me'")
    assert workers.claim("stop-me") is None
    assert engine.store.get(job["job_id"])["state"] == "cancelled"


def test_worker_rechecks_snapshot_approval_before_running_a_task(tmp_path):
    settings, snapshots, program, snapshot, target, _ = approved_source_project(tmp_path)
    engine = JobEngine(settings, snapshots=snapshots)
    job = engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                        snapshot["snapshot_sha256"])
    snapshots.approve(snapshot["snapshot"]["policy_id"], snapshot["snapshot"]["snapshot_id"],
                      snapshot["snapshot_sha256"], "scope-acceptance", [target], "Reviewer",
                      "Revoke before worker starts", decision="rejected",
                      reviewed_restrictions=True, reviewed_exclusions=True)
    result = WorkerEngine(engine).start(max_tasks=1, poll_seconds=0.05, worker_id="approval-worker")
    assert result["state"] == "stopped"
    stored = engine.store.get(job["job_id"])
    assert stored["state"] == "awaiting_approval"
    assert stored["tasks"][0]["state"] == "pending"


def test_adapter_availability_configuration_and_safe_argument_building(tmp_path, monkeypatch):
    adapter = ToolAdapter(TOOL_SPECS["semgrep"], sandbox=MockSandbox(lambda *args, **kwargs: None))
    monkeypatch.setattr("bbf.tools.shutil.which", lambda _name: None)
    assert adapter.availability()["available"] is False
    monkeypatch.setattr("bbf.tools.shutil.which", lambda _name: "/usr/bin/semgrep")
    version = ToolAdapter(TOOL_SPECS["semgrep"], sandbox=MockSandbox(lambda *args, **kwargs:
                          subprocess.CompletedProcess(args[0], 0, "Semgrep 9.9", ""))).availability()
    assert version["available"] is False
    assert "no trusted framework sandbox" in version["error"]
    with pytest.raises(ValidationError, match="Unsupported"):
        adapter.validate_config({"arbitrary_command": "id"})
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.yml"
    outside.write_text("rules: []", encoding="utf-8")
    with pytest.raises(SafetyError, match="inside"):
        adapter.command(root, {"rules_file": str(outside)})

    codeql = ToolAdapter(TOOL_SPECS["codeql"])
    (root / "database").mkdir()
    (root / "queries.qls").write_text("- description: local test suite\n", encoding="utf-8")
    command = codeql.command(root, {"database": "database", "query_pack": "queries.qls",
                                    "output_file": "results.sarif"})
    assert "--no-download" in command
    assert any(item.endswith("results.sarif") for item in command)
    with pytest.raises(SafetyError, match="inside"):
        codeql.command(root, {"database": "database", "query_pack": "queries.qls",
                              "output_file": "../outside.sarif"})
    (root / "Contract.sol").write_text("contract C {}", encoding="utf-8")
    slither = ToolAdapter(TOOL_SPECS["slither"])
    assert slither.command(root, {"contract": "Contract.sol"}) == [
        "slither", str(root / "Contract.sol"), "--json", "-"]
    foundry = ToolAdapter(TOOL_SPECS["foundry"])
    (root / "foundry.toml").write_text("[profile.default]\nffi = true\n", encoding="utf-8")
    with pytest.raises(SafetyError, match="FFI"):
        foundry.command(root, {})
    (root / "foundry.toml").write_text("[profile.default]\nffi = false\n", encoding="utf-8")
    assert "--offline" in foundry.command(root, {})


def test_execution_refuses_missing_or_unavailable_sandbox_without_fallback(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "rules.yml").write_text("rules: []", encoding="utf-8")
    adapter = ToolAdapter(TOOL_SPECS["semgrep"])
    with pytest.raises(SafetyError, match="no trusted framework sandbox"):
        adapter._execute(root, {"rules_file": "rules.yml"}, timeout=2)

    unavailable = MockSandbox(available=False)
    adapter = ToolAdapter(TOOL_SPECS["semgrep"], sandbox=unavailable)
    with pytest.raises(SafetyError, match="no trusted framework sandbox"):
        adapter._execute(root, {"rules_file": "rules.yml"}, timeout=2)
    assert unavailable.requests == []


def test_arbitrary_available_backend_is_rejected(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "rules.yml").write_text("rules: []", encoding="utf-8")
    backend = MockSandbox(lambda command, **kwargs:
                          subprocess.CompletedProcess(command, 0, '{"results": []}', ""))
    with pytest.raises(SafetyError, match="no trusted framework sandbox"):
        ToolAdapter(TOOL_SPECS["semgrep"], sandbox=backend)._execute(
            root, {"rules_file": "rules.yml"}, timeout=17)
    assert backend.requests == []


def test_execution_manager_requires_enable_and_refuses_untrusted_backend(tmp_path):
    settings, snapshots, program, snapshot, target, project = approved_source_project(tmp_path)

    def runner(command, **kwargs):
        assert command[0] == "semgrep"
        return subprocess.CompletedProcess(command, 0,
                                            '{"findings": [], "token": "supersecret"}', "")

    manager = ExecutionManager(settings, snapshots, sandbox=MockSandbox(runner))
    (project / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    manager.configure("semgrep", {"rules_file": "rules.yml"})
    with pytest.raises(SafetyError, match="disabled"):
        manager.preview("semgrep", snapshot["snapshot"]["policy_id"],
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                        target, project)
    manager.enable("semgrep", True)
    preview = manager.preview("semgrep", snapshot["snapshot"]["policy_id"],
                              snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                              target, project)
    assert preview["status"] == "ready_for_execution"
    with pytest.raises(SafetyError, match="no trusted framework sandbox"):
        manager.execute("semgrep", snapshot["snapshot"]["policy_id"],
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                        target, project)
    with pytest.raises(SafetyError, match="exact approved snapshot target"):
        manager.preview("semgrep", snapshot["snapshot"]["policy_id"],
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                        {"type": "repository", "value": "https://github.com/acme/other"}, project)


def test_web_adapters_remain_preview_only_even_with_approval(tmp_path):
    settings, snapshots, _, snapshot, _, project = approved_source_project(tmp_path)
    manager = ExecutionManager(settings, snapshots)
    manager.enable("zap", True)
    target = {"type": "url", "value": "https://app.example.org"}
    with pytest.raises(SafetyError, match="active-production"):
        manager.preview("zap", snapshot["snapshot"]["policy_id"],
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                        target, project)
    snapshots.approve(snapshot["snapshot"]["policy_id"], snapshot["snapshot"]["snapshot_id"],
                      snapshot["snapshot_sha256"], "active-production", [target], "Reviewer",
                      "Approved exact target but execution remains disabled",
                      reviewed_restrictions=True, reviewed_exclusions=True)
    preview = manager.preview("zap", snapshot["snapshot"]["policy_id"],
                              snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                              target, project, action="active-production")
    assert preview["status"] == "preview_only"
    with pytest.raises(SafetyError, match="preview-only"):
        manager.execute("zap", snapshot["snapshot"]["policy_id"],
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                        target, project, action="active-production")


def test_source_execution_requires_bound_source_analysis_approval(tmp_path):
    settings, snapshots, _, snapshot, target, project = approved_source_project(
        tmp_path, include_source_approval=False)
    manager = ExecutionManager(settings, snapshots)
    (project / "rules.yml").write_text("rules: []\n", encoding="utf-8")
    manager.configure("semgrep", {"rules_file": "rules.yml"})
    manager.enable("semgrep", True)
    with pytest.raises(SafetyError, match="No current source-analysis approval"):
        manager.preview("semgrep", snapshot["snapshot"]["policy_id"],
                        snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"],
                        target, project)


def test_adapter_timeout_handling_can_only_be_exercised_in_test_path(tmp_path, allow_mock_sandbox):
    def timeout_runner(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"], output="partial")

    adapter = ToolAdapter(TOOL_SPECS["semgrep"], sandbox=MockSandbox(timeout_runner))
    root = tmp_path / "repo"
    root.mkdir()
    (root / "rules.yml").write_text("rules: []", encoding="utf-8")
    result = adapter._execute(root, {"rules_file": "rules.yml"}, timeout=1)
    assert result.status == "timeout"
    assert result.output["stdout"] == "partial"


def test_codeql_adapter_returns_local_sarif_as_structured_output(tmp_path, allow_mock_sandbox):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "database").mkdir()
    (root / "queries.qls").write_text("- description: local test suite\n", encoding="utf-8")

    def runner(command, **kwargs):
        output_path = next(Path(item.split("=", 1)[1]) for item in command
                           if item.startswith("--output="))
        output_path.write_text('{"version":"2.1.0","runs":[]}', encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    adapter = ToolAdapter(TOOL_SPECS["codeql"], sandbox=MockSandbox(runner))
    result = adapter._execute(root, {"database": "database", "query_pack": "queries.qls",
                                     "output_file": "results.sarif"}, timeout=10)
    assert result.status == "completed"
    assert result.output["analysis_results"]["version"] == "2.1.0"


def test_phase4_cli_commands_parse():
    cli = parser()
    assert cli.parse_args(["worker", "start", "--max-tasks", "2"]).max_tasks == 2
    assert cli.parse_args(["worker", "stop", "worker-1"]).worker_command == "stop"
    assert cli.parse_args(["tool", "check", "semgrep"]).tool == "semgrep"
    assert cli.parse_args(["tool", "enable", "semgrep"]).tool_command == "enable"
    assert cli.parse_args(["assessment", "preview", "job-1", "--tool", "semgrep",
                           "--target", "repository=https://github.com/acme/project",
                           "--source-path", "."]).assessment_command == "preview"
