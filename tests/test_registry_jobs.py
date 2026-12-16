import hashlib
import json

import pytest

from bbf.config import Settings
from bbf.errors import SafetyError, ValidationError
from bbf.jobs import JobEngine, JobStore, TaskDefinition
from bbf.policy.repository import PolicyRepository
from bbf.policy.retrieval import RetrievedPolicy
from bbf.policy.service import parse_stored_policy
from bbf.policy.snapshots import ScopeSnapshots
from bbf.registry import ProgramRegistry


def make_approved_program(tmp_path, policy_text=None):
    settings = Settings.load(str(tmp_path / "workspace"))
    repository = PolicyRepository(settings)
    text = (policy_text or "In scope: app.example.org\nOut of scope: old.example.org").encode()
    digest = hashlib.sha256(text).hexdigest()
    policy = RetrievedPolicy(
        "https://policy.example.org/program", "https://policy.example.org/program",
        "2026-01-01T00:00:00+00:00", 200, "text/plain", digest, text, text.decode(), (),
    )
    policy_id = repository.record_retrieval(policy)
    extraction = parse_stored_policy(repository, policy_id)
    for candidate in extraction["candidates"]:
        decision = "accepted" if candidate["value"] == "app.example.org" else "rejected"
        repository.save_candidate_review(policy_id, candidate["candidate_id"], decision,
                                         "Reviewed policy", "Reviewer")
    snapshots = ScopeSnapshots(settings, repository)
    snapshot = snapshots.create(policy_id)
    target = [{"type": "domain", "value": "app.example.org"}]
    snapshots.approve(policy_id, snapshot["snapshot"]["snapshot_id"],
                      snapshot["snapshot_sha256"], "scope-acceptance", target,
                      "Reviewer", "Reviewed official policy", reviewed_restrictions=True,
                      reviewed_exclusions=True)
    registry = ProgramRegistry(settings, policies=repository, snapshots=snapshots)
    program = registry.add("Example", "https://policy.example.org/program")
    version = registry.link_policy(program["program_id"], policy_id)
    binding = registry.link_scope(program["program_id"], policy_id,
                                  snapshot["snapshot"]["snapshot_id"], snapshot["snapshot_sha256"])
    return settings, repository, snapshots, registry, program, policy_id, version, snapshot, binding


def test_registry_versions_policies_and_requires_new_scope_review(tmp_path):
    settings, repository, snapshots, registry, program, policy_id, version, snapshot, _ = \
        make_approved_program(tmp_path)
    assert version["version_number"] == 1
    assert version["content_changed"] == 1
    assert registry.show(program["program_id"])["review_required"] is False

    text = b"In scope: api.example.org"
    digest = hashlib.sha256(text).hexdigest()
    second_id = repository.record_retrieval(RetrievedPolicy(
        "https://policy.example.org/program", "https://policy.example.org/program",
        "2026-01-02T00:00:00+00:00", 200, "text/plain", digest, text, text.decode(), (),
    ))
    changed = registry.link_policy(program["program_id"], second_id)
    assert changed["version_number"] == 2
    assert changed["content_changed"] == 1
    assert registry.show(program["program_id"])["review_required"] is True
    assert len(registry.policy_history(program["program_id"])) == 2
    with pytest.raises(SafetyError, match="requires policy/scope review"):
        registry.current_binding(program["program_id"], snapshot["snapshot"]["snapshot_id"],
                                 snapshot["snapshot_sha256"])


def test_policy_snapshot_content_must_match_linked_version(tmp_path):
    settings, repository, snapshots, registry, program, policy_id, _, snapshot, _ = \
        make_approved_program(tmp_path)
    edited = dict(snapshot["snapshot"])
    edited["source_policy"] = {**edited["source_policy"], "content_sha256": "0" * 64}
    from bbf.policy.snapshots import scope_digest
    digest = scope_digest(edited)
    # Stored snapshots are integrity checked; a forged envelope is rejected before linking.
    path = next((settings.workspace / "snapshots" / policy_id).glob("v*.json"))
    path.chmod(0o600)
    import json
    path.write_text(json.dumps({"snapshot": edited, "snapshot_sha256": digest}))
    with pytest.raises(SafetyError, match="integrity|different policy"):
        registry.link_scope(program["program_id"], policy_id,
                            snapshot["snapshot"]["snapshot_id"], digest)


def test_job_binding_persistence_transitions_and_offline_execution(tmp_path):
    settings, _, _, registry, program, _, _, snapshot, binding = make_approved_program(tmp_path)
    engine = JobEngine(settings, registry=registry)
    job = engine.create(program["program_id"], binding["snapshot_id"], binding["snapshot_hash"])
    assert job["state"] == "pending"
    assert engine.start(job["job_id"])["state"] == "completed"
    stored = JobEngine(settings, registry=registry).store.get(job["job_id"])
    assert [task["state"] for task in stored["tasks"]] == ["completed", "completed"]
    assert stored["tasks"][1]["result"]["execution"].startswith("offline planning only")
    with pytest.raises(ValidationError, match="Invalid job transition"):
        engine.store.transition(job["job_id"], "running")
    with pytest.raises(SafetyError, match="scope does not match"):
        engine.create(program["program_id"], binding["snapshot_id"], "f" * 64)


def test_jobs_reject_unbound_or_unapproved_snapshots(tmp_path):
    settings, _, _, registry, program, _, _, snapshot, _ = make_approved_program(tmp_path)
    engine = JobEngine(settings, registry=registry)
    with pytest.raises(SafetyError):
        engine.create(program["program_id"], snapshot["snapshot"]["snapshot_id"], "0" * 64)
    pending = registry.add("No policy", "https://policy.example.org/other")
    with pytest.raises(SafetyError, match="requires policy/scope review"):
        registry.current_binding(pending["program_id"], "0" * 36, "0" * 64)


def test_task_dependencies_retries_and_crash_recovery(tmp_path):
    settings, _, _, registry, program, _, _, _, binding = make_approved_program(tmp_path)
    calls = {"flaky": 0}

    def flaky(_context):
        calls["flaky"] += 1
        if calls["flaky"] == 1:
            raise RuntimeError("transient")
        return {"ok": True}

    engine = JobEngine(settings, registry=registry, handlers={"flaky": flaky})
    job = engine.create(program["program_id"], binding["snapshot_id"], binding["snapshot_hash"],
                        [TaskDefinition("first", "flaky", retry_limit=1),
                         TaskDefinition("second", "scope_checkpoint", ("first",))])
    assert engine.start(job["job_id"])["state"] == "completed"
    tasks = engine.store.task_status(job["job_id"])
    assert [task["attempts"] for task in tasks] == [2, 1]
    assert calls["flaky"] == 2

    current_binding = registry.current_binding(program["program_id"], binding["snapshot_id"],
                                               binding["snapshot_hash"])
    recover_job = engine.store.create(current_binding,
                                      [TaskDefinition("recover", "scope_checkpoint")])
    with engine.database.connect() as connection:
        connection.execute("UPDATE jobs SET state='running',runner_pid=? WHERE job_id=?",
                           (99999999, recover_job["job_id"]))
        connection.execute("UPDATE job_tasks SET state='running' WHERE job_id=?",
                           (recover_job["job_id"],))
    recovered = JobStore(engine.database).get(recover_job["job_id"])
    assert recovered["state"] == "paused"
    assert recovered["tasks"][0]["state"] == "pending"


def test_dependency_cycles_and_unknown_tasks_are_rejected(tmp_path):
    settings, _, _, registry, program, _, _, _, binding = make_approved_program(tmp_path)
    engine = JobEngine(settings, registry=registry)
    with pytest.raises(ValidationError, match="cycle"):
        engine.create(program["program_id"], binding["snapshot_id"], binding["snapshot_hash"],
                      [TaskDefinition("a", "scope_checkpoint", ("b",)),
                       TaskDefinition("b", "scope_checkpoint", ("a",))])
    with pytest.raises(ValidationError, match="Unknown task"):
        engine.create(program["program_id"], binding["snapshot_id"], binding["snapshot_hash"],
                      [TaskDefinition("unsafe", "scanner")])


def test_program_and_job_cli_commands(tmp_path, monkeypatch, capsys):
    from bbf.cli import main

    settings, _, _, _, _, _, _, snapshot, binding = make_approved_program(tmp_path)
    monkeypatch.setattr("sys.argv", ["bbf", "--workspace", str(settings.workspace),
                                     "program", "list"])
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 0
    assert json.loads(capsys.readouterr().out)[0]["name"] == "Example"

    monkeypatch.setattr("sys.argv", ["bbf", "--workspace", str(settings.workspace), "job",
                                     "create", binding["program_id"], "--snapshot-id",
                                     binding["snapshot_id"], "--snapshot-hash",
                                     binding["snapshot_hash"]])
    with pytest.raises(SystemExit) as exit_info:
        main()
    assert exit_info.value.code == 0
    job = json.loads(capsys.readouterr().out)
    assert job["snapshot_hash"] == snapshot["snapshot_sha256"]
