import json
import pytest

from bbf.config import Settings
from bbf.errors import SafetyError, ValidationError
from bbf.policy.repository import PolicyRepository
from bbf.policy.retrieval import RetrievedPolicy
from bbf.policy.service import parse_stored_policy
from bbf.policy.snapshots import ScopeSnapshots, canonical_json, scope_digest


def make_policy(tmp_path, text=None):
    settings = Settings.load(str(tmp_path / "workspace"))
    repository = PolicyRepository(settings)
    content = (text or "In scope: app.example.org\nOut of scope: legacy.example.org\n"
               "Maybe scope: maybe.example.org").encode()
    import hashlib

    result = RetrievedPolicy("https://policy.example.org/program",
        "https://policy.example.org/program", "2026-01-01T00:00:00+00:00", 200,
        "text/plain", hashlib.sha256(content).hexdigest(), content, content.decode(), ())
    policy_id = repository.record_retrieval(result)
    extraction = parse_stored_policy(repository, policy_id)
    return settings, repository, policy_id, extraction


def review_all(repository, policy_id, extraction):
    for candidate in extraction["candidates"]:
        if candidate["value"] == "app.example.org":
            repository.save_candidate_review(policy_id, candidate["candidate_id"],
                                             "accepted", "", "Reviewer")
        else:
            repository.save_candidate_review(policy_id, candidate["candidate_id"],
                                             "rejected", "Excluded from review", "Reviewer")


def test_snapshot_requires_complete_human_review_and_keeps_exclusions(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path)
    snapshots = ScopeSnapshots(settings, repository)
    with pytest.raises(ValidationError, match="Review every candidate"):
        snapshots.create(policy_id)
    review_all(repository, policy_id, extraction)
    envelope = snapshots.create(policy_id, "2026-01-02T00:00:00+00:00")
    snapshot = envelope["snapshot"]
    assert snapshot["version"] == 1
    assert snapshot["source_policy"]["original_url"] == "https://policy.example.org/program"
    assert [(item["type"], item["value"]) for item in snapshot["targets"]] == [
        ("domain", "app.example.org")]
    assert {item["value"] for item in snapshot["excluded_targets"]} == {
        "legacy.example.org", "maybe.example.org"}
    assert envelope["snapshot_sha256"] == scope_digest(snapshot)
    assert snapshots.load(policy_id, snapshot["snapshot_id"]) == envelope


def test_snapshot_canonical_serialization_is_deterministic():
    first = {"created_at": "fixed", "version": 1, "targets": [{"type": "domain", "value": "a.example"}]}
    second = {"targets": [{"value": "a.example", "type": "domain"}], "version": 1,
              "created_at": "fixed"}
    assert canonical_json(first) == canonical_json(second)
    assert scope_digest(first) == scope_digest(second)


def test_snapshot_rejects_conflicting_human_decisions_for_same_asset(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path,
        "In scope: app.example.org\nThe same asset is in scope: app.example.org")
    matching = [item for item in extraction["candidates"] if item["value"] == "app.example.org"]
    assert len(matching) == 2
    repository.save_candidate_review(policy_id, matching[0]["candidate_id"],
                                     "accepted", "", "Reviewer")
    repository.save_candidate_review(policy_id, matching[1]["candidate_id"],
                                     "rejected", "Reviewer decision", "Reviewer")
    with pytest.raises(ValidationError, match="both accepted and rejected"):
        ScopeSnapshots(settings, repository).create(policy_id)


def test_approval_binds_hash_action_and_exact_typed_targets(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path)
    review_all(repository, policy_id, extraction)
    snapshots = ScopeSnapshots(settings, repository)
    envelope = snapshots.create(policy_id)
    snapshot = envelope["snapshot"]
    digest = envelope["snapshot_sha256"]
    target = {"type": "domain", "value": "app.example.org"}
    with pytest.raises(SafetyError, match="confirm"):
        snapshots.approve(policy_id, snapshot["snapshot_id"], digest,
                          "scope-acceptance", [target], "Reviewer", "Missing attestations")
    event = snapshots.approve(policy_id, snapshot["snapshot_id"], digest,
                              "scope-acceptance", [target], "Reviewer", "Reviewed policy",
                              reviewed_restrictions=True, reviewed_exclusions=True)
    assert event["snapshot_sha256"] == digest
    assert event["targets"] == [target]
    assert snapshots.is_authorized(policy_id, snapshot["snapshot_id"], digest,
                                   "scope-acceptance", "domain", "app.example.org")
    view = snapshots.show(policy_id, snapshot["snapshot_id"])
    assert view["scope_approval_state"] == "approved"
    assert view["approval_metadata"]["approval_event_ids"]
    assert view["authorized_targets"] == [target]
    with pytest.raises(SafetyError, match="exact member"):
        snapshots.approve(policy_id, snapshot["snapshot_id"], digest,
                          "active-production", [{"type": "domain", "value": "sub.app.example.org"}],
                          "Reviewer", "Must not expand", reviewed_restrictions=True,
                          reviewed_exclusions=True)
    assert not snapshots.is_authorized(policy_id, snapshot["snapshot_id"], digest,
                                       "active-production", "domain", "app.example.org")


def test_final_snapshot_rejection_is_audited_and_authorizes_nothing(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path)
    review_all(repository, policy_id, extraction)
    snapshots = ScopeSnapshots(settings, repository)
    envelope = snapshots.create(policy_id)
    snapshot = envelope["snapshot"]
    snapshots.approve(policy_id, snapshot["snapshot_id"], envelope["snapshot_sha256"],
                      "scope-acceptance", [{"type": "domain", "value": "app.example.org"}],
                      "Reviewer", "Policy uncertainty", decision="rejected",
                      reviewed_restrictions=True, reviewed_exclusions=True)
    view = snapshots.show(policy_id, snapshot["snapshot_id"])
    assert view["scope_approval_state"] == "rejected"
    assert view["authorized_targets"] == []


def test_mismatched_and_missing_snapshot_approvals_are_audited(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path)
    review_all(repository, policy_id, extraction)
    snapshots = ScopeSnapshots(settings, repository)
    envelope = snapshots.create(policy_id)
    snapshot = envelope["snapshot"]
    target = [{"type": "domain", "value": "app.example.org"}]
    with pytest.raises(SafetyError, match="does not match"):
        snapshots.approve(policy_id, snapshot["snapshot_id"], "0" * 64,
                          "scope-acceptance", target, "Reviewer", "Wrong hash",
                          reviewed_restrictions=True, reviewed_exclusions=True)
    with pytest.raises(ValidationError, match="does not exist"):
        snapshots.approve(policy_id, "11111111-1111-1111-1111-111111111111",
                          "0" * 64, "scope-acceptance", target, "Reviewer", "Missing",
                          reviewed_restrictions=True, reviewed_exclusions=True)
    events = [json.loads(line) for line in settings.audit_path.read_text().splitlines()]
    failed = [event for event in events if event["event"] == "scope_approval_failed"]
    assert len(failed) == 2


def test_snapshot_hash_detects_modification(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path)
    review_all(repository, policy_id, extraction)
    snapshots = ScopeSnapshots(settings, repository)
    envelope = snapshots.create(policy_id)
    snapshot_id = envelope["snapshot"]["snapshot_id"]
    path = next((settings.workspace / "snapshots" / policy_id).glob("v*.json"))
    path.chmod(0o600)
    changed = json.loads(path.read_text())
    changed["snapshot"]["targets"][0]["value"] = "changed.example.org"
    path.write_text(json.dumps(changed))
    with pytest.raises(SafetyError, match="integrity check failed"):
        snapshots.load(policy_id, snapshot_id)


def test_new_scope_version_does_not_inherit_previous_approval(tmp_path):
    settings, repository, policy_id, extraction = make_policy(tmp_path)
    review_all(repository, policy_id, extraction)
    snapshots = ScopeSnapshots(settings, repository)
    first = snapshots.create(policy_id)
    first_snapshot = first["snapshot"]
    target = [{"type": "domain", "value": "app.example.org"}]
    snapshots.approve(policy_id, first_snapshot["snapshot_id"], first["snapshot_sha256"],
                      "scope-acceptance", target, "Reviewer", "First policy review",
                      reviewed_restrictions=True, reviewed_exclusions=True)

    changed = repository.extraction(policy_id)
    accepted = next(item for item in changed["candidates"] if item["value"] == "app.example.org")
    accepted["value"] = "api.example.org"
    repository.save_extraction(policy_id, changed, replace=True)
    second = snapshots.create(policy_id)
    second_snapshot = second["snapshot"]
    assert second_snapshot["version"] == 2
    assert second["snapshot_sha256"] != first["snapshot_sha256"]
    assert not snapshots.is_authorized(policy_id, second_snapshot["snapshot_id"],
                                       second["snapshot_sha256"], "scope-acceptance",
                                       "domain", "api.example.org")
    assert snapshots.is_authorized(policy_id, first_snapshot["snapshot_id"],
                                   first["snapshot_sha256"], "scope-acceptance",
                                   "domain", "app.example.org")


def test_candidate_review_cannot_accept_excluded_or_wildcard(tmp_path):
    _, repository, policy_id, extraction = make_policy(tmp_path,
        "In scope: app.example.org\nOut of scope: old.example.org\nIn scope: *.example.org")
    excluded = next(item for item in extraction["candidates"] if item["value"] == "old.example.org")
    wildcard = next(item for item in extraction["candidates"] if item["wildcard"])
    with pytest.raises(ValidationError, match="out-of-scope"):
        repository.save_candidate_review(policy_id, excluded["candidate_id"],
                                         "accepted", "", "Reviewer")
    with pytest.raises(ValidationError, match="Wildcard"):
        repository.save_candidate_review(policy_id, wildcard["candidate_id"],
                                         "accepted", "", "Reviewer", "in_scope")


def test_ambiguous_candidate_requires_explicit_manual_resolution(tmp_path):
    _, repository, policy_id, extraction = make_policy(tmp_path)
    ambiguous = next(item for item in extraction["candidates"]
                     if item["value"] == "maybe.example.org")
    with pytest.raises(ValidationError, match="resolve-as"):
        repository.save_candidate_review(policy_id, ambiguous["candidate_id"],
                                         "accepted", "", "Reviewer")
    resolved = repository.save_candidate_review(policy_id, ambiguous["candidate_id"],
                                                "accepted", "Policy confirms exact host",
                                                "Reviewer", "in_scope")
    assert resolved["reviewed_disposition"] == "in_scope"


def test_conflict_with_out_of_scope_statement_cannot_be_accepted(tmp_path):
    _, repository, policy_id, extraction = make_policy(tmp_path,
        "In scope: conflict.example.org\nOut of scope: conflict.example.org")
    candidate = extraction["candidates"][0]
    with pytest.raises(ValidationError, match="out-of-scope statement"):
        repository.save_candidate_review(policy_id, candidate["candidate_id"],
                                         "accepted", "Manual override", "Reviewer", "in_scope")
