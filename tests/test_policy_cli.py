import hashlib
import json
import sys

from bbf.cli import main, parser
from bbf.policy.retrieval import RetrievedPolicy


def invoke(monkeypatch, capsys, argv):
    monkeypatch.setattr(sys, "argv", ["bbf", *argv])
    try:
        main()
    except SystemExit as exc:
        assert exc.code == 0
    return capsys.readouterr().out


def test_policy_review_snapshot_and_approval_cli_flow(tmp_path, monkeypatch, capsys):
    workspace = tmp_path / "workspace"
    body = b"In scope: app.example.org\nOut of scope: legacy.example.org"
    retrieved = RetrievedPolicy("https://policy.example.org/rules",
        "https://policy.example.org/rules", "2026-01-01T00:00:00+00:00", 200,
        "text/plain", hashlib.sha256(body).hexdigest(), body, body.decode(), ())

    def mocked_fetch(url, repository):
        return repository.record_retrieval(retrieved), retrieved

    monkeypatch.setattr("bbf.cli.fetch_policy", mocked_fetch)
    prefix = ["--workspace", str(workspace)]
    result = invoke(monkeypatch, capsys, prefix + ["policy", "fetch", "https://policy.example.org/rules"])
    policy_id = json.loads(result)["policy_id"]
    parsed = json.loads(invoke(monkeypatch, capsys,
        prefix + ["policy", "parse", policy_id]))
    assert parsed["scope_note"].startswith("Candidates are unverified")
    reviewed = json.loads(invoke(monkeypatch, capsys,
        prefix + ["policy", "review", policy_id]))
    assert "authorized targets" in reviewed["notice"]
    assert "visible_policy_text" not in reviewed["extraction"]
    assert "In scope" in invoke(monkeypatch, capsys, prefix + ["policy", "text", policy_id])

    candidates = reviewed["extraction"]["candidates"]
    for candidate in candidates:
        decision = "accepted" if candidate["value"] == "app.example.org" else "rejected"
        invoke(monkeypatch, capsys, prefix + ["policy", "candidate", policy_id,
            candidate["candidate_id"], "--decision", decision, "--reviewer", "Reviewer"])

    snapshot = json.loads(invoke(monkeypatch, capsys,
        prefix + ["scope", "snapshot", policy_id]))
    snapshot_id = snapshot["snapshot"]["snapshot_id"]
    digest = snapshot["snapshot_sha256"]
    approved = json.loads(invoke(monkeypatch, capsys, prefix + ["scope", "approve", policy_id,
        snapshot_id, "--snapshot-hash", digest, "--action", "scope-acceptance",
        "--target", "domain=app.example.org", "--approver", "Reviewer", "--reason", "Reviewed policy",
        "--confirm-restrictions", "--confirm-exclusions"]))
    assert approved["decision"] == "approved"
    shown = json.loads(invoke(monkeypatch, capsys,
        prefix + ["scope", "show", policy_id, snapshot_id]))
    assert shown["scope_approval_state"] == "approved"
    assert shown["authorized_targets"] == [{"type": "domain", "value": "app.example.org"}]


def test_cli_help_documents_phase_two_commands():
    help_text = parser().format_help()
    assert "policy" in help_text
    assert "scope" in help_text


def test_cli_manual_policy_import(tmp_path, monkeypatch, capsys):
    document = tmp_path / "policy.txt"
    document.write_text("In scope: app.example.org", encoding="utf-8")
    out = invoke(monkeypatch, capsys, ["--workspace", str(tmp_path / "workspace"),
        "policy", "import", str(document), "--source-url", "https://policy.example.org/rules",
        "--content-type", "text/plain"])
    assert json.loads(out)["status"] == "imported"
