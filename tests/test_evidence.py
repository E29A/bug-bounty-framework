import json

from bbf.evidence import append_evidence


def test_jsonl_evidence_has_provenance_time_and_hash(tmp_path):
    path = tmp_path / "nested" / "evidence.jsonl"
    item = append_evidence(path, "manual observation", "Observed response", "app.example.org", "body")
    row = json.loads(path.read_text().splitlines()[0])
    assert row["id"] == item.id
    assert row["source"] == "manual observation"
    assert row["recorded_at"]
    assert row["content_sha256"]
    assert "body" not in path.read_text()
