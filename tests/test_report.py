import json

from bbf.report import write_draft


def test_report_is_draft_only(tmp_path):
    findings = tmp_path / "findings.jsonl"
    findings.write_text(json.dumps({"title": "Issue", "description": "Details",
        "severity": "medium", "confidence": "high", "affected_asset": "repo",
        "evidence_ids": ["e1"], "remediation": "Fix it"}) + "\n")
    out = write_draft(findings, tmp_path / "out.md", "Example")
    content = out.read_text()
    assert "DRAFT" in content
    assert "manual submission required" in content
    assert "Evidence IDs: e1" in content
