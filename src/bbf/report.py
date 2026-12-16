"""Local draft report generation; never submits reports."""

import json
from pathlib import Path

from bbf.errors import ValidationError
from bbf.models import Finding


def write_draft(findings_path: Path, destination: Path, program: str) -> Path:
    findings = []
    try:
        for line in findings_path.read_text(encoding="utf-8").splitlines():
            if line:
                row = json.loads(line)
                findings.append(Finding(**row))
    except (OSError, json.JSONDecodeError, TypeError) as exc:
        raise ValidationError(f"Cannot load findings JSONL: {exc}") from exc
    body = [f"# Draft security report: {program}", "", "> DRAFT — human validation and manual submission required.", ""]
    for index, finding in enumerate(findings, 1):
        body.extend([f"## {index}. {finding.title}", "", f"- Severity: {finding.severity}",
                     f"- Confidence: {finding.confidence}",
                     f"- Affected asset: {finding.affected_asset or 'Unspecified'}", "",
                     finding.description, "", f"Evidence IDs: {', '.join(finding.evidence_ids) or 'None'}", "",
                     f"Remediation: {finding.remediation or 'Not specified'}", ""])
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(body), encoding="utf-8")
    return destination
