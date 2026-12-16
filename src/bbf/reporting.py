"""Versioned, evidence-linked report generation and human approval."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any
from uuid import uuid4

from bbf.config import Settings
from bbf.database import StateDatabase
from bbf.errors import SafetyError, ValidationError
from bbf.findings import FindingRegistry
from bbf.models import utc_now
from bbf.policy.snapshots import ScopeSnapshots
from bbf.registry import ProgramRegistry

STATUS_LABELS = {
    "confirmed": "Confirmed",
    "accepted": "Accepted but unconfirmed",
    "needs_review": "Needs review",
    "new": "New — unreviewed",
    "rejected": "Rejected",
    "false_positive": "False positive",
    "duplicate": "Duplicate",
}
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational", "Unclassified")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _write_new(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


class ReportManager:
    """Stores immutable report revisions and exact revision approval history."""

    def __init__(self, settings: Settings, database: StateDatabase | None = None) -> None:
        self.settings = settings
        self.database = database or StateDatabase(settings.database_path)
        self.findings = FindingRegistry(settings, self.database)
        self.programs = ProgramRegistry(settings, self.database)
        self.snapshots = ScopeSnapshots(settings)
        self.root = settings.workspace / "reports"
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            self.root.chmod(0o700)
        except OSError:
            pass

    def generate(self, job_id: str) -> dict[str, Any]:
        content = self._build_content(job_id)
        fingerprint = _sha256(_canonical(content))
        report_id = "RPT-" + _sha256(job_id)[:32]
        now = utc_now()
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            report = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
            if report is None:
                connection.execute("INSERT INTO reports VALUES(?,?,?,?,?,?,?)",
                                   (report_id, job_id, content["program"]["program_id"],
                                    content["scope"]["snapshot_id"], content["scope"]["snapshot_hash"],
                                    now, now))
            else:
                if (report["job_id"] != job_id or report["snapshot_hash"] != content["scope"]["snapshot_hash"]):
                    raise SafetyError("Report identity is already bound to a different job or scope")
                connection.execute("UPDATE reports SET updated_at=? WHERE report_id=?", (now, report_id))
            previous = connection.execute("SELECT revision,content_fingerprint,state FROM report_revisions "
                                          "WHERE report_id=? ORDER BY revision DESC",
                                          (report_id,)).fetchall()
            revision = (previous[0]["revision"] + 1) if previous else 1
            for old in previous:
                if old["state"] in {"approved", "draft"}:
                    state = "invalidated" if old["content_fingerprint"] != fingerprint else "superseded"
                    connection.execute("UPDATE report_revisions SET state=? WHERE report_id=? AND revision=?",
                                       (state, report_id, old["revision"]))
                    self._event(connection, report_id, old["revision"], state,
                                {"reason": "report regeneration", "new_revision": revision,
                                 "content_changed": old["content_fingerprint"] != fingerprint})
            payload = {**content, "report": {"report_id": report_id, "revision": revision,
                                              "created_at": now, "content_sha256": fingerprint,
                                              "state": "draft"}}
            markdown = render_markdown(payload)
            directory = self.root / report_id
            json_path = directory / f"revision-{revision:04d}.json"
            markdown_path = directory / f"revision-{revision:04d}.md"
            serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            _write_new(json_path, serialized)
            _write_new(markdown_path, markdown)
            connection.execute(
                "INSERT INTO report_revisions VALUES(?,?,?,?,?,?,?,'draft',?)",
                (report_id, revision, fingerprint, serialized, markdown,
                 str(json_path), str(markdown_path), now),
            )
            self._event(connection, report_id, revision, "revision_generated",
                        {"content_sha256": fingerprint, "finding_count": len(content["findings"])})
        return self.show(report_id, revision)

    def list(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            ids = [row["report_id"] for row in connection.execute(
                "SELECT report_id FROM reports ORDER BY created_at,report_id").fetchall()]
        return [self.show(report_id)["summary"] for report_id in ids]

    def show(self, report_id: str, revision: int | None = None) -> dict[str, Any]:
        current_fingerprint, error = self._reconcile(report_id)
        with self.database.connect() as connection:
            report = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
            if report is None:
                raise ValidationError(f"Report {report_id} does not exist")
            if revision is None:
                item = connection.execute("SELECT * FROM report_revisions WHERE report_id=? "
                                          "ORDER BY revision DESC LIMIT 1", (report_id,)).fetchone()
            else:
                item = connection.execute("SELECT * FROM report_revisions WHERE report_id=? AND revision=?",
                                          (report_id, revision)).fetchone()
            if item is None:
                raise ValidationError(f"Report {report_id} has no revision {revision}")
            history = connection.execute("SELECT revision,content_fingerprint,state,created_at "
                                         "FROM report_revisions WHERE report_id=? ORDER BY revision",
                                         (report_id,)).fetchall()
            approvals = connection.execute("SELECT * FROM report_approvals WHERE report_id=? AND revision=? "
                                            "ORDER BY timestamp", (report_id, item["revision"])).fetchall()
            events = connection.execute("SELECT * FROM report_events WHERE report_id=? AND revision=? "
                                        "ORDER BY timestamp,event_id", (report_id, item["revision"])).fetchall()
        data = json.loads(item["data_json"])
        data["report"]["state"] = item["state"]
        if item["state"] == "approved" and approvals:
            data["report"]["approval"] = dict(approvals[-1])
        latest = history[-1]["revision"] if history else None
        fresh = current_fingerprint is not None and current_fingerprint == item["content_fingerprint"]
        return {"summary": {"report_id": report_id, "job_id": report["job_id"],
                             "program_id": report["program_id"], "snapshot_id": report["snapshot_id"],
                             "snapshot_hash": report["snapshot_hash"], "revision": item["revision"],
                             "latest_revision": latest, "state": item["state"],
                             "content_sha256": item["content_fingerprint"],
                             "ready_for_submission": item["state"] == "approved" and fresh,
                             "fresh": fresh, "freshness_error": error},
                "data": data, "markdown": render_markdown(data) if item["state"] == "approved"
                else item["markdown_text"],
                "revision_history": [dict(row) for row in history],
                "approvals": [dict(row) for row in approvals],
                "events": [{**dict(row), "details": json.loads(row["details_json"])} for row in events]}

    def preview(self, report_id: str, revision: int | None = None) -> dict[str, Any]:
        result = self.show(report_id, revision)
        result["preview_only"] = True
        return result

    def approve(self, report_id: str, revision: int, approver: str, reason: str) -> dict[str, Any]:
        if not approver.strip() or not reason.strip():
            raise ValidationError("Report approval requires a named approver and reason")
        current_fingerprint, error = self._reconcile(report_id)
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            report = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
            if report is None:
                raise ValidationError(f"Report {report_id} does not exist")
            latest = connection.execute("SELECT * FROM report_revisions WHERE report_id=? "
                                        "ORDER BY revision DESC LIMIT 1", (report_id,)).fetchone()
            if latest is None or latest["revision"] != revision:
                raise SafetyError("Only the latest report revision can be approved")
            if current_fingerprint != latest["content_fingerprint"] or latest["state"] != "draft":
                raise SafetyError(f"Report content or scope is stale and cannot be approved: {error or latest['state']}")
            approval_id = "RPA-" + hashlib.sha256(
                f"{report_id}:{revision}:{uuid4()}".encode("utf-8")).hexdigest()[:24]
            timestamp = utc_now()
            connection.execute("INSERT INTO report_approvals VALUES(?,?,?,?,?,?,?)",
                               (approval_id, report_id, revision, latest["content_fingerprint"],
                                approver.strip(), reason.strip(), timestamp))
            connection.execute("UPDATE report_revisions SET state='approved' WHERE report_id=? AND revision=?",
                               (report_id, revision))
            self._event(connection, report_id, revision, "report_approved",
                        {"approval_id": approval_id, "approver": approver.strip(),
                         "reason": reason.strip(), "content_sha256": latest["content_fingerprint"]})
        return self.show(report_id, revision)["summary"]

    def export(self, report_id: str, output_dir: Path) -> dict[str, str]:
        current_fingerprint, error = self._reconcile(report_id)
        with self.database.connect() as connection:
            report = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
            if report is None:
                raise ValidationError(f"Report {report_id} does not exist")
            revision = connection.execute("SELECT * FROM report_revisions WHERE report_id=? "
                                          "ORDER BY revision DESC LIMIT 1", (report_id,)).fetchone()
            if (revision is None or revision["state"] != "approved"
                    or current_fingerprint != revision["content_fingerprint"]):
                raise SafetyError(f"Only the current human-approved report revision can be exported: {error or 'not approved'}")
            approval = connection.execute("SELECT approval_id,approver,reason,timestamp,content_fingerprint "
                                          "FROM report_approvals WHERE report_id=? AND revision=? "
                                          "AND content_fingerprint=? ORDER BY timestamp DESC LIMIT 1",
                                          (report_id, revision["revision"], revision["content_fingerprint"])).fetchone()
            if approval is None:
                raise SafetyError("A matching human report approval is required before export")
            data = json.loads(revision["data_json"])
            data["report"]["state"] = "approved"
            data["report"]["approval"] = dict(approval)
            markdown = render_markdown(data)
            revision_number = revision["revision"]
        destination = output_dir.expanduser().resolve()
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        json_path = destination / f"{report_id}-r{revision_number:04d}.json"
        markdown_path = destination / f"{report_id}-r{revision_number:04d}.md"
        _write_new(json_path, json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
        try:
            _write_new(markdown_path, markdown)
        except OSError:
            json_path.unlink(missing_ok=True)
            raise
        return {"json": str(json_path), "markdown": str(markdown_path),
                "submission": "not_submitted; manual submission required"}

    def _build_content(self, job_id: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            job = connection.execute("SELECT * FROM jobs WHERE job_id=?", (job_id,)).fetchone()
        if job is None:
            raise ValidationError(f"Assessment job {job_id} does not exist")
        if job["state"] != "completed":
            raise SafetyError("A report can only be generated from a completed assessment job")
        program = self.programs.show(job["program_id"])
        snapshot_view = self.snapshots.show(job["policy_id"], job["snapshot_id"])
        if snapshot_view["snapshot_sha256"] != job["snapshot_hash"]:
            raise SafetyError("Report job snapshot hash does not match the immutable snapshot")
        if snapshot_view["scope_approval_state"] != "approved":
            raise SafetyError("Report scope snapshot is no longer fully approved")
        with self.database.connect() as connection:
            binding = connection.execute("SELECT 1 FROM scope_bindings WHERE binding_id=? AND program_id=? "
                                         "AND snapshot_id=? AND snapshot_hash=?",
                                         (job["scope_binding_id"], job["program_id"], job["snapshot_id"],
                                          job["snapshot_hash"])).fetchone()
        if binding is None:
            raise SafetyError("Report job is not linked to the exact approved scope binding")
        entries = self.findings.list(job_id=job_id)
        findings: list[dict[str, Any]] = []
        for item in entries:
            detailed = self.findings.show(item["finding_id"])
            evidence = detailed.get("evidence") or {}
            raw_integrity = detailed.get("raw_output_excerpt") or {}
            authored = detailed.get("authored_content") or {}
            status = detailed["status"]
            missing: list[str] = []
            if not detailed.get("description"):
                missing.append("description")
            if not detailed.get("affected_file"):
                missing.append("affected_file")
            if not detailed.get("location"):
                missing.append("code_location")
            if not evidence.get("id"):
                missing.append("evidence_reference")
            if not (raw_integrity.get("sha256_matches")
                    and evidence.get("content_sha256_matches_raw")):
                missing.append("evidence_integrity_verification")
            if not authored.get("impact"):
                missing.append("impact")
            if not authored.get("attack_scenario"):
                missing.append("attack_scenario")
            if not authored.get("reproduction_steps"):
                missing.append("reproduction_steps")
            if not authored.get("remediation"):
                missing.append("specific_remediation")
            raw_relative = None
            try:
                raw_relative = str(Path(detailed["raw_output_path"]).resolve().relative_to(
                    self.settings.workspace.resolve()))
            except (OSError, ValueError):
                missing.append("raw_output_reference")
            findings.append({
                "finding_id": item["finding_id"],
                "primary_finding_id": detailed.get("primary_finding_id"),
                "classification": STATUS_LABELS[status], "status": status,
                "severity": detailed.get("severity") or "Unclassified",
                "original_scanner_severity": detailed["original_severity"],
                "severity_justification": detailed.get("severity_justification"),
                "confidence": detailed["confidence"], "category": detailed["category"],
                "title": detailed["title"], "description": detailed["description"],
                "affected_asset": detailed.get("repository"),
                "affected_file": detailed.get("affected_file"), "code_location": detailed.get("location"),
                "impact": authored.get("impact"), "attack_scenario": authored.get("attack_scenario"),
                "reproduction_steps": authored.get("reproduction_steps", []),
                "reproduction_evidence_ids": authored.get("reproduction_evidence_ids", []),
                "remediation_recommendation": authored.get("remediation"),
                "authored_content": authored or None,
                "evidence": {"evidence_id": detailed.get("evidence_ref"),
                             "record": evidence or None,
                             "recorded_at": evidence.get("recorded_at"),
                             "source": evidence.get("source"),
                             "evidence_fingerprint": detailed["evidence_fingerprint"],
                             "evidence_content_sha256": evidence.get("content_sha256"),
                             "raw_output_reference": raw_relative,
                             "raw_output_sha256": detailed["raw_output_sha256"],
                             "observed_raw_output_sha256": raw_integrity.get("observed_sha256"),
                             "integrity_matches": bool(raw_integrity.get("sha256_matches")
                                                        and evidence.get("content_sha256_matches_raw"))},
                "provenance": {"tool": detailed["tool"], "tool_version": detailed["tool_version"],
                               "execution_id": detailed["run_id"],
                               "execution_timestamp": detailed["execution_timestamp"],
                               "job_id": job_id, "scope_snapshot_hash": job["snapshot_hash"]},
                "validation": {"status": status, "review_history": detailed["reviews"]},
                "missing_information": sorted(set(missing)),
            })
        findings.sort(key=lambda item: (SEVERITY_ORDER.index(item["severity"])
                                        if item["severity"] in SEVERITY_ORDER else len(SEVERITY_ORDER),
                                        item["status"], item["title"].casefold(), item["finding_id"]))
        groups = [{"severity": severity,
                   "findings": [item for item in findings if item["severity"] == severity]}
                  for severity in SEVERITY_ORDER if any(item["severity"] == severity for item in findings)]
        status_counts: dict[str, int] = {}
        for item in findings:
            status_counts[item["status"]] = status_counts.get(item["status"], 0) + 1
        return {"program": {"program_id": program["program_id"], "name": program["name"],
                            "program_url": program["program_url"]},
                "scope": {"snapshot_id": job["snapshot_id"], "snapshot_hash": job["snapshot_hash"],
                          "approved_targets": snapshot_view["authorized_targets"],
                          "source_policy": snapshot_view["snapshot"]["source_policy"]},
                "executive_summary": {"assessment_job_id": job_id,
                                      "finding_count": len(findings),
                                      "confirmed_count": status_counts.get("confirmed", 0),
                                      "accepted_unconfirmed_count": status_counts.get("accepted", 0),
                                      "needs_review_count": status_counts.get("needs_review", 0)
                                      + status_counts.get("new", 0),
                                      "disposition_counts": dict(sorted(status_counts.items())),
                                      "statement": "Only findings explicitly confirmed by human review are classified as confirmed."},
                "findings_by_severity": groups, "findings": findings}

    def _reconcile(self, report_id: str) -> tuple[str | None, str | None]:
        with self.database.connect() as connection:
            report = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
        if report is None:
            raise ValidationError(f"Report {report_id} does not exist")
        try:
            current = self._build_content(report["job_id"])
            fingerprint = _sha256(_canonical(current))
            reason = None
        except (SafetyError, ValidationError) as exc:
            fingerprint = None
            reason = str(exc)
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute("SELECT revision,content_fingerprint,state FROM report_revisions "
                                      "WHERE report_id=? ORDER BY revision", (report_id,)).fetchall()
            for row in rows:
                mismatch = fingerprint is None or row["content_fingerprint"] != fingerprint
                if mismatch and row["state"] in {"approved", "draft"}:
                    connection.execute("UPDATE report_revisions SET state='invalidated' "
                                       "WHERE report_id=? AND revision=?", (report_id, row["revision"]))
                    self._event(connection, report_id, row["revision"], "approval_invalidated",
                                {"reason": reason or "finding, evidence, or scope content changed",
                                 "previous_fingerprint": row["content_fingerprint"],
                                 "current_fingerprint": fingerprint})
                if mismatch:
                    fresh = False
        return fingerprint, reason

    @staticmethod
    def _event(connection: sqlite3.Connection, report_id: str, revision: int, event: str,
                details: dict[str, Any]) -> None:
        connection.execute("INSERT INTO report_events VALUES(?,?,?,?,?,?)",
                           (str(uuid4()), report_id, revision, event,
                            json.dumps(details, sort_keys=True), utc_now()))


def render_markdown(payload: dict[str, Any]) -> str:
    report = payload["report"]
    program = payload["program"]
    scope = payload["scope"]
    summary = payload["executive_summary"]
    lines = [f"# Security Assessment Report — {program['name']}", "",
             f"- Report ID: `{report['report_id']}`", f"- Revision: {report['revision']}",
             f"- Created: {report['created_at']}", f"- State: **{report['state'].upper()}**",
             "- Submission: manual only; this framework never submits reports", "",
             "## Program and approved scope", "", f"- Program URL: {program['program_url']}",
             f"- Scope snapshot: `{scope['snapshot_id']}`",
             f"- Scope SHA-256: `{scope['snapshot_hash']}`", "",
             "## Executive summary", "", summary["statement"], "",
             f"- Findings represented: {summary['finding_count']}",
             f"- Human-confirmed: {summary['confirmed_count']}",
             f"- Accepted but unconfirmed: {summary['accepted_unconfirmed_count']}",
             f"- New or needing review: {summary['needs_review_count']}", "",
             "> Scanner results are not confirmed vulnerabilities unless the classification below says **Confirmed**.", ""]
    if report.get("approval"):
        approval = report["approval"]
        lines[6:6] = [f"- Approved by: {approval['approver']}",
                      f"- Approval time: {approval['timestamp']}",
                      f"- Approval reason: {approval['reason']}"]
    for group in payload["findings_by_severity"]:
        lines.extend([f"## {group['severity']} severity", ""])
        for item in group["findings"]:
            lines.extend([f"### {item['title']}", "", f"- Classification: **{item['classification']}**",
                          f"- Finding ID: `{item['finding_id']}`", f"- Confidence: {item['confidence']}",
                          f"- Category: {item['category']}",
                          f"- Affected asset: {item['affected_asset'] or 'Not recorded'}",
                          f"- File and location: {item['affected_file'] or 'Not recorded'}"
                          + (f":{item['code_location']}" if item["code_location"] else ""), "",
                          "**Description**", "", item["description"] or "Not provided by the source finding.", "",
                          "**Impact**", "", item["impact"] or "Not established by available evidence; human impact analysis is required.", "",
                          "**Attack scenario**", "", item["attack_scenario"] or "Not documented in available evidence.", "",
                          "**Reproduction**", ""])
            if item["reproduction_steps"]:
                for index, step in enumerate(item["reproduction_steps"], 1):
                    evidence_ids = item["reproduction_evidence_ids"][index - 1]
                    lines.append(f"{index}. {step} (evidence: {', '.join(evidence_ids)})")
                lines.append("")
            else:
                lines.extend(["No reproduction steps have been authored.", ""])
            lines.extend([
                          "**Evidence and provenance**", "",
                          f"- Evidence reference: `{item['evidence']['evidence_id'] or 'missing'}`",
                          f"- Evidence fingerprint: `{item['evidence']['evidence_fingerprint']}`",
                          f"- Raw output: `{item['evidence']['raw_output_reference'] or 'missing'}`",
                          f"- Raw output SHA-256: `{item['evidence']['raw_output_sha256']}`",
                          f"- Integrity verified: {item['evidence']['integrity_matches']}",
                          f"- Tool: {item['provenance']['tool']} {item['provenance']['tool_version'] or 'version unavailable'}",
                          f"- Execution ID: `{item['provenance']['execution_id']}`",
                          f"- Executed at: {item['provenance']['execution_timestamp']}",
                          f"- Scope snapshot hash: `{item['provenance']['scope_snapshot_hash']}`", "",
                          "**Remediation recommendation**", "",
                          item["remediation_recommendation"] or "Not supplied by source evidence; code-specific remediation requires human review.", "",
                          "**Validation**", "", f"- Status: {item['validation']['status']}",
                          f"- Original scanner severity: {item['original_scanner_severity']}",
                          f"- Current severity: {item['severity']}"])
            if item["authored_content"]:
                lines.append(f"- Report detail author: {item['authored_content']['author']} "
                             f"(revision {item['authored_content']['revision']})")
            if item["severity_justification"]:
                lines.append(f"- Severity adjustment: {item['severity_justification']}")
            if item["primary_finding_id"]:
                lines.append(f"- Duplicate of: `{item['primary_finding_id']}`")
            if item["missing_information"]:
                lines.append(f"- Missing information: {', '.join(item['missing_information'])}")
            lines.append("")
    if not payload["findings_by_severity"]:
        lines.extend(["## Findings", "", "No findings are recorded for this assessment job.", ""])
    lines.extend(["## Review notice", "",
                  "This report is a local review artifact. It is ready for manual submission only after a human approves this exact revision. Approval does not submit it.", ""])
    return "\n".join(lines)
