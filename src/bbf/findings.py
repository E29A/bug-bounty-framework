"""Persistent finding registry, conservative deduplication, and human validation."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, List
from uuid import uuid4

from bbf.config import Settings
from bbf.database import StateDatabase
from bbf.errors import SafetyError, ValidationError
from bbf.models import utc_now

SEVERITIES = {"Critical", "High", "Medium", "Low", "Informational"}
STATUSES = {"new", "duplicate", "needs_review", "false_positive", "accepted", "confirmed", "rejected"}
TRANSITIONS = {
    "new": {"needs_review"},
    "duplicate": set(),
    "needs_review": {"accepted", "rejected", "false_positive"},
    "accepted": {"confirmed", "rejected", "false_positive", "needs_review"},
    "confirmed": {"rejected", "false_positive", "needs_review"},
    "false_positive": {"needs_review"},
    "rejected": {"needs_review"},
}


def _normalize(value: str | None) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (value or "").casefold()).strip()


def _canonical_severity(value: str | None) -> str | None:
    normalized = (value or "").strip().casefold()
    return {
        "critical": "Critical", "high": "High", "error": "High",
        "medium": "Medium", "warning": "Low", "low": "Low",
        "informational": "Informational", "info": "Informational", "note": "Informational",
    }.get(normalized)


def _canonical_confidence(value: str | None) -> str:
    normalized = (value or "").strip().casefold()
    return {"high": "High", "medium": "Medium", "low": "Low",
            "unclassified": "Unclassified", "unknown": "Unclassified"}.get(normalized, "Unclassified")


def _category(title: str, tool: str) -> str:
    value = _normalize(title)
    for term, category in (("reentrancy", "reentrancy"), ("injection", "injection"),
                           ("sql", "sql_injection"), ("xss", "cross_site_scripting"),
                           ("access control", "access_control"), ("authorization", "access_control"),
                           ("overflow", "arithmetic_overflow"), ("underflow", "arithmetic_underflow"),
                           ("path traversal", "path_traversal"), ("ssrf", "server_side_request_forgery"),
                           ("deserialization", "deserialization"), ("authentication", "authentication")):
        if term in value:
            return category
    # A scanner rule identifier is a useful category discriminator when no
    # standard vulnerability family can be identified from its title.
    return f"{tool}:{value or 'unspecified_rule'}"


def _stable_id(source_finding_id: str) -> str:
    return "FND-" + hashlib.sha256(source_finding_id.encode("utf-8")).hexdigest()[:32]


class FindingRegistry:
    """Owns scanner finding occurrences and append-only human review history."""

    def __init__(self, settings: Settings, database: StateDatabase | None = None) -> None:
        self.settings = settings
        self.database = database or StateDatabase(settings.database_path)

    def sync_all(self) -> int:
        """Import any Phase 5 records created before the registry was added."""
        with self.database.connect() as connection:
            rows = connection.execute(
                "SELECT f.finding_id FROM assessment_findings f "
                "LEFT JOIN finding_registry r ON r.source_finding_id=f.finding_id "
                "WHERE r.finding_id IS NULL ORDER BY f.rowid").fetchall()
        return sum(self._ingest(source["finding_id"]) for source in rows)

    def sync_run(self, run_id: str) -> int:
        with self.database.connect() as connection:
            rows = connection.execute("SELECT finding_id FROM assessment_findings WHERE run_id=? ORDER BY rowid",
                                      (run_id,)).fetchall()
        return sum(self._ingest(row["finding_id"]) for row in rows)

    def _ingest(self, source_id: str) -> int:
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute("SELECT 1 FROM finding_registry WHERE source_finding_id=?",
                                          (source_id,)).fetchone()
            if existing:
                return 0
            row = connection.execute(
                "SELECT f.*,r.started_at,r.raw_path,r.raw_sha256,r.tool AS run_tool,"
                "r.version AS run_version,r.job_id,p.plan_json "
                "FROM assessment_findings f JOIN assessment_runs r ON r.run_id=f.run_id "
                "JOIN assessment_plans p ON p.plan_hash=r.plan_hash WHERE f.finding_id=?", (source_id,)
            ).fetchone()
            if row is None:
                raise ValidationError(f"Scanner finding {source_id} does not exist")
            provenance = json.loads(row["provenance_json"])
            plan = json.loads(row["plan_json"])
            category = _category(row["title"], row["tool"])
            normalized_title = _normalize(row["title"])
            normalized_file = _normalize(row["file"])
            location = (row["location"] or "").strip().casefold()
            evidence_text = _normalize(row["description"])
            evidence_fingerprint = hashlib.sha256(evidence_text.encode("utf-8")).hexdigest()
            material = "\0".join((normalized_title, _normalize(category), normalized_file,
                                   location, evidence_fingerprint))
            dedup_fingerprint = hashlib.sha256(material.encode("utf-8")).hexdigest()
            primary = connection.execute(
                "SELECT finding_id FROM finding_registry WHERE dedup_fingerprint=? "
                "AND status!='duplicate' ORDER BY created_at,finding_id LIMIT 1", (dedup_fingerprint,)
            ).fetchone()
            status = "duplicate" if primary else "new"
            primary_id = primary["finding_id"] if primary else None
            identifier = _stable_id(source_id)
            repository = plan.get("target", {}).get("value")
            original_severity = row["severity"] or "unclassified"
            original_confidence = row["confidence"] or "unclassified"
            connection.execute(
                "INSERT INTO finding_registry(finding_id,source_finding_id,run_id,primary_finding_id,"
                "dedup_fingerprint,title,description,category,severity,original_severity,"
                "severity_justification,confidence,original_confidence,status,tool,tool_version,repository,"
                "affected_file,location,evidence_ref,evidence_fingerprint,raw_output_path,raw_output_sha256,"
                "execution_timestamp,provenance_json,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,NULL,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (identifier, source_id, row["run_id"], primary_id, dedup_fingerprint,
                 row["title"], row["description"], category, _canonical_severity(original_severity),
                 original_severity, _canonical_confidence(original_confidence), original_confidence,
                 status, row["tool"], row["run_version"], repository, row["file"], row["location"],
                 row["evidence_ref"], evidence_fingerprint, row["raw_path"], row["raw_sha256"],
                 row["started_at"], json.dumps(provenance, sort_keys=True), utc_now(), utc_now()),
            )
            return 1

    def list(self, *, status: str | None = None, severity: str | None = None,
             tool: str | None = None, job_id: str | None = None) -> list[dict[str, Any]]:
        self.sync_all()
        clauses: list[str] = []
        values: list[str] = []
        for field, value in (("status", status), ("severity", severity), ("tool", tool)):
            if value is not None:
                clauses.append(f"{field}=?")
                values.append(value)
        if job_id is not None:
            clauses.append("run_id IN (SELECT run_id FROM assessment_runs WHERE job_id=?)")
            values.append(job_id)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.database.connect() as connection:
            rows = connection.execute("SELECT * FROM finding_registry" + where +
                                      " ORDER BY created_at,finding_id", values).fetchall()
        return [self._decode(row) for row in rows]

    def show(self, finding_id: str) -> dict[str, Any]:
        self.sync_all()
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM finding_registry WHERE finding_id=?", (finding_id,)).fetchone()
            if row is None:
                raise ValidationError(f"Finding {finding_id} does not exist")
            finding = self._decode(row)
            reviews = connection.execute("SELECT * FROM finding_reviews WHERE finding_id=? "
                                         "ORDER BY timestamp,review_id", (finding_id,)).fetchall()
            authored = connection.execute("SELECT * FROM finding_authored_revisions WHERE finding_id=? "
                                          "ORDER BY revision", (finding_id,)).fetchall()
        # Evidence JSONL remains the source of record. Read it without changing it.
        evidence = self._read_evidence(finding["evidence_ref"])
        raw_excerpt = self._read_raw(finding["raw_output_path"], finding["raw_output_sha256"])
        if evidence is not None:
            evidence["content_sha256_matches_raw"] = (
                evidence.get("content_sha256") == finding["raw_output_sha256"])
        finding["evidence"] = evidence
        finding["raw_output_excerpt"] = raw_excerpt
        finding["reviews"] = [dict(item) for item in reviews]
        authored_history = [{**dict(item),
                             "reproduction_steps": json.loads(item["reproduction_steps_json"]),
                             "reproduction_evidence_ids": json.loads(item["reproduction_evidence_json"])}
                            for item in authored]
        finding["authorship_history"] = authored_history
        finding["authored_content"] = authored_history[-1] if authored_history else None
        return finding

    def author(self, finding_id: str, author: str, *, impact: str | None = None,
               attack_scenario: str | None = None, reproduction_steps: List[str] | None = None,
               reproduction_evidence_ids: List[str] | None = None,
               remediation: str | None = None) -> dict[str, Any]:
        if not author.strip():
            raise ValidationError("Finding content author is required")
        if not any(value is not None for value in
                   (impact, attack_scenario, reproduction_steps, remediation)):
            raise ValidationError("Provide at least one human-authored report detail")
        if reproduction_steps is not None and any(
                not isinstance(step, str) or not step.strip() for step in reproduction_steps):
            raise ValidationError("Each reproduction step must be non-empty text")
        if reproduction_steps is not None and reproduction_steps:
            if reproduction_evidence_ids is None or len(reproduction_evidence_ids) != len(reproduction_steps):
                raise ValidationError("Each reproduction step requires a reference to existing evidence")
            if any(not self._read_evidence(reference) for reference in reproduction_evidence_ids):
                raise ValidationError("Reproduction evidence references must exist in the evidence JSONL store")
        elif reproduction_evidence_ids:
            raise ValidationError("Reproduction evidence references require reproduction steps")
        self.sync_all()
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            finding = self._get_row(connection, finding_id)
            if finding["status"] == "duplicate":
                raise SafetyError("Author report details on the linked primary finding")
            previous = connection.execute("SELECT * FROM finding_authored_revisions "
                                          "WHERE finding_id=? ORDER BY revision DESC LIMIT 1",
                                          (finding_id,)).fetchone()
            revision = (previous["revision"] + 1) if previous else 1
            current = {
                "impact": previous["impact"] if previous and impact is None else impact,
                "attack_scenario": previous["attack_scenario"] if previous and attack_scenario is None
                else attack_scenario,
                "reproduction_steps": json.loads(previous["reproduction_steps_json"])
                if previous and reproduction_steps is None else (reproduction_steps or []),
                "reproduction_evidence_ids": json.loads(previous["reproduction_evidence_json"])
                if previous and reproduction_steps is None and reproduction_evidence_ids is None
                else (reproduction_evidence_ids or []),
                "remediation": previous["remediation"] if previous and remediation is None else remediation,
            }
            timestamp = utc_now()
            connection.execute("INSERT INTO finding_authored_revisions VALUES(?,?,?,?,?,?,?,?,?)",
                               (finding_id, revision, author.strip(), current["impact"],
                                current["attack_scenario"],
                                json.dumps(current["reproduction_steps"], ensure_ascii=False),
                                json.dumps(current["reproduction_evidence_ids"]),
                                current["remediation"], timestamp))
        return self.show(finding_id)

    def review(self, finding_id: str, reviewer: str, notes: str) -> dict[str, Any]:
        if not reviewer.strip() or not notes.strip():
            raise ValidationError("Reviewer identity and review notes are required")
        self.sync_all()
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._get_row(connection, finding_id)
            previous = row["status"]
            if previous == "duplicate":
                raise SafetyError("Review the linked primary finding; duplicate records cannot be validated separately")
            if "needs_review" not in TRANSITIONS[previous] and previous != "needs_review":
                raise SafetyError(f"Finding in status {previous} cannot enter review")
            self._record_review(connection, row, reviewer, "review", notes,
                                "needs_review", row["severity"], None)
        return self.show(finding_id)

    def validate(self, finding_id: str, status: str, reviewer: str, notes: str,
                 severity: str | None = None, justification: str | None = None) -> dict[str, Any]:
        if status not in {"accepted", "confirmed", "rejected", "false_positive"}:
            raise ValidationError("Validation status must be accepted, confirmed, rejected, or false_positive")
        if not reviewer.strip() or not notes.strip():
            raise ValidationError("Reviewer identity and validation notes are required")
        if severity is not None and severity not in SEVERITIES:
            raise ValidationError(f"Severity must be one of {sorted(SEVERITIES)}")
        if severity is not None and not (justification or "").strip():
            raise ValidationError("A severity adjustment requires a justification")
        self.sync_all()
        with self.database.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = self._get_row(connection, finding_id)
            previous = row["status"]
            if previous == "duplicate":
                raise SafetyError("Duplicate findings are linked to a primary; validate the primary instead")
            if status not in TRANSITIONS[previous]:
                raise SafetyError(f"Invalid finding transition: {previous} -> {status}")
            current_severity = severity or row["severity"]
            self._record_review(connection, row, reviewer, "validate", notes, status,
                                current_severity, justification)
        return self.show(finding_id)

    def duplicates(self, finding_id: str | None = None) -> List[dict[str, Any]]:
        self.sync_all()
        with self.database.connect() as connection:
            if finding_id:
                row = connection.execute("SELECT status,primary_finding_id FROM finding_registry WHERE finding_id=?",
                                         (finding_id,)).fetchone()
                if row is None:
                    raise ValidationError(f"Finding {finding_id} does not exist")
                primary_id = row["primary_finding_id"] if row["status"] == "duplicate" else finding_id
                rows = connection.execute("SELECT * FROM finding_registry WHERE finding_id=? "
                                          "OR primary_finding_id=? ORDER BY created_at,finding_id",
                                          (primary_id, primary_id)).fetchall()
            else:
                rows = connection.execute("SELECT * FROM finding_registry WHERE status='duplicate' "
                                          "ORDER BY created_at,finding_id").fetchall()
        return [self._decode(row) for row in rows]

    def statistics(self) -> dict[str, Any]:
        records = self.list()
        return {"total": len(records),
                "by_status": self._count(records, "status"),
                "by_severity": self._count(records, "severity"),
                "by_confidence": self._count(records, "confidence"),
                "confirmed": sum(row["status"] == "confirmed" for row in records)}

    @staticmethod
    def _count(records: List[dict[str, Any]], field: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        for row in records:
            value = row[field] or "Unclassified"
            counts[value] = counts.get(value, 0) + 1
        return dict(sorted(counts.items()))

    @staticmethod
    def _get_row(connection: sqlite3.Connection, finding_id: str) -> sqlite3.Row:
        row = connection.execute("SELECT * FROM finding_registry WHERE finding_id=?", (finding_id,)).fetchone()
        if row is None:
            raise ValidationError(f"Finding {finding_id} does not exist")
        return row

    @staticmethod
    def _record_review(connection: sqlite3.Connection, row: sqlite3.Row, reviewer: str,
                       action: str, notes: str, status: str, severity: str | None,
                       justification: str | None) -> None:
        timestamp = utc_now()
        connection.execute("INSERT INTO finding_reviews VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           (str(uuid4()), row["finding_id"], reviewer.strip(), action, notes.strip(),
                            row["status"], status, row["severity"], severity, justification, timestamp))
        connection.execute("UPDATE finding_registry SET status=?,severity=?,severity_justification=?,updated_at=? "
                           "WHERE finding_id=?",
                           (status, severity, justification if severity != row["severity"] else
                            row["severity_justification"], timestamp, row["finding_id"]))

    def _read_evidence(self, evidence_id: str | None) -> dict[str, Any] | None:
        if not evidence_id:
            return None
        path = self.settings.workspace / "evidence.jsonl"
        try:
            with path.open(encoding="utf-8") as stream:
                for line in stream:
                    try:
                        item = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if item.get("id") == evidence_id:
                        return item
        except (OSError, json.JSONDecodeError):
            return None
        return None

    def _read_raw(self, path_text: str, expected_sha256: str) -> dict[str, Any] | None:
        try:
            path = Path(path_text).resolve(strict=True)
            path.relative_to(self.settings.workspace.resolve())
            size = path.stat().st_size
            if size > 8 * 1024 * 1024:
                return {"excerpt": None, "sha256_matches": False, "bytes": size,
                        "notice": "Raw output exceeds the display verification size limit"}
            digest = hashlib.sha256()
            excerpt = bytearray()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(64 * 1024), b""):
                    digest.update(chunk)
                    if len(excerpt) < 16_384:
                        excerpt.extend(chunk[:16_384 - len(excerpt)])
            return {"excerpt": bytes(excerpt).decode("utf-8", errors="replace"),
                    "sha256_matches": digest.hexdigest() == expected_sha256,
                    "observed_sha256": digest.hexdigest(),
                    "bytes": size}
        except OSError:
            return None
        except ValueError:
            return None

    @staticmethod
    def _decode(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["provenance"] = json.loads(item.pop("provenance_json"))
        return item
