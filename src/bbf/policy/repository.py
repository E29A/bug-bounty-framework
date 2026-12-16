"""Permission-restricted local storage and append-only policy audit events."""

from __future__ import annotations

import json
import hashlib
import os
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

from bbf.config import Settings
from bbf.errors import ValidationError
from bbf.models import utc_now
from bbf.policy.retrieval import (MAX_RESPONSE_BYTES, SUPPORTED_CONTENT_TYPES,
                                  PolicyFetchError, RetrievedPolicy, safe_url_reference)

POLICY_ID_RE = re.compile(r"^[0-9a-f-]{36}$")


def _secure_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _write_json(path: Path, data: Any, exclusive: bool = False) -> None:
    serialized = json.dumps(data, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if exclusive else os.O_TRUNC)
    descriptor = os.open(path, flags, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(serialized)
        stream.flush()
        os.fsync(stream.fileno())


class PolicyRepository:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.root = settings.workspace / "policies"
        _secure_dir(self.root)

    def _directory(self, policy_id: str) -> Path:
        if not POLICY_ID_RE.fullmatch(policy_id):
            raise ValidationError("Invalid policy id")
        return self.root / policy_id

    def record_retrieval(self, result: RetrievedPolicy) -> str:
        if len(result.content) > MAX_RESPONSE_BYTES:
            raise ValidationError("Retrieved policy exceeds the configured 2 MB storage limit")
        if hashlib.sha256(result.content).hexdigest() != result.content_sha256:
            raise ValidationError("Retrieved policy content hash does not match its bytes")
        policy_id = str(uuid4())
        directory = self._directory(policy_id)
        _secure_dir(directory)
        metadata = {
            "policy_id": policy_id,
            "retrieval_status": "retrieved",
            "original_url": result.original_url,
            "final_url": result.final_url,
            "retrieved_at": result.retrieved_at,
            "http_status": result.http_status,
            "content_type": result.content_type,
            "content_sha256": result.content_sha256,
            "redirect_history": [row.__dict__ for row in result.redirect_history],
            "document_file": "source.bin",
        }
        _write_json(directory / "retrieval.json", metadata, exclusive=True)
        descriptor = os.open(directory / "source.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(result.content)
            stream.flush()
            os.fsync(stream.fileno())
        self.audit({"event": "policy_retrieved", "policy_id": policy_id,
                    "source_url": result.original_url, "timestamp": utc_now(),
                    "content_sha256": result.content_sha256})
        return policy_id

    def record_import(self, source_url: str, content_type: str, content: bytes) -> str:
        from urllib.parse import parse_qsl, urlsplit

        try:
            parts = urlsplit(source_url)
            hostname = parts.hostname
        except ValueError as exc:
            raise ValidationError(f"Malformed policy source URL: {exc}") from exc
        if parts.scheme not in {"http", "https"} or not hostname:
            raise ValidationError("Policy source reference must be an absolute HTTP(S) URL")
        if parts.username or parts.password or parts.fragment:
            raise ValidationError("Policy source references cannot contain credentials or fragments")
        if any(key.lower() in {"access_token", "api_key", "apikey", "auth", "authorization",
                               "code", "key", "password", "secret", "session", "signature", "token"}
               for key, _ in parse_qsl(parts.query, keep_blank_values=True)):
            raise ValidationError("Policy source reference contains a credential-like query parameter")
        content_type = content_type.split(";", 1)[0].strip().lower()
        if content_type not in SUPPORTED_CONTENT_TYPES:
            raise ValidationError(f"Unsupported policy content type: {content_type}")
        if not content or len(content) > MAX_RESPONSE_BYTES:
            raise ValidationError("Imported policy document must be non-empty and within the 2 MB limit")
        from datetime import UTC, datetime

        policy_id = str(uuid4())
        directory = self._directory(policy_id)
        _secure_dir(directory)
        digest = hashlib.sha256(content).hexdigest()
        metadata: dict[str, Any] = {"policy_id": policy_id, "retrieval_status": "imported",
                    "original_url": source_url, "final_url": source_url,
                    "retrieved_at": datetime.now(UTC).isoformat(), "http_status": None,
                    "content_type": content_type, "content_sha256": digest,
                    "redirect_history": [], "document_file": "source.bin",
                    "imported_from_local_file": True}
        _write_json(directory / "retrieval.json", metadata, exclusive=True)
        descriptor = os.open(directory / "source.bin", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        self.audit({"event": "policy_imported", "policy_id": policy_id,
                    "source_url": source_url, "timestamp": metadata["retrieved_at"],
                    "content_sha256": digest})
        return policy_id

    def record_failure(self, url: str, error: PolicyFetchError) -> str:
        policy_id = str(uuid4())
        directory = self._directory(policy_id)
        _secure_dir(directory)
        metadata = {"policy_id": policy_id, "retrieval_status": "failed",
                    "original_url": safe_url_reference(url), "failed_at": utc_now(),
                    "final_url": safe_url_reference(error.final_url) if error.final_url else None,
                    "http_status": error.http_status,
                    "redirect_history": [
                        {"url": safe_url_reference(item.url), "status": item.status,
                         "location": safe_url_reference(item.location)}
                        for item in error.redirect_history
                    ],
                    "error": str(error)}
        _write_json(directory / "retrieval.json", metadata, exclusive=True)
        self.audit({"event": "policy_retrieval_failed", "policy_id": policy_id,
                    "source_url": safe_url_reference(url), "timestamp": utc_now(),
                    "http_status": error.http_status,
                    "final_url": safe_url_reference(error.final_url) if error.final_url else None,
                    "error": str(error)})
        return policy_id

    def metadata(self, policy_id: str) -> dict:
        path = self._directory(policy_id) / "retrieval.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Cannot load policy record {policy_id}: {exc}") from exc

    def document_text(self, policy_id: str) -> tuple[dict, bytes]:
        directory = self._directory(policy_id)
        metadata = self.metadata(policy_id)
        if metadata.get("retrieval_status") not in {"retrieved", "imported"}:
            raise ValidationError(f"Policy {policy_id} was not retrieved or imported successfully")
        try:
            with (directory / "source.bin").open("rb") as stream:
                content = stream.read(MAX_RESPONSE_BYTES + 1)
        except OSError as exc:
            raise ValidationError(f"Cannot read stored policy document: {exc}") from exc
        if len(content) > MAX_RESPONSE_BYTES:
            raise ValidationError("Stored policy document exceeds the 2 MB limit")
        return metadata, content

    def save_extraction(self, policy_id: str, extraction: dict, replace: bool = False) -> None:
        directory = self._directory(policy_id)
        self.metadata(policy_id)
        path = directory / "extraction.json"
        if path.exists() and not replace:
            raise ValidationError("Policy is already parsed; fetch a new policy version to reparse")
        _write_json(path, extraction, exclusive=not replace)

    def extraction(self, policy_id: str) -> dict:
        path = self._directory(policy_id) / "extraction.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"No valid extraction for policy {policy_id}: {exc}") from exc

    def save_candidate_review(self, policy_id: str, candidate_id: str, decision: str,
                              note: str, reviewer: str, resolve_as: str | None = None) -> dict:
        extraction = self.extraction(policy_id)
        candidates = extraction["candidates"]
        candidate = next((item for item in candidates
                          if item.get("candidate_id") == candidate_id), None)
        if candidate is None:
            self.audit({"event": "candidate_review_failed", "policy_id": policy_id,
                        "candidate_id": candidate_id, "decision": decision,
                        "timestamp": utc_now(), "reason": "candidate_not_found"})
            raise ValidationError("Candidate does not exist in this policy extraction")
        if decision not in {"accepted", "rejected", "ambiguous"}:
            raise ValidationError("Candidate decision must be accepted, rejected, or ambiguous")
        if candidate["policy_disposition"] == "out_of_scope" and decision == "accepted":
            self.audit({"event": "candidate_review_failed", "policy_id": policy_id,
                        "candidate_id": candidate_id, "decision": decision,
                        "timestamp": utc_now(), "reason": "out_of_scope_cannot_be_accepted"})
            raise ValidationError("An explicitly out-of-scope asset cannot be accepted")
        if candidate.get("wildcard") and decision == "accepted":
            self.audit({"event": "candidate_review_failed", "policy_id": policy_id,
                        "candidate_id": candidate_id, "decision": decision,
                        "timestamp": utc_now(), "reason": "wildcard_scope_forbidden"})
            raise ValidationError("Wildcard assets cannot enter a verified scope snapshot")
        if candidate.get("conflict") and decision == "accepted":
            group = candidate.get("conflict_group")
            statements = [item for item in candidates if item.get("conflict_group") == group]
            if any(item.get("policy_disposition") == "out_of_scope" for item in statements):
                self.audit({"event": "candidate_review_failed", "policy_id": policy_id,
                            "candidate_id": candidate_id, "decision": decision,
                            "timestamp": utc_now(), "reason": "conflict_includes_out_of_scope"})
                raise ValidationError("A conflict containing an out-of-scope statement cannot be accepted")
        if decision == "accepted" and (
            candidate["status"] == "ambiguous"
            or candidate.get("policy_disposition") == "ambiguous"
            or candidate.get("conflict")
        ):
            if resolve_as != "in_scope" or not note.strip():
                raise ValidationError(
                    "Manual resolution requires --resolve-as in_scope and a non-empty note"
                )
        elif resolve_as is not None:
            raise ValidationError("--resolve-as is only valid when accepting an ambiguous candidate")
        if not reviewer.strip():
            raise ValidationError("Candidate review requires a named reviewer")
        previous = candidate["status"]
        candidate["status"] = decision
        candidate["review"] = {"reviewer": reviewer.strip(), "decision": decision,
                               "note": note.strip(), "timestamp": utc_now(),
                               "resolved_conflict": bool(candidate.get("conflict") and decision == "accepted")}
        if resolve_as:
            candidate["reviewed_disposition"] = resolve_as
        self.save_extraction(policy_id, extraction, replace=True)
        event = {"event": "candidate_reviewed", "policy_id": policy_id,
                 "candidate_id": candidate_id, "previous_status": previous,
                 "decision": decision, "reviewer": reviewer.strip(),
                 "note": note.strip(), "timestamp": utc_now()}
        self.audit(event)
        return candidate

    def audit(self, event: dict) -> None:
        path = self.settings.audit_path
        _secure_dir(path.parent)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(descriptor, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
