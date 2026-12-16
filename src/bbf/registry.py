"""Persistent program and policy-version registry."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, List
from uuid import uuid4

from bbf.config import Settings
from bbf.database import StateDatabase
from bbf.errors import SafetyError, ValidationError
from bbf.intake import validate_http_url
from bbf.models import utc_now
from bbf.policy.repository import PolicyRepository
from bbf.policy.snapshots import ScopeSnapshots

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
PROGRAM_STATUSES = {"active", "paused", "archived"}


def _row(row: Any) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


class ProgramRegistry:
    def __init__(self, settings: Settings, database: StateDatabase | None = None,
                 policies: PolicyRepository | None = None,
                 snapshots: ScopeSnapshots | None = None) -> None:
        self.settings = settings
        self.database = database or StateDatabase(settings.database_path)
        self.policies = policies or PolicyRepository(settings)
        self.snapshots = snapshots or ScopeSnapshots(settings, self.policies)

    def add(self, name: str, program_url: str, platform: str | None = None,
            metadata: dict[str, Any] | None = None, status: str = "active") -> dict:
        if not name.strip():
            raise ValidationError("Program name cannot be empty")
        validate_http_url(program_url, "Program URL")
        if status not in PROGRAM_STATUSES:
            raise ValidationError(f"Program status must be one of {sorted(PROGRAM_STATUSES)}")
        if metadata is not None and not isinstance(metadata, dict):
            raise ValidationError("Program metadata must be a JSON object")
        program_id = str(uuid4())
        timestamp = utc_now()
        with self.database.connect() as connection:
            connection.execute(
                "INSERT INTO programs(program_id,name,program_url,platform,status,metadata_json,"
                "review_required,created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)",
                (program_id, name.strip(), program_url, platform, status,
                 json.dumps(metadata or {}, sort_keys=True), timestamp, timestamp),
            )
        return self.show(program_id)

    def list(self, status: str | None = None) -> list[dict]:
        with self.database.connect() as connection:
            if status is None:
                rows = connection.execute(
                    "SELECT p.*,v.version_number AS current_policy_version,"
                    "v.content_sha256 AS current_policy_sha256 FROM programs p "
                    "LEFT JOIN policy_versions v ON v.program_id=p.program_id "
                    "AND v.version_number=(SELECT MAX(v2.version_number) FROM policy_versions v2 "
                    "WHERE v2.program_id=p.program_id) ORDER BY p.created_at"
                ).fetchall()
            else:
                if status not in PROGRAM_STATUSES:
                    raise ValidationError("Unsupported program status filter")
                rows = connection.execute(
                    "SELECT p.*,v.version_number AS current_policy_version,"
                    "v.content_sha256 AS current_policy_sha256 FROM programs p "
                    "LEFT JOIN policy_versions v ON v.program_id=p.program_id "
                    "AND v.version_number=(SELECT MAX(v2.version_number) FROM policy_versions v2 "
                    "WHERE v2.program_id=p.program_id) WHERE p.status=? ORDER BY p.created_at",
                    (status,),
                ).fetchall()
        return [self._decode_program(row) for row in rows]

    def show(self, program_id: str) -> dict:
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM programs WHERE program_id=?",
                                     (program_id,)).fetchone()
            if row is None:
                raise ValidationError(f"Program {program_id} does not exist")
            versions = connection.execute(
                "SELECT * FROM policy_versions WHERE program_id=? ORDER BY version_number",
                (program_id,),
            ).fetchall()
            bindings = connection.execute(
                "SELECT * FROM scope_bindings WHERE program_id=? ORDER BY approved_at",
                (program_id,),
            ).fetchall()
        program = self._decode_program(row)
        program["policy_versions"] = [dict(item) for item in versions]
        program["scope_bindings"] = [dict(item) for item in bindings]
        return program

    @staticmethod
    def _decode_program(row: Any) -> dict:
        value = dict(row)
        value["metadata"] = json.loads(value.pop("metadata_json"))
        value["review_required"] = bool(value["review_required"])
        return value

    def update(self, program_id: str, *, name: str | None = None,
               program_url: str | None = None, platform: str | None = None,
               status: str | None = None,
               metadata: dict[str, Any] | None = None) -> dict:
        changes: dict[str, Any] = {}
        if name is not None:
            if not name.strip():
                raise ValidationError("Program name cannot be empty")
            changes["name"] = name.strip()
        if program_url is not None:
            validate_http_url(program_url, "Program URL")
            changes["program_url"] = program_url
        if platform is not None:
            changes["platform"] = platform
        if status is not None:
            if status not in PROGRAM_STATUSES:
                raise ValidationError(f"Program status must be one of {sorted(PROGRAM_STATUSES)}")
            changes["status"] = status
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM programs WHERE program_id=?",
                                     (program_id,)).fetchone()
            if row is None:
                raise ValidationError(f"Program {program_id} does not exist")
            if metadata is not None:
                if not isinstance(metadata, dict):
                    raise ValidationError("Program metadata must be a JSON object")
                current = json.loads(row["metadata_json"])
                current.update(metadata)
                changes["metadata_json"] = json.dumps(current, sort_keys=True)
            if changes:
                changes["updated_at"] = utc_now()
                assignment = ",".join(f"{key}=?" for key in changes)
                connection.execute(f"UPDATE programs SET {assignment} WHERE program_id=?",
                                   (*changes.values(), program_id))
        return self.show(program_id)

    def link_policy(self, program_id: str, policy_id: str) -> dict:
        metadata, content = self.policies.document_text(policy_id)
        digest = hashlib.sha256(content).hexdigest()
        if digest != metadata.get("content_sha256") or not SHA256_RE.fullmatch(digest):
            raise SafetyError("Policy document hash does not match its stored retrieval metadata")
        timestamp = utc_now()
        with self.database.connect() as connection:
            program = connection.execute("SELECT * FROM programs WHERE program_id=?",
                                         (program_id,)).fetchone()
            if program is None:
                raise ValidationError(f"Program {program_id} does not exist")
            existing = connection.execute(
                "SELECT * FROM policy_versions WHERE program_id=? AND policy_id=?",
                (program_id, policy_id),
            ).fetchone()
            if existing is not None:
                return dict(existing)
            previous = connection.execute(
                "SELECT * FROM policy_versions WHERE program_id=? ORDER BY version_number DESC LIMIT 1",
                (program_id,),
            ).fetchone()
            version = (previous["version_number"] if previous else 0) + 1
            changed = previous is None or previous["content_sha256"] != digest
            version_id = str(uuid4())
            connection.execute(
                "INSERT INTO policy_versions(policy_version_id,program_id,version_number,policy_id,"
                "content_sha256,source_url,captured_at,content_changed) VALUES(?,?,?,?,?,?,?,?)",
                (version_id, program_id, version, policy_id, digest, metadata["original_url"],
                 metadata.get("retrieved_at", timestamp), int(changed)),
            )
            # A different policy record always needs its own scope binding. Content changes also
            # mark the program explicitly for policy review; approvals never carry forward.
            connection.execute("UPDATE programs SET review_required=1,updated_at=? WHERE program_id=?",
                               (timestamp, program_id))
            result = connection.execute("SELECT * FROM policy_versions WHERE policy_version_id=?",
                                        (version_id,)).fetchone()
        return dict(result)

    def link_scope(self, program_id: str, policy_id: str,
                   snapshot_id: str, snapshot_hash: str) -> dict:
        view = self.snapshots.show(policy_id, snapshot_id)
        snapshot = view["snapshot"]
        if snapshot["policy_id"] != policy_id:
            raise SafetyError("Scope snapshot belongs to a different policy record")
        if view["snapshot_sha256"] != snapshot_hash:
            raise SafetyError("Scope approval hash does not match the snapshot")
        if snapshot.get("source_policy", {}).get("content_sha256") != self._policy_digest(program_id, policy_id):
            raise SafetyError("Scope snapshot was created from a different policy content version")
        if view["scope_approval_state"] != "approved":
            raise SafetyError("Scope snapshot has no current complete human approval")
        timestamp = utc_now()
        with self.database.connect() as connection:
            version = connection.execute(
                "SELECT * FROM policy_versions WHERE program_id=? AND policy_id=?",
                (program_id, policy_id),
            ).fetchone()
            if version is None:
                raise ValidationError("Link the policy to this program before linking its scope snapshot")
            latest = connection.execute(
                "SELECT MAX(version_number) FROM policy_versions WHERE program_id=?", (program_id,)
            ).fetchone()[0]
            if version["version_number"] != latest:
                raise SafetyError("Scope can only be bound to the current policy version")
            binding = connection.execute(
                "SELECT * FROM scope_bindings WHERE program_id=? AND policy_version_id=? AND snapshot_id=?",
                (program_id, version["policy_version_id"], snapshot_id),
            ).fetchone()
            if binding is None:
                binding_id = str(uuid4())
                connection.execute(
                    "INSERT INTO scope_bindings(binding_id,program_id,policy_version_id,policy_id,"
                    "snapshot_id,snapshot_hash,approved_at) VALUES(?,?,?,?,?,?,?)",
                    (binding_id, program_id, version["policy_version_id"], policy_id,
                     snapshot_id, snapshot_hash, timestamp),
                )
                binding = connection.execute("SELECT * FROM scope_bindings WHERE binding_id=?",
                                             (binding_id,)).fetchone()
            elif binding["snapshot_hash"] != snapshot_hash:
                raise SafetyError("Existing scope binding hash does not match the approved snapshot")
            connection.execute("UPDATE programs SET review_required=0,updated_at=? WHERE program_id=?",
                               (timestamp, program_id))
        return dict(binding)

    def _policy_digest(self, program_id: str, policy_id: str) -> str | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT content_sha256 FROM policy_versions WHERE program_id=? AND policy_id=?",
                (program_id, policy_id),
            ).fetchone()
        return row["content_sha256"] if row else None

    def policy_history(self, program_id: str) -> List[dict]:
        with self.database.connect() as connection:
            if connection.execute("SELECT 1 FROM programs WHERE program_id=?", (program_id,)).fetchone() is None:
                raise ValidationError(f"Program {program_id} does not exist")
            rows = connection.execute(
                "SELECT v.*,b.snapshot_id,b.snapshot_hash,b.approved_at FROM policy_versions v "
                "LEFT JOIN scope_bindings b ON b.policy_version_id=v.policy_version_id "
                "WHERE v.program_id=? ORDER BY v.version_number,b.approved_at",
                (program_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def current_binding(self, program_id: str, snapshot_id: str,
                        snapshot_hash: str) -> dict:
        with self.database.connect() as connection:
            program = connection.execute("SELECT * FROM programs WHERE program_id=?",
                                         (program_id,)).fetchone()
            if program is None:
                raise ValidationError(f"Program {program_id} does not exist")
            if program["status"] != "active":
                raise SafetyError(f"Program status {program['status']} does not allow new assessment jobs")
            if program["review_required"]:
                raise SafetyError("Program requires policy/scope review before a job can proceed")
            version = connection.execute(
                "SELECT * FROM policy_versions WHERE program_id=? ORDER BY version_number DESC LIMIT 1",
                (program_id,),
            ).fetchone()
            if version is None:
                raise ValidationError("Program has no linked policy version")
            binding = connection.execute(
                "SELECT * FROM scope_bindings WHERE program_id=? AND policy_version_id=? "
                "AND snapshot_id=? AND snapshot_hash=?",
                (program_id, version["policy_version_id"], snapshot_id, snapshot_hash),
            ).fetchone()
            if binding is None:
                raise SafetyError("Job scope does not match a binding for the current policy version")
            version_copy = dict(version)
        metadata, content = self.policies.document_text(version_copy["policy_id"])
        current_digest = hashlib.sha256(content).hexdigest()
        if (current_digest != metadata.get("content_sha256")
                or current_digest != version_copy["content_sha256"]):
            raise SafetyError("Linked policy content changed; create and approve a new policy version")
        return {"program_id": program_id, "policy_version_id": version["policy_version_id"],
                "policy_id": version["policy_id"], "scope_binding_id": binding["binding_id"],
                "snapshot_id": snapshot_id, "snapshot_hash": snapshot_hash}
