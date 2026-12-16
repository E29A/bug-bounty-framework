"""Immutable versioned scope snapshots and hash-bound human decisions."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from bbf.config import Settings
from bbf.errors import SafetyError, ValidationError
from bbf.models import utc_now
from bbf.policy.repository import PolicyRepository, _secure_dir, _write_json
from bbf.scope import validate_scope_asset

SNAPSHOT_NAME_RE = re.compile(r"^v(\d{4,})-([0-9a-f]{12})\.json$")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def scope_digest(snapshot: dict) -> str:
    return hashlib.sha256(canonical_json(snapshot)).hexdigest()


class ScopeSnapshots:
    def __init__(self, settings: Settings, policies: PolicyRepository | None = None) -> None:
        self.settings = settings
        self.policies = policies or PolicyRepository(settings)
        self.root = settings.workspace / "snapshots"
        _secure_dir(self.root)

    def _policy_dir(self, policy_id: str) -> Path:
        # Reuse the policy repository's strict UUID validation before using a path.
        self.policies.metadata(policy_id)
        path = self.root / policy_id
        _secure_dir(path)
        return path

    def create(self, policy_id: str, created_at: str | None = None) -> dict:
        extraction = self.policies.extraction(policy_id)
        candidates = extraction.get("candidates", [])
        unresolved = [item for item in candidates
                      if item.get("status") in {"pending_review", "ambiguous"}
                      or not item.get("review")]
        if unresolved:
            raise ValidationError(
                f"Review every candidate, including exclusions, before snapshot creation; "
                f"{len(unresolved)} remain pending"
            )
        target_map: dict[tuple[str, str], dict] = {}
        excluded_map: dict[tuple[str, str], dict] = {}
        for candidate in candidates:
            status = candidate.get("status")
            entry_type = candidate.get("type")
            entry_value = candidate.get("value")
            if status == "accepted":
                disposition = candidate.get("reviewed_disposition", candidate.get("policy_disposition"))
                if disposition != "in_scope":
                    raise SafetyError("Only policy statements explicitly classified in-scope can be accepted")
                if candidate.get("wildcard") or (candidate.get("conflict") and not (
                        candidate.get("review", {}).get("resolved_conflict")
                        and candidate.get("review", {}).get("note"))):
                    raise SafetyError("Wildcard or conflicting candidates cannot enter a snapshot")
                entry_value = validate_scope_asset(entry_type, entry_value)
                destination = target_map
            elif status in {"rejected", "excluded"}:
                destination = excluded_map
            else:
                raise ValidationError(f"Unsupported candidate review status: {status}")
            key = (entry_type, entry_value)
            grouped = destination.setdefault(key, {"type": entry_type, "value": entry_value,
                                                     "provenance": []})
            grouped["provenance"].append({
                "candidate_id": candidate.get("candidate_id"),
                "source_url": candidate.get("source_url"),
                "excerpt": candidate.get("excerpt"),
                "review": candidate.get("review"),
            })
        targets = sorted(target_map.values(), key=lambda item: (item["type"], item["value"]))
        excluded = sorted(excluded_map.values(), key=lambda item: (item["type"], item["value"]))
        if not targets:
            raise ValidationError("Cannot create a scope snapshot without an accepted explicit target")
        overlap = set(target_map).intersection(excluded_map)
        if overlap:
            raise ValidationError("The same typed asset has both accepted and rejected reviews")
        directory = self._policy_dir(policy_id)
        versions = [int(match.group(1)) for path in directory.iterdir()
                    if (match := SNAPSHOT_NAME_RE.fullmatch(path.name))]
        version = max(versions, default=0) + 1
        snapshot = {
            "schema_version": 1,
            "snapshot_id": str(uuid4()),
            "policy_id": policy_id,
            "version": version,
            "created_at": created_at or datetime.now(UTC).isoformat(),
            "source_policy": {
                "original_url": extraction["policy_source"]["original_url"],
                "final_url": extraction["policy_source"]["final_url"],
                "content_sha256": extraction["policy_source"]["content_sha256"],
            },
            "targets": targets,
            "excluded_targets": excluded,
            "approval_metadata": {"state": "pending_human_approval", "approval_event_ids": []},
        }
        digest = scope_digest(snapshot)
        envelope = {"snapshot": snapshot, "snapshot_sha256": digest}
        filename = f"v{version:04d}-{digest[:12]}.json"
        snapshot_path = directory / filename
        _write_json(snapshot_path, envelope, exclusive=True)
        try:
            snapshot_path.chmod(0o400)
        except OSError:
            pass
        return envelope

    def load(self, policy_id: str, snapshot_id: str) -> dict:
        directory = self._policy_dir(policy_id)
        if not re.fullmatch(r"[0-9a-f-]{36}", snapshot_id):
            raise ValidationError("Invalid snapshot id")
        for path in directory.glob("v*.json"):
            if not SNAPSHOT_NAME_RE.fullmatch(path.name):
                continue
            try:
                envelope = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValidationError(f"Cannot read immutable snapshot: {exc}") from exc
            snapshot = envelope.get("snapshot", {})
            if snapshot.get("snapshot_id") != snapshot_id:
                continue
            actual = scope_digest(snapshot)
            if actual != envelope.get("snapshot_sha256"):
                raise SafetyError("Snapshot integrity check failed; its content was modified")
            return envelope
        raise ValidationError(f"Snapshot {snapshot_id} does not exist for policy {policy_id}")

    def show(self, policy_id: str, snapshot_id: str) -> dict:
        envelope = self.load(policy_id, snapshot_id)
        records = self._approval_events(envelope["snapshot_sha256"])
        scope_events = [event for event in records if event.get("action") == "scope-acceptance"]
        latest: dict[tuple[str, str], dict] = {}
        for event in scope_events:
            for target in event.get("targets", []):
                latest[(target["type"], target["value"])] = event
        approved_targets = [{"type": kind, "value": value}
                            for (kind, value), event in sorted(latest.items())
                            if event.get("decision") == "approved"]
        target_keys = {(item["type"], item["value"])
                       for item in envelope["snapshot"]["targets"]}
        approved_keys = {(item["type"], item["value"]) for item in approved_targets}
        decided_keys = {key for key, event in latest.items()
                         if event.get("decision") in {"approved", "rejected"}}
        if target_keys and target_keys <= approved_keys:
            state = "approved"
        elif target_keys and target_keys <= decided_keys and not approved_keys:
            state = "rejected"
        elif approved_keys:
            state = "partially_approved"
        elif decided_keys:
            state = "partially_decided"
        else:
            state = "pending_human_approval"
        approval_metadata = {
            "state": state,
            "approval_event_ids": [event["approval_id"] for event in records
                                   if event.get("approval_id")],
            "approval_events": records,
        }
        return {**envelope, "approval_metadata": approval_metadata,
                "approval_events": records,
                "scope_approval_state": state, "authorized_targets": approved_targets}

    def approve(self, policy_id: str, snapshot_id: str, snapshot_hash: str,
                action: str, targets: list[dict[str, str]], approver: str, reason: str,
                decision: str = "approved", reviewed_restrictions: bool = False,
                reviewed_exclusions: bool = False) -> dict:
        request = {"event": "scope_approval_attempt", "timestamp": utc_now(),
                   "policy_id": policy_id, "snapshot_id": snapshot_id,
                   "snapshot_sha256": snapshot_hash, "action": action,
                   "targets": targets, "approver": approver, "decision": decision,
                   "reviewed_restrictions": reviewed_restrictions,
                   "reviewed_exclusions": reviewed_exclusions}
        try:
            envelope = self.load(policy_id, snapshot_id)
            if envelope["snapshot_sha256"] != snapshot_hash:
                raise SafetyError("Approval hash does not match the immutable snapshot")
            if action not in {"scope-acceptance", "passive-recon", "source-analysis",
                              "active-production"}:
                raise ValidationError("Unsupported scope approval action")
            if decision not in {"approved", "rejected"}:
                raise ValidationError("Decision must be approved or rejected")
            if not reviewed_restrictions or not reviewed_exclusions:
                raise SafetyError("Approval requires explicit confirmation of restrictions and exclusions")
            if not approver.strip() or not reason.strip() or not targets:
                raise ValidationError("Approval requires targets, a named approver, and a reason")
            if any(not isinstance(target, dict) or not isinstance(target.get("type"), str)
                   or not isinstance(target.get("value"), str) for target in targets):
                raise ValidationError("Approval targets must each contain a string type and value")
            canonical_targets = sorted(
                {(target["type"], validate_scope_asset(target["type"], target["value"]))
                 for target in targets}, key=lambda item: (item[0], item[1]))
            allowed_targets = {(item["type"], item["value"])
                               for item in envelope["snapshot"]["targets"]}
            if any(target not in allowed_targets for target in canonical_targets):
                raise SafetyError("Approval target is not an exact member of this snapshot")
            event = {**request, "event": "scope_approval_decision",
                     "approval_id": str(uuid4()), "timestamp": utc_now(),
                     "targets": [{"type": kind, "value": value}
                                 for kind, value in canonical_targets],
                     "approver": approver.strip(),
                     "reason": reason.strip(), "decision": decision,
                     "source_policy": envelope["snapshot"]["source_policy"]}
            self.policies.audit(event)
            return event
        except (ValidationError, SafetyError) as exc:
            self.policies.audit({**request, "event": "scope_approval_failed",
                                 "timestamp": utc_now(), "failure_reason": str(exc)})
            raise

    def is_authorized(self, policy_id: str, snapshot_id: str, snapshot_hash: str,
                      action: str, target_type: str, target_value: str) -> bool:
        envelope = self.load(policy_id, snapshot_id)
        if envelope["snapshot_sha256"] != snapshot_hash:
            return False
        events = []
        for event in self._approval_events(snapshot_hash):
            if event.get("action") != action:
                continue
            if any(target.get("type") == target_type and target.get("value") == target_value
                   for target in event.get("targets", [])):
                events.append(event)
        return bool(events and events[-1].get("decision") == "approved")

    def _approval_events(self, snapshot_hash: str) -> list[dict]:
        path = self.settings.audit_path
        if not path.exists():
            return []
        events = []
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line:
                    continue
                event = json.loads(line)
                if event.get("event") == "scope_approval_decision" and event.get("snapshot_sha256") == snapshot_hash:
                    events.append(event)
        except (OSError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Cannot read approval audit events: {exc}") from exc
        return events
