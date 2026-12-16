"""Authorization gates and append-only decision audit trail."""

import json
from pathlib import Path

from bbf.errors import SafetyError, ValidationError
from bbf.models import new_id, utc_now

PROHIBITED = {
    "destructive", "dos", "denial-of-service", "brute-force", "phishing",
    "persistence", "unauthorized-data-access", "real-fund-movement",
}
ALLOWED_ACTIONS = {"passive-recon", "source-analysis", "active-production"}


def record_approval(action: str, approver: str, reason: str, audit_path: Path,
                    decision: str = "approved") -> dict:
    if action not in ALLOWED_ACTIONS:
        raise ValidationError(f"Unknown approval action: {action}")
    if action in PROHIBITED:
        raise SafetyError(f"Prohibited activity cannot be approved: {action}")
    if decision not in {"approved", "denied"}:
        raise ValidationError("Decision must be approved or denied")
    if not approver.strip() or not reason.strip():
        raise ValidationError("Approval requires a named approver and a reason")
    event = {"event_id": new_id(), "timestamp": utc_now(), "action": action,
             "decision": decision, "approver": approver.strip(), "reason": reason.strip()}
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event) + "\n")
    return event


def require_action(action: str, approvals: list[dict] | None = None) -> None:
    if action in PROHIBITED:
        raise SafetyError(f"Prohibited activity is blocked: {action}")
    if action not in ALLOWED_ACTIONS:
        raise SafetyError(f"Unknown actions are blocked by default: {action}")
    if action == "active-production" and not approvals:
        raise SafetyError("Active production testing requires explicit human approval")
    if action == "active-production":
        matching = [a for a in approvals or [] if a.get("action") == action
                    and a.get("decision") == "approved" and a.get("approver") and a.get("reason")]
        if not matching:
            raise SafetyError("No valid human approval found for active production testing")


def load_approvals(audit_path: Path) -> list[dict]:
    if not audit_path.exists():
        return []
    try:
        return [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line]
    except (OSError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Cannot read approval audit log {audit_path}: {exc}") from exc
