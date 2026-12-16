import json

import pytest

from bbf.errors import SafetyError, ValidationError
from bbf.safety import load_approvals, record_approval, require_action


def test_active_testing_requires_approval():
    with pytest.raises(SafetyError, match="requires explicit human approval"):
        require_action("active-production")


def test_prohibited_actions_are_blocked_even_if_requested():
    for action in ("destructive", "dos", "denial-of-service", "brute-force", "phishing",
                   "persistence", "unauthorized-data-access", "real-fund-movement"):
        with pytest.raises(SafetyError):
            require_action(action, [{"action": action, "decision": "approved"}])


def test_approval_audited(tmp_path):
    path = tmp_path / "audit.jsonl"
    approval = record_approval("active-production", "reviewer", "written program approval", path)
    assert load_approvals(path) == [approval]
    require_action("active-production", [approval])
    assert json.loads(path.read_text())["approver"] == "reviewer"


def test_approval_requires_reason(tmp_path):
    with pytest.raises(ValidationError):
        record_approval("active-production", "reviewer", "", tmp_path / "audit.jsonl")


def test_denial_does_not_authorize_active_testing(tmp_path):
    denial = record_approval("active-production", "reviewer", "scope uncertain",
                             tmp_path / "audit.jsonl", "denied")
    with pytest.raises(SafetyError, match="No valid human approval"):
        require_action("active-production", [denial])
