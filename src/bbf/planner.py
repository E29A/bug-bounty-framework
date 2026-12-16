"""Offline plan generation based on human-verified asset types."""

from bbf.adapters import INVENTORY
from bbf.scope import verified_allowlist


def make_plan(manifest: dict) -> dict:
    assets = verified_allowlist(manifest)
    plan = []
    for asset in assets:
        recommendations = []
        if asset["type"] in {"domain", "url", "ip", "ip_range"}:
            recommendations.extend(["Passive reconnaissance (manual review only)", "Burp Suite (manual, future adapter)", "OWASP ZAP (manual, future adapter)"])
        if asset["type"] == "repository":
            recommendations.extend(["CodeQL", "Semgrep", "Slither", "Foundry", "Echidna", "Mythril"])
        plan.append({"asset": asset["value"], "asset_type": asset["type"],
                     "recommendations": recommendations, "execution": "not executed in Phase 1"})
    return {"program": manifest["program"], "mode": "offline-plan-only",
            "adapters_enabled": False, "tool_inventory": [x.name for x in INVENTORY], "items": plan}
