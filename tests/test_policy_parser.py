import hashlib

from bbf.policy.parser import extract_policy
from bbf.policy.retrieval import RetrievedPolicy


def retrieved(text, content_type="text/html"):
    raw = text.encode()
    return RetrievedPolicy("https://policy.example.org/rules", "https://policy.example.org/rules",
                           "2026-01-01T00:00:00+00:00", 200, content_type,
                           hashlib.sha256(raw).hexdigest(), raw, text, ())


def test_extracts_candidates_and_preserves_disposition_and_provenance():
    html = """<html><title>Example Program</title>
    <p>In scope: app.example.org</p>
    <p>Out of scope: legacy.example.org</p>
    <p>Scope mentions maybe.example.org but inclusion is unclear</p>
    <p>In scope: *.example.org</p>
    <p>In scope: conflict.example.org</p>
    <p>Out of scope: conflict.example.org</p>
    <script>In scope: injected.example.org</script>
    <p>No phishing or brute force. Disclosure requires 90 days. Rewards start at $100.</p>
    </html>"""
    result = extract_policy(retrieved(html))
    assert result["program_name"] == "Example Program"
    assert result["platform"] is None
    by_value = {}
    for item in result["candidates"]:
        by_value.setdefault(item["value"], []).append(item)
    assert by_value["app.example.org"][0]["status"] == "pending_review"
    assert by_value["legacy.example.org"][0]["status"] == "excluded"
    assert by_value["maybe.example.org"][0]["status"] == "ambiguous"
    assert by_value["*.example.org"][0]["wildcard"] is True
    assert by_value["*.example.org"][0]["status"] == "ambiguous"
    assert all(item["conflict"] for item in by_value["conflict.example.org"])
    assert all("injected.example.org" != item["value"] for item in result["candidates"])
    assert all(item["source_url"] == "https://policy.example.org/rules"
               and item["excerpt"] and item["extraction_timestamp"]
               and item["extraction_method"] and item["confidence"]
               for item in result["candidates"])
    assert result["prohibited_activities"]
    assert result["disclosure_requirements"]
    assert result["reward_information"]
    assert "injected.example.org" not in result["visible_policy_text"]


def test_extracts_repository_and_explicit_ip_range():
    result = extract_policy(retrieved(
        "In scope repository: https://github.com/example/project. "
        "In scope network: 192.0.2.0/24", "text/plain"))
    assets = {(item["type"], item["value"]) for item in result["candidates"]}
    assert ("repository", "https://github.com/example/project") in assets
    assert ("ip_range", "192.0.2.0/24") in assets
