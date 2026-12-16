"""Conservative, provenance-preserving extraction from retrieved policy text."""

from __future__ import annotations

import hashlib
import html
import re
from datetime import UTC, datetime
from email.message import Message
from html.parser import HTMLParser
from urllib.parse import urlsplit
from uuid import uuid4

from bbf.policy.retrieval import RetrievedPolicy

ASSET_RE = re.compile(
    r"(?:https?|ssh)://[^\s<>\"'`]+"
    r"|\*\.(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}"
    r"|(?:[A-Za-z0-9.-]+\.)+[A-Za-z]{2,}(?:/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)?"
    r"|(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?"
    r"|(?:[0-9A-Fa-f:]+:[0-9A-Fa-f:]+)(?:/\d{1,3})?"
)
REPOSITORY_RE = re.compile(
    r"(?:https?|ssh)://(?:www\.)?(?:github|gitlab|bitbucket)\.com/"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?", re.I
)
SCOPE_CONTEXT_RE = re.compile(
    r"\b(scope|in.scope|out.of.scope|excluded|eligible|asset|domain|repository|repo|target|"
    r"included|not.in.scope|not.eligible|unclear|ambiguous|clarification|contact|status)\b", re.I,
)
OUT_RE = re.compile(r"\b(out of scope|not in scope|excluded|not eligible|not permitted)\b", re.I)
IN_RE = re.compile(r"\b(in scope|eligible|included|assets covered|we accept)\b", re.I)
RESTRICTION_RE = re.compile(
    r"\b(no|not|prohibit(?:ed)?|forbid(?:den)?|must not|do not|avoid|禁止)\b.*"
    r"\b(test|testing|scan|scanning|dos|denial.of.service|brute.force|phishing|social engineering|"
    r"data access|production|rate limit|automated|fund|transaction)\b|"
    r"\b(testing restrictions?|prohibited activities|not allowed)\b", re.I,
)
PROHIBITED_RE = re.compile(
    r"\b(prohibit(?:ed)?|forbid(?:den)?|must not|do not|not allowed|no phishing|"
    r"denial.of.service|brute.force|social engineering|unauthorized data access|real funds?)\b", re.I
)
DISCLOSURE_RE = re.compile(r"\b(disclos(?:ure|e)|reporting|responsible disclosure|embargo|public disclosure)\b", re.I)
REWARD_RE = re.compile(r"\b(rewards?|bounties|bounty|prize|payout|payment|\$\s?\d|€\s?\d|£\s?\d)\b", re.I)


class _VisibleTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title_parts: list[str] = []
        self.heading_parts: list[str] = []
        self._hidden_depth = 0
        self._in_title = False
        self._in_heading = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript", "svg"}:
            self._hidden_depth += 1
        if tag.lower() == "title":
            self._in_title = True
        if tag.lower() == "h1":
            self._in_heading = True
        if tag.lower() in {"p", "div", "li", "tr", "h1", "h2", "h3", "br"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript", "svg"} and self._hidden_depth:
            self._hidden_depth -= 1
        if tag.lower() == "title":
            self._in_title = False
        if tag.lower() == "h1":
            self._in_heading = False
        if tag.lower() in {"p", "div", "li", "tr", "h1", "h2", "h3"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._hidden_depth:
            self.parts.append(data)
            if self._in_title:
                self.title_parts.append(data)
            if self._in_heading:
                self.heading_parts.append(data)


def visible_text(text: str, content_type: str) -> tuple[str, str | None]:
    message = Message()
    message["content-type"] = content_type
    media_type = message.get_content_type().lower()
    if media_type in {"text/html", "application/xhtml+xml"}:
        parser = _VisibleTextParser()
        parser.feed(text)
        parser.close()
        cleaned = re.sub(r"[ \t]+", " ", "".join(parser.parts))
        cleaned = re.sub(r"\n\s*\n+", "\n", cleaned).strip()
        title = " ".join("".join(parser.title_parts).split()) or (
            " ".join("".join(parser.heading_parts).split()) or None
        )
        return cleaned, title
    return html.unescape(text).strip(), None


def _asset_type(value: str, excerpt: str) -> str:
    if REPOSITORY_RE.fullmatch(value) or ("repository" in excerpt.lower() or "repo" in excerpt.lower()) \
            and value.startswith(("http://", "https://", "ssh://")):
        return "repository"
    if value.startswith(("http://", "https://", "ssh://")):
        return "url"
    try:
        import ipaddress

        if "/" in value:
            ipaddress.ip_network(value, strict=True)
            return "ip_range"
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    if "/" in value:
        return "url"
    return "domain"


def _normalize_asset(value: str) -> str:
    return value.rstrip(".,;:!?)]}>")


def extract_policy(retrieved: RetrievedPolicy) -> dict:
    """Extract candidate facts only; extracted assets remain unverified."""
    text, title = visible_text(retrieved.text, retrieved.content_type)
    sentences = [piece.strip() for piece in re.split(
        r"(?<=[!?])\s+|(?<=\.)\s+(?=[A-Z])|\n+", text
    ) if piece.strip()]
    occurrences: list[dict] = []
    for sentence in sentences:
        if not SCOPE_CONTEXT_RE.search(sentence):
            continue
        matches = list(ASSET_RE.finditer(sentence))
        accepted_spans: list[tuple[int, int]] = []
        for match in sorted(matches, key=lambda item: (item.start(), -(item.end() - item.start()))):
            if any(match.start() < end and match.end() > start for start, end in accepted_spans):
                continue
            value = _normalize_asset(match.group(0))
            if len(value) < 4 or value.lower() in {"example.com", "github.com"}:
                continue
            # Generic links are not scope unless the surrounding text actually describes scope.
            disposition = "out_of_scope" if OUT_RE.search(sentence) else (
                "in_scope" if IN_RE.search(sentence) else "ambiguous"
            )
            wildcard = "*" in value
            status = "excluded" if disposition == "out_of_scope" else (
                "pending_review" if disposition == "in_scope" else "ambiguous"
            )
            if wildcard:
                status = "ambiguous"
            occurrences.append({
                "candidate_id": str(uuid4()),
                "type": _asset_type(value, sentence),
                "value": value,
                "policy_disposition": disposition,
                "status": status,
                "wildcard": wildcard,
                "conflict": False,
                "source_url": retrieved.final_url,
                "excerpt": sentence[:1200],
                "extraction_timestamp": datetime.now(UTC).isoformat(),
                "extraction_method": "literal-asset-context-heuristic-v1",
                "confidence": "medium" if disposition != "ambiguous" else "low",
            })

    by_asset: dict[tuple[str, str], list[dict]] = {}
    for item in occurrences:
        by_asset.setdefault((item["type"], item["value"].lower()), []).append(item)
    for repeated in by_asset.values():
        dispositions = {item["policy_disposition"] for item in repeated}
        if len(dispositions) > 1:
            conflict_id = str(uuid4())
            for item in repeated:
                item["conflict"] = True
                item["conflict_group"] = conflict_id
                item["status"] = "ambiguous"

    restrictions = [sentence for sentence in sentences if RESTRICTION_RE.search(sentence)]
    prohibited = [sentence for sentence in sentences if PROHIBITED_RE.search(sentence)]
    disclosure = [sentence for sentence in sentences if DISCLOSURE_RE.search(sentence)]
    rewards = [sentence for sentence in sentences if REWARD_RE.search(sentence)]
    host = urlsplit(retrieved.final_url).hostname
    platform_hosts = {"hackerone.com": "HackerOne", "bugcrowd.com": "Bugcrowd",
                      "intigriti.com": "Intigriti", "yeswehack.com": "YesWeHack"}
    platform = next((name for suffix, name in platform_hosts.items()
                     if host == suffix or (host and host.endswith("." + suffix))), None)
    return {
        "schema_version": 1,
        "policy_source": {
            "original_url": retrieved.original_url,
            "final_url": retrieved.final_url,
            "retrieved_at": retrieved.retrieved_at,
            "http_status": retrieved.http_status,
            "content_type": retrieved.content_type,
            "content_sha256": retrieved.content_sha256,
            "redirect_history": [record.__dict__ for record in retrieved.redirect_history],
        },
        "program_name": title,
        "platform": platform,
        "policy_text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "extracted_at": datetime.now(UTC).isoformat(),
        "extraction_method": "literal-asset-context-heuristic-v1",
        "candidates": occurrences,
        "testing_restrictions": restrictions,
        "prohibited_activities": prohibited,
        "disclosure_requirements": disclosure,
        "reward_information": rewards,
        "scope_note": "Candidates are unverified; this extraction grants no authorization.",
        "visible_policy_text": text,
    }
