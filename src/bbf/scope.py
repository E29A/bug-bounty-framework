"""Strict explicit scope manifest validation."""

import ipaddress
from pathlib import Path
from urllib.parse import urlparse

import yaml

from bbf.errors import ValidationError

SUPPORTED_TYPES = {"domain", "url", "ip", "ip_range", "repository"}


def _validate_value(kind: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("Scope entry value must be a non-empty string")
    value = value.strip()
    if "*" in value:
        raise ValidationError(f"Wildcards are forbidden in explicit scope: {value}")
    if kind == "domain":
        candidate = value.rstrip(".")
        if "://" in candidate or "/" in candidate or "." not in candidate:
            raise ValidationError(f"Malformed domain scope entry: {value}")
        labels = candidate.split(".")
        if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
               or not label.replace("-", "a").isalnum() for label in labels):
            raise ValidationError(f"Malformed domain scope entry: {value}")
        return candidate.lower()
    if kind == "url":
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
            raise ValidationError(f"Malformed URL scope entry: {value}")
        if "*" in parsed.hostname:
            raise ValidationError(f"Wildcard URL scope entry is forbidden: {value}")
        return value.rstrip("/")
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValidationError(f"Malformed IP address scope entry: {value}") from exc
    if kind == "ip_range":
        try:
            return str(ipaddress.ip_network(value, strict=True))
        except ValueError as exc:
            raise ValidationError(f"Malformed IP network scope entry: {value}") from exc
    if kind == "repository":
        parsed = urlparse(value)
        if parsed.scheme not in {"https", "ssh"} or not parsed.hostname or not parsed.path.strip("/"):
            raise ValidationError(f"Repository must be an explicit HTTPS or SSH repository URL: {value}")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValidationError("Credentials, query parameters, and fragments are not allowed in repository URLs")
        return value.rstrip("/")
    raise ValidationError(f"Unsupported scope type: {kind}")


def validate_scope_asset(kind: str, value: object) -> str:
    """Validate one explicit scope asset, shared by manifests and snapshots."""
    if not isinstance(kind, str) or kind not in SUPPORTED_TYPES:
        raise ValidationError(f"Unsupported scope type: {kind}")
    return _validate_value(kind, value)


def load_manifest(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ValidationError(f"Cannot read scope manifest {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValidationError("Scope manifest must be a mapping with version: 1")
    if not isinstance(data.get("program"), str) or not data["program"].strip():
        raise ValidationError("Scope manifest requires a program name")
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValidationError("Scope manifest requires a non-empty entries list")
    seen: dict[tuple[str, str], str] = {}
    normalized = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValidationError(f"Entry {index + 1} must be a mapping")
        kind, status, value = entry.get("type"), entry.get("status"), entry.get("value")
        if not isinstance(kind, str) or kind not in SUPPORTED_TYPES:
            raise ValidationError(f"Entry {index + 1}: type must be one of {sorted(SUPPORTED_TYPES)}")
        if not isinstance(status, str) or status not in {"extracted", "verified", "excluded", "unverified"}:
            raise ValidationError(f"Entry {index + 1}: invalid status {status!r}")
        if status == "verified" and not isinstance(entry.get("source"), str):
            raise ValidationError(f"Entry {index + 1}: verified entries require an official policy source")
        if status == "verified" and not entry["source"].strip():
            raise ValidationError(f"Entry {index + 1}: official policy source cannot be empty")
        if status == "verified":
            source = urlparse(entry["source"])
            if source.scheme != "https" or not source.hostname or source.username:
                raise ValidationError(f"Entry {index + 1}: policy source must be an HTTPS URL")
        clean = _validate_value(kind, value)
        key = (kind, clean)
        if key in seen:
            raise ValidationError(f"Duplicate/conflicting scope entries: {clean}")
        seen[key] = status
        normalized.append({**entry, "value": clean})
    return {**data, "entries": normalized}


def verified_allowlist(manifest: dict) -> list[dict]:
    entries = [entry for entry in manifest["entries"] if entry["status"] == "verified"]
    if not entries:
        raise ValidationError("No human-verified allowlist entries; verify scope against official policy")
    return entries
