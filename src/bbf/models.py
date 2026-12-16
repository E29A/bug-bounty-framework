"""Shared data models."""

from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4


@dataclass(frozen=True)
class PolicySource:
    url: str
    kind: str = "official_policy"
    retrieved_at: str | None = None


@dataclass(frozen=True)
class Program:
    id: str
    name: str
    program_url: str
    policy_sources: list[PolicySource]
    created_at: str


@dataclass(frozen=True)
class Evidence:
    id: str
    recorded_at: str
    source: str
    description: str
    asset: str | None = None
    content_sha256: str | None = None


@dataclass(frozen=True)
class Finding:
    title: str
    description: str
    severity: str = "unclassified"
    confidence: str = "unclassified"
    affected_asset: str | None = None
    evidence_ids: tuple[str, ...] = ()
    remediation: str = ""


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


def new_id() -> str:
    return str(uuid4())


def to_dict(value: Any) -> dict[str, Any]:
    return asdict(value)
