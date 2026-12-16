"""Append-only local JSONL evidence storage."""

import hashlib
import json
from pathlib import Path

from bbf.models import Evidence, new_id, to_dict, utc_now


def append_evidence(path: Path, source: str, description: str, asset: str | None = None,
                    content: str | None = None) -> Evidence:
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest() if content is not None else None
    evidence = Evidence(new_id(), utc_now(), source, description, asset, digest)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(to_dict(evidence)) + "\n")
    return evidence
