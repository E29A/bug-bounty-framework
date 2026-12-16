"""Local program URL intake; deliberately performs no network retrieval."""

import json
from pathlib import Path
from urllib.parse import urlparse

from bbf.errors import ValidationError
from bbf.models import PolicySource, Program, new_id, to_dict, utc_now


def validate_http_url(value: str, label: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        raise ValidationError(f"{label} must be an absolute HTTP(S) URL without credentials")
    return value


def record_program(url: str, name: str, workspace: Path) -> Path:
    validate_http_url(url, "Program URL")
    if not name.strip():
        raise ValidationError("Program name cannot be empty")
    program = Program(
        id=new_id(), name=name.strip(), program_url=url,
        # This is a user-supplied program page reference, not verified policy.
        policy_sources=[PolicySource(url=url, kind="user_supplied_program_url")],
        created_at=utc_now(),
    )
    destination = workspace / "programs" / f"{program.id}.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(to_dict(program), indent=2) + "\n", encoding="utf-8")
    return destination
