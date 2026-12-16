"""Local configuration and workspace paths."""

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    workspace: Path

    @classmethod
    def load(cls, workspace: str | None = None) -> "Settings":
        path = Path(workspace or os.environ.get("BBF_WORKSPACE") or ".bbf").expanduser()
        return cls(path.resolve())

    @property
    def programs_dir(self) -> Path:
        return self.workspace / "programs"

    @property
    def audit_path(self) -> Path:
        return self.workspace / "audit.jsonl"

    @property
    def database_path(self) -> Path:
        return self.workspace / "framework.sqlite3"
