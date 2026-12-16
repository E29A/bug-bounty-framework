"""Adapter contract and inventory derived from the canonical tool registry."""

from dataclasses import dataclass
from typing import Protocol

from bbf.tools import TOOL_SPECS


@dataclass(frozen=True)
class AdapterInfo:
    name: str
    asset_types: tuple[str, ...]
    enabled: bool = False
    execution_supported: bool = False


class ToolAdapter(Protocol):
    """Future adapter contract. Implementations must gate execution on approvals."""

    @property
    def info(self) -> AdapterInfo: ...


INVENTORY = tuple(
    AdapterInfo(
        spec.name,
        ("url",) if spec.mode == "web" else ("repository",),
        execution_supported=spec.execution_supported,
    )
    for spec in TOOL_SPECS.values()
)
