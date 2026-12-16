"""Adapter contract and inventory; adapters require explicit enablement."""

from dataclasses import dataclass
from typing import Protocol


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


INVENTORY = (
    AdapterInfo("Burp Suite", ("url",), execution_supported=False),
    AdapterInfo("OWASP ZAP", ("url",), execution_supported=False),
    AdapterInfo("CodeQL", ("repository",), execution_supported=True),
    AdapterInfo("Semgrep", ("repository",), execution_supported=True),
    AdapterInfo("Slither", ("repository",), execution_supported=True),
    AdapterInfo("Foundry", ("repository",), execution_supported=True),
    AdapterInfo("Echidna", ("repository",), execution_supported=True),
    AdapterInfo("Mythril", ("repository",), execution_supported=True),
)
