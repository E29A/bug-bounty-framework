from typing import Any, Callable
import pytest


class MockSandbox:
    """Explicit test backend; never launches a host process."""

    def __init__(self, handler: Callable[..., Any] | None = None, available: bool = True) -> None:
        self.handler = handler
        self.is_available = available
        self.requests: list[tuple[list[str], dict[str, Any]]] = []

    def available(self) -> tuple[bool, str]:
        return self.is_available, "test sandbox unavailable" if not self.is_available else "ready"

    def run(self, command: list[str], **kwargs: Any) -> Any:
        self.requests.append((command, kwargs))
        if self.handler is None:
            raise AssertionError("Unexpected sandbox execution request")
        return self.handler(command, **kwargs)


@pytest.fixture
def allow_mock_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    """Test-only bypass for adapter unit tests; never imported by application code."""
    monkeypatch.setattr("bbf.tools._is_trusted_sandbox", lambda backend: backend is not None)
