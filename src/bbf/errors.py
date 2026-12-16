"""Application errors surfaced to CLI users."""


class FrameworkError(Exception):
    """Expected, actionable framework error."""


class ValidationError(FrameworkError):
    """Input failed validation."""


class SafetyError(FrameworkError):
    """An operation violates a safety rule."""
