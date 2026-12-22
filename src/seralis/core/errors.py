"""Typed exception hierarchy for Seralis (no silent failures, readable guard reasons)."""

from __future__ import annotations


class SeralisError(Exception):
    """Base class for all typed Seralis domain and infrastructure errors."""


class GuardViolationError(SeralisError):
    """Raised when an absolute Seralis guard (SG-01..SG-10) blocks an operation."""

    def __init__(self, guard_id: str, reason: str) -> None:
        self.guard_id = guard_id
        self.reason = reason
        super().__init__(f"[{guard_id}] {reason}")


class AdapterRegistrationError(SeralisError, ValueError):
    """Raised when an adapter fails validation or collides with an existing name."""


class AdapterNotFoundError(SeralisError, LookupError):
    """Raised when no registered adapter matches a name or artifact."""


class MissingDatabaseUrlError(SeralisError, RuntimeError):
    """Raised when no database URL is configured (no hardcoded credentials)."""


class OrphanFindingError(SeralisError, LookupError):
    """Raised when a finding references an asset unknown to both run and database."""


class ParameterError(SeralisError, ValueError):
    """Raised when an engineering input is outside its valid range."""
