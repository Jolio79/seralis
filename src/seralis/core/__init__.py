"""Core Seralis primitives: UTC clock, RFC 9562 UUIDv7, typed errors, safe logging."""

from __future__ import annotations

from seralis.core.clock import utc_epoch_ms, utc_iso, utc_now
from seralis.core.errors import (
    AdapterNotFoundError,
    AdapterRegistrationError,
    GuardViolationError,
    MissingDatabaseUrlError,
    OrphanFindingError,
    SeralisError,
)
from seralis.core.ids import new_uuid7
from seralis.core.logging import configure_logging, get_logger, redact_secrets

__all__ = [
    "AdapterNotFoundError",
    "AdapterRegistrationError",
    "GuardViolationError",
    "MissingDatabaseUrlError",
    "OrphanFindingError",
    "SeralisError",
    "configure_logging",
    "get_logger",
    "new_uuid7",
    "redact_secrets",
    "utc_epoch_ms",
    "utc_iso",
    "utc_now",
]
