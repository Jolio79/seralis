"""Central UTC clock helpers (all timestamps in Seralis must be UTC)."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(UTC)


def utc_epoch_ms() -> int:
    """Return the current UTC timestamp in milliseconds since Unix epoch."""
    return int(utc_now().timestamp() * 1000)


def utc_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 with trailing Z."""
    return utc_now().isoformat().replace("+00:00", "Z")
