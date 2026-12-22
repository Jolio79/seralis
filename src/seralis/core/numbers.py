"""Exact two-decimal figures for engineering results."""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal


def q2(value: float) -> Decimal:
    """Round half up to two decimals, as an exact Decimal."""
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
