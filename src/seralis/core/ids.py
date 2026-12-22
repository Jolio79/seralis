"""RFC 9562 UUIDv7 generator (chronologically sortable primary keys)."""

from __future__ import annotations

import os
import time
import uuid


def new_uuid7() -> uuid.UUID:
    """Generate a standards-compliant RFC 9562 UUIDv7 using 48-bit UTC ms timestamp."""
    unix_ts_ms = time.time_ns() // 1_000_000
    rand_bytes = os.urandom(10)

    # 48 bits timestamp | 4 bits version (0111) | 12 bits rand_a
    # 2 bits variant (10) | 62 bits rand_b
    rand_a = int.from_bytes(rand_bytes[:2], "big") & 0x0FFF
    rand_b = int.from_bytes(rand_bytes[2:], "big") & ((1 << 62) - 1)

    value = (
        ((unix_ts_ms & ((1 << 48) - 1)) << 80)
        | (0x7 << 76)
        | (rand_a << 64)
        | (0b10 << 62)
        | rand_b
    )
    return uuid.UUID(int=value)
