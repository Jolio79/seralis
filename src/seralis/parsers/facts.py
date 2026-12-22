"""Shared parser utilities: degraded-mode unparsed line detection (SG-03) and facts helpers."""

from __future__ import annotations

import re
from typing import Any

from seralis.domain import UnparsedLine

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_VALID_DIRECTIVE_RE = re.compile(r"^[A-Za-z0-9_/.\-\[\]\s:=,;\"'()#@*+<>!?\\{}]+$")


def detect_unparsed_lines(
    raw_content: str,
    *,
    known_prefixes: tuple[str, ...],
    comment_chars: tuple[str, ...] = ("!", "#"),
) -> list[UnparsedLine]:
    """Surface malformed or unrecognized top-level directives without silent omission (SG-03)."""
    unparsed: list[UnparsedLine] = []
    lowered_prefixes = tuple(p.lower() for p in known_prefixes)

    for idx, line in enumerate(raw_content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if any(stripped.startswith(ch) for ch in comment_chars):
            continue
        if _CONTROL_CHAR_RE.search(line):
            unparsed.append(
                UnparsedLine(
                    line_number=idx,
                    content=stripped[:200],
                    reason="control_or_binary_characters",
                )
            )
            continue
        if stripped.count('"') % 2 != 0:
            unparsed.append(
                UnparsedLine(
                    line_number=idx,
                    content=stripped[:200],
                    reason="unbalanced_quotes",
                )
            )
            continue
        if not _VALID_DIRECTIVE_RE.match(stripped):
            unparsed.append(
                UnparsedLine(
                    line_number=idx,
                    content=stripped[:200],
                    reason="malformed_syntax",
                )
            )
            continue
        # Indented sub-commands belong to a parent stanza; validate top-level directives.
        if line[0] in (" ", "\t"):
            continue
        low = stripped.lower()
        if not any(low.startswith(pref) for pref in lowered_prefixes):
            unparsed.append(
                UnparsedLine(
                    line_number=idx,
                    content=stripped[:200],
                    reason="unrecognized_directive",
                )
            )
    return unparsed


def base_device_facts(
    *,
    vendor: str,
    adapter_name: str,
    hostname: str,
    os_version: str,
    mgmt_ip: str | None,
    unparsed_count: int,
) -> dict[str, Any]:
    """Return a canonical facts dictionary with explicit defaults for CEL rule evaluation."""
    return {
        "vendor": vendor,
        "adapter": adapter_name,
        "hostname": hostname,
        "os_version": os_version,
        "mgmt_ip": mgmt_ip or "",
        "telnet_enabled": False,
        "http_enabled": False,
        "ftp_enabled": False,
        "cleartext_api_enabled": False,
        "cleartext_services_count": 0,
        "snmp_legacy_enabled": False,
        "snmp_default_community": False,
        "snmp_rw_enabled": False,
        "ssh_v1_enabled": False,
        "ssh_strong_crypto": True,
        "password_encryption_enabled": True,
        "aaa_configured": True,
        "ntp_configured": True,
        "syslog_configured": True,
        "vty_acl_configured": True,
        "bgp_configured": False,
        "bgp_auth_configured": True,
        "unparsed_count": unparsed_count,
    }
