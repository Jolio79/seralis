"""Blocking CI security guards: SG-01 (no eval/exec), SG-02 (RFC 5737 only), <=400 LOC."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
TESTS_DIR = REPO_ROOT / "tests"
FRONTEND_SRC_DIR = REPO_ROOT / "frontend" / "src"
FRONTEND_DEMO_DIR = REPO_ROOT / "frontend" / "public" / "demo"

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Allowed synthetic / non-routable IPv4 ranges in the public repository.
_ALLOWED_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),  # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
    ipaddress.ip_network("10.0.0.0/8"),  # RFC 1918
    ipaddress.ip_network("172.16.0.0/12"),  # RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT Shared Address Space (non-public)
    ipaddress.ip_network("127.0.0.0/8"),  # Loopback
    ipaddress.ip_network("0.0.0.0/8"),  # Unspecified
    ipaddress.ip_network("255.0.0.0/8"),  # Subnet masks
)

_FORBIDDEN_DYNAMIC_CALLS = (
    re.compile(r"\beval\s*\("),
    re.compile(r"\bexec\s*\("),
    re.compile(r"\bpickle\.loads?\s*\("),
)


def _iter_repo_text_files(root: Path) -> list[Path]:
    if not root.exists():
        return []
    exts = {
        ".py",
        ".ts",
        ".tsx",
        ".cfg",
        ".conf",
        ".rsc",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".manifest",
    }
    return sorted(
        p
        for p in root.rglob("*")
        if p.is_file()
        and p.suffix.lower() in exts
        and "__pycache__" not in p.parts
        and "node_modules" not in p.parts
    )


def test_no_public_real_ipv4_addresses_in_src_tests_or_frontend() -> None:
    violations: list[str] = []
    for base in (SRC_DIR, TESTS_DIR, FRONTEND_SRC_DIR, FRONTEND_DEMO_DIR):
        for path in _iter_repo_text_files(base):
            text = path.read_text(encoding="utf-8", errors="replace")
            for match in _IPV4_RE.findall(text):
                try:
                    addr = ipaddress.ip_address(match)
                except ValueError:
                    continue
                if not any(addr in net for net in _ALLOWED_NETWORKS):
                    violations.append(f"{path.relative_to(REPO_ROOT)}: {match}")
    assert not violations, f"[SG-02] Non-RFC5737/RFC1918 IPv4 detected: {violations}"


def test_no_dynamic_code_execution_in_src() -> None:
    violations: list[str] = []
    for path in _iter_repo_text_files(SRC_DIR):
        if path.suffix != ".py":
            continue
        text = path.read_text(encoding="utf-8")
        for pat in _FORBIDDEN_DYNAMIC_CALLS:
            if pat.search(text):
                violations.append(f"{path.relative_to(REPO_ROOT)} matches {pat.pattern}")
    assert not violations, f"[SG-01] Forbidden dynamic execution call in src/: {violations}"


def test_all_python_and_frontend_source_files_respect_400_line_limit() -> None:
    violations: list[str] = []
    for path in SRC_DIR.rglob("*.py"):
        line_count = len(path.read_text(encoding="utf-8").splitlines())
        if line_count > 400:
            violations.append(f"{path.relative_to(REPO_ROOT)}: {line_count} lines (> 400)")
    if FRONTEND_SRC_DIR.exists():
        for path in FRONTEND_SRC_DIR.rglob("*.ts*"):
            if path.name == "schema.d.ts" or "__tests__" in path.parts:
                continue
            line_count = len(path.read_text(encoding="utf-8").splitlines())
            if line_count > 400:
                violations.append(f"{path.relative_to(REPO_ROOT)}: {line_count} lines (> 400)")
    assert not violations, f"File size limit (<=400 lines) exceeded: {violations}"
