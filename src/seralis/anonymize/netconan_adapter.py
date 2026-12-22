"""Multi-vendor config anonymization via netconan + Huawei/ZTE/MikroTik scrubber & anti-leak."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import tempfile
from pathlib import Path
from typing import Any

from netconan import anonymize_files as netconan_anon  # type: ignore[import-untyped]
from pydantic import BaseModel, Field

from seralis.core.errors import GuardViolationError

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SAFE_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.0.0.0/8"),
)

# Extra scrubbing for Huawei VRP, ZTE ZXROS, and MikroTik RouterOS secrets missed by netconan.
_VENDOR_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(snmp-agent\s+community\s+(?:read|write)\s+(?:cipher\s+)?)(\S+)", re.I),
        r"\1<ANON_COMMUNITY>",
    ),
    (
        re.compile(r"(snmp-server\s+community\s+)(\S+)", re.I),
        r"\1<ANON_COMMUNITY>",
    ),
    (
        re.compile(r"(\bpassword\s+(?:cipher|simple|irreversible-cipher|7|5|8|9)\s+)(\S+)", re.I),
        r"\1<ANON_SECRET>",
    ),
    (
        re.compile(r"(\bpre-shared-key\s+(?:cipher\s+|simple\s+)?)(\S+)", re.I),
        r"\1<ANON_PSK>",
    ),
    (
        re.compile(r"(\b(?:password|secret|tcp-md5-key|passphrase)=)([^\s\"']+|\"[^\"]*\")", re.I),
        r"\1<ANON_SECRET>",
    ),
    (
        re.compile(r"(neighbor\s+\S+\s+password\s+)(\S+)", re.I),
        r"\1<ANON_BGP_KEY>",
    ),
    (
        re.compile(r"(peer\s+\S+\s+password\s+(?:cipher|simple)\s+)(\S+)", re.I),
        r"\1<ANON_BGP_KEY>",
    ),
    (
        re.compile(r"(encrypted-password\s+)(\S+)", re.I),
        r"\1<ANON_SECRET>",
    ),
    (
        re.compile(r"(authentication-key\s+)(\S+)", re.I),
        r"\1<ANON_BGP_KEY>",
    ),
    (
        re.compile(r"(set\s+snmp\s+community\s+)(\S+)", re.I),
        r"\1<ANON_COMMUNITY>",
    ),
)

_UNREDACTED_SECRET_RE = re.compile(
    r"(?:password|secret|tcp-md5-key)=(?!<ANON_SECRET>)[^\s]{4,}",
    re.I,
)


class AnonymizationResult(BaseModel):
    files_processed: int
    public_ips_remapped: int
    vendor_secrets_scrubbed: int
    sensitive_words_scrubbed: int
    reversible_map_path: str | None = None
    output_files: list[str] = Field(default_factory=list)


def _is_safe_ipv4(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return True
    return any(addr in net for net in _SAFE_NETS)


def _map_public_ip_to_rfc5737(ip_text: str, salt: str, mapping: dict[str, str]) -> str:
    if ip_text in mapping:
        return mapping[ip_text]
    digest = hashlib.sha256(f"{salt}:{ip_text}".encode()).digest()
    # Deterministic mapping into 198.51.100.1..254 or 203.0.113.1..254 (RFC 5737).
    prefix = "198.51.100" if (digest[0] % 2 == 0) else "203.0.113"
    host = (digest[1] % 253) + 1
    mapped = f"{prefix}.{host}"
    mapping[ip_text] = mapped
    return mapped


def scrub_multivendor_text(
    text: str,
    *,
    salt: str,
    sensitive_words: list[str] | None = None,
    ip_mapping: dict[str, str] | None = None,
) -> tuple[str, int, int, int]:
    """Apply vendor-specific secret scrubbing, sensitive word redaction, and RFC 5737 IP mapping."""
    result = text
    secrets_count = 0
    words_count = 0
    ips_count = 0
    ip_map = ip_mapping if ip_mapping is not None else {}

    for pat, repl in _VENDOR_SECRET_PATTERNS:
        result, n = pat.subn(repl, result)
        secrets_count += n

    for word in sensitive_words or []:
        clean_word = word.strip()
        if not clean_word:
            continue
        pat = re.compile(re.escape(clean_word), re.IGNORECASE)
        result, n = pat.subn("ANON-ORG", result)
        words_count += n

    def _replace_ip(match: re.Match[str]) -> str:
        nonlocal ips_count
        raw_ip = match.group(0)
        if _is_safe_ipv4(raw_ip):
            return raw_ip
        ips_count += 1
        return _map_public_ip_to_rfc5737(raw_ip, salt, ip_map)

    result = _IPV4_RE.sub(_replace_ip, result)
    return result, ips_count, secrets_count, words_count


def verify_anonymized_text(
    text: str,
    *,
    sensitive_words: list[str] | None = None,
    filename: str = "<memory>",
) -> None:
    """Verify zero public real IPv4, zero sensitive words, and zero unredacted secrets remain."""
    leaked_ips = [ip for ip in _IPV4_RE.findall(text) if not _is_safe_ipv4(ip)]
    if leaked_ips:
        raise GuardViolationError(
            "SG-02",
            f"Leak after anonymisation in {filename}: public IP addresses {leaked_ips[:5]}.",
        )

    lowered = text.lower()
    for word in sensitive_words or []:
        clean = word.strip()
        if clean and clean.lower() in lowered:
            raise GuardViolationError(
                "SG-02",
                f"Leak after anonymisation in {filename}: a sensitive word remains.",
            )

    if _UNREDACTED_SECRET_RE.search(text):
        raise GuardViolationError(
            "SG-02",
            f"Leak after anonymisation in {filename}: an unmasked key=value secret remains.",
        )


def anonymize_path(
    src: Path,
    dst: Path,
    *,
    salt: str = "seralis-local-anon-v1",
    sensitive_words: list[str] | None = None,
    reversible_map_out: Path | None = None,
    as_numbers: list[str] | None = None,
) -> AnonymizationResult:
    """Anonymize a config file or directory via netconan + multi-vendor scrub + anti-leak check."""
    if not src.exists():
        raise FileNotFoundError(f"Source path does not exist: {src}")

    ip_map: dict[str, str] = {}
    total_ips = 0
    total_secrets = 0
    total_words = 0
    output_files: list[str] = []

    with tempfile.TemporaryDirectory(prefix="seralis_netconan_") as tmp_dir:
        stage_in = Path(tmp_dir) / "in"
        stage_out = Path(tmp_dir) / "out"
        stage_in.mkdir()
        stage_out.mkdir()

        if src.is_file():
            files = [src]
            (stage_in / src.name).write_bytes(src.read_bytes())
        else:
            files = sorted(p for p in src.rglob("*") if p.is_file())
            for f in files:
                rel = f.relative_to(src)
                target_in = stage_in / rel
                target_in.parent.mkdir(parents=True, exist_ok=True)
                target_in.write_bytes(f.read_bytes())

        netconan_anon.anonymize_files(
            input_path=str(stage_in),
            output_path=str(stage_out),
            anon_pwd=True,
            anon_ip=False,  # Handled deterministically into RFC 5737 below for full control.
            salt=salt,
            sensitive_words=sensitive_words or None,
            as_numbers=as_numbers or None,
        )

        if src.is_file():
            raw_out = (stage_out / src.name).read_text(encoding="utf-8", errors="replace")
            cleaned, n_ip, n_sec, n_w = scrub_multivendor_text(
                raw_out, salt=salt, sensitive_words=sensitive_words, ip_mapping=ip_map
            )
            verify_anonymized_text(cleaned, sensitive_words=sensitive_words, filename=src.name)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(cleaned, encoding="utf-8")
            total_ips += n_ip
            total_secrets += n_sec
            total_words += n_w
            output_files.append(str(dst))
        else:
            dst.mkdir(parents=True, exist_ok=True)
            for f in files:
                rel = f.relative_to(src)
                raw_out = (stage_out / rel).read_text(encoding="utf-8", errors="replace")
                cleaned, n_ip, n_sec, n_w = scrub_multivendor_text(
                    raw_out, salt=salt, sensitive_words=sensitive_words, ip_mapping=ip_map
                )
                verify_anonymized_text(cleaned, sensitive_words=sensitive_words, filename=str(rel))
                out_file = dst / rel
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(cleaned, encoding="utf-8")
                total_ips += n_ip
                total_secrets += n_sec
                total_words += n_w
                output_files.append(str(out_file))

    map_path_str: str | None = None
    if reversible_map_out is not None:
        reversible_map_out.parent.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {"schema_version": "1.0", "ip_mapping": ip_map}
        reversible_map_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        map_path_str = str(reversible_map_out)

    return AnonymizationResult(
        files_processed=len(files),
        public_ips_remapped=total_ips,
        vendor_secrets_scrubbed=total_secrets,
        sensitive_words_scrubbed=total_words,
        reversible_map_path=map_path_str,
        output_files=output_files,
    )
