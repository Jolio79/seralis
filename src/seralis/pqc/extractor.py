"""Quick PQC snippet extractor (backs both 'seralis pqc-check' CLI and Web Express Tester)."""

from __future__ import annotations

import re
from pathlib import Path

from seralis.domain.models import CryptoFinding
from seralis.pqc.policy import (
    PqcProfile,
    classify_algorithm,
    classify_symmetric_or_hybrid,
    quantum_vulnerable_finding,
)

_SNIPPET_TOKENS: tuple[tuple[str, re.Pattern[str], int | None], ...] = (
    ("SSH/TLS", re.compile(r"\b(X25519MLKEM768|SNTRUP761X25519)\b", re.I), None),
    (
        "PQC",
        re.compile(r"\b(ML-?KEM-(?:512|768|1024)|ML-?DSA-(?:44|65|87)|SLH-?DSA)\b", re.I),
        None,
    ),
    ("SSH/TLS", re.compile(r"\bRSA[-_ ]?(1024|2048|3072|4096)\b", re.I), None),
    ("SSH/TLS", re.compile(r"\bECDSA[-_ ]?P-?(256|384|521)\b", re.I), None),
    ("SSH", re.compile(r"\b(ED25519|ED448)\b", re.I), 255),
    (
        "IPsec IKEv2",
        re.compile(r"\b(DH-?MODP-?(?:1024|2048|3072|4096)|ECDH-?P(?:256|384|521))\b", re.I),
        None,
    ),
    (
        "Symmetric",
        re.compile(r"\b(AES-?256|AES-?128|CHACHA20-POLY1305|MACSEC-?256|3DES|DES|RC4)\b", re.I),
        None,
    ),
    ("Hash", re.compile(r"\b(SHA-?512|SHA-?384|SHA-?1|MD5)\b", re.I), None),
)


def _extract_bits(token: str, default_bits: int | None) -> int | None:
    if default_bits is not None:
        return default_bits
    m = re.search(r"(1024|2048|3072|4096|521|384|256|128)", token)
    return int(m.group(1)) if m else None


def quick_check_snippet(
    snippet: str,
    *,
    asset_external_id: str = "SNIPPET-CHECK",
    profile: PqcProfile = "standard",
    policy_path: Path | None = None,
) -> list[CryptoFinding]:
    """Extract and classify cryptographic primitives from a free-text SSH/TLS/IKE snippet."""
    seen: set[tuple[str, str]] = set()
    findings: list[CryptoFinding] = []

    for default_proto, pat, default_bits in _SNIPPET_TOKENS:
        for match in pat.finditer(snippet):
            token = match.group(0).strip().upper().replace(" ", "-")
            protocol = (
                "IPsec IKEv2"
                if ("IKE" in snippet.upper() and default_proto == "IPsec IKEv2")
                else default_proto
            )
            key = (protocol, token)
            if key in seen:
                continue
            seen.add(key)

            bits = _extract_bits(token, default_bits)
            if classify_algorithm(token, profile=profile, policy_path=policy_path) is not None:
                findings.append(
                    quantum_vulnerable_finding(
                        asset_external_id=asset_external_id,
                        protocol=protocol,
                        algorithm=token,
                        key_size_bits=bits,
                        evidence_level="observed",
                        raw_evidence={"snippet_match": token},
                        profile=profile,
                        policy_path=policy_path,
                    )
                )
                continue

            sym = classify_symmetric_or_hybrid(token, policy_path=policy_path)
            if sym is not None:
                findings.append(
                    CryptoFinding(
                        asset_external_id=asset_external_id,
                        protocol=protocol,
                        algorithm=token,
                        key_size_bits=bits,
                        pqc_status=sym.pqc_status,
                        severity=sym.severity,
                        remediation=sym.remediation,
                        evidence_level="observed",
                        pqc_reference=sym.reference,
                        raw_evidence={"snippet_match": token},
                    )
                )

    return findings
