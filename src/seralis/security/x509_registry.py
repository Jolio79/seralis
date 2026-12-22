"""Offline X.509 certificate registry & expiration/PQC alert scanner (J-60 / J-30 / J-7)."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Literal

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from pydantic import BaseModel, Field

from seralis.core.clock import utc_now
from seralis.pqc.policy import PqcProfile, classify_algorithm

ExpiryAlert = Literal["EXPIRED", "J-7", "J-30", "J-60", "OK"]


class X509CertificateRecord(BaseModel):
    """Normalized X.509 certificate audit entry with expiry & NIST IR 8547 PQC status."""

    source_name: str
    subject_cn: str
    issuer_cn: str
    serial_hex: str
    san_dns: list[str] = Field(default_factory=list)
    public_key_algorithm: str
    key_size_bits: int | None
    not_before_utc: datetime
    not_after_utc: datetime
    days_remaining: int
    expiry_alert: ExpiryAlert
    pqc_status: Literal["quantum_vulnerable", "pqc_ready", "unknown"]
    disallowed_after: str | None


class X509ScanReport(BaseModel):
    """Summary report for a directory or bundle of X.509 certificates."""

    scanned_at_utc: datetime
    certificates_count: int
    expired_count: int
    expiring_j7_count: int
    expiring_j30_count: int
    expiring_j60_count: int
    quantum_vulnerable_count: int
    certificates: list[X509CertificateRecord]


def _extract_cn(name: x509.Name) -> str:
    attrs = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if attrs:
        val = attrs[0].value
        return val if isinstance(val, str) else val.decode("utf-8", errors="replace")
    return name.rfc4514_string() or "unknown"


def _classify_key(cert: x509.Certificate) -> tuple[str, int | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return f"RSA-{pub.key_size}", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"ECDSA-{pub.curve.name}", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    if isinstance(pub, dsa.DSAPublicKey):
        return f"DSA-{pub.key_size}", pub.key_size
    return type(pub).__name__, None


def _expiry_alert(days_remaining: int) -> ExpiryAlert:
    if days_remaining < 0:
        return "EXPIRED"
    if days_remaining <= 7:
        return "J-7"
    if days_remaining <= 30:
        return "J-30"
    if days_remaining <= 60:
        return "J-60"
    return "OK"


def inspect_x509_bytes(
    data: bytes,
    *,
    source_name: str = "inline.pem",
    now_utc: datetime | None = None,
    profile: PqcProfile = "standard",
) -> X509CertificateRecord:
    """Parse a single PEM or DER X.509 certificate and compute expiry + PQC alerts."""
    cert = (
        x509.load_pem_x509_certificate(data)
        if b"-----BEGIN CERTIFICATE-----" in data
        else x509.load_der_x509_certificate(data)
    )
    now = now_utc or utc_now()
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_remaining = int((not_after - now).total_seconds() // 86400)

    sans: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = list(ext.value.get_values_for_type(x509.DNSName))  # type: ignore[attr-defined]
    except x509.ExtensionNotFound:
        pass

    alg, bits = _classify_key(cert)
    entry = classify_algorithm(alg, profile=profile)
    disallowed = entry.disallowed_after.isoformat() if entry is not None else None
    is_classical = entry is not None or any(
        alg.startswith(p) for p in ("RSA", "ECDSA", "Ed25519", "Ed448", "DSA")
    )

    return X509CertificateRecord(
        source_name=source_name,
        subject_cn=_extract_cn(cert.subject),
        issuer_cn=_extract_cn(cert.issuer),
        serial_hex=format(cert.serial_number, "x"),
        san_dns=sans,
        public_key_algorithm=alg,
        key_size_bits=bits,
        not_before_utc=not_before,
        not_after_utc=not_after,
        days_remaining=days_remaining,
        expiry_alert=_expiry_alert(days_remaining),
        pqc_status="quantum_vulnerable" if is_classical else "unknown",
        disallowed_after=disallowed if is_classical else None,
    )


def scan_x509_path(
    target: Path,
    *,
    now_utc: datetime | None = None,
    profile: PqcProfile = "standard",
) -> X509ScanReport:
    """Scan a PEM/DER file or directory of X.509 certificates offline."""
    now = now_utc or utc_now()
    files = (
        [target]
        if target.is_file()
        else sorted(
            p
            for p in target.rglob("*")
            if p.is_file() and p.suffix.lower() in {".pem", ".crt", ".cer", ".der"}
        )
    )
    records = [
        inspect_x509_bytes(f.read_bytes(), source_name=f.name, now_utc=now, profile=profile)
        for f in files
    ]
    return X509ScanReport(
        scanned_at_utc=now,
        certificates_count=len(records),
        expired_count=sum(1 for r in records if r.expiry_alert == "EXPIRED"),
        expiring_j7_count=sum(1 for r in records if r.expiry_alert == "J-7"),
        expiring_j30_count=sum(1 for r in records if r.expiry_alert == "J-30"),
        expiring_j60_count=sum(1 for r in records if r.expiry_alert == "J-60"),
        quantum_vulnerable_count=sum(1 for r in records if r.pqc_status == "quantum_vulnerable"),
        certificates=records,
    )
