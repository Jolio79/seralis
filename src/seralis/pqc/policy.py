"""Dated YAML PQC policy loader and NIST IR 8547 (Oct 2026) classifier (SG-05)."""

from __future__ import annotations

import re
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel

from seralis.core.errors import GuardViolationError
from seralis.core.resources import resource_path
from seralis.domain.models import CryptoFinding, EvidenceLevel, PqcStatus, Severity

PqcProfile = Literal["standard", "sensitive"]

DEFAULT_POLICY_PATH = resource_path("config", "policies", "nist_ir_8547_2026_10.yaml")


class PqcPolicyEntry(BaseModel):
    family: str
    kind: str
    deprecated_after: date
    disallowed_after: date
    classical_min_bits: int
    target: str
    reference: str
    published_date: date
    cbom_primitive: str = "other"


class SymmetricOrHybridClassification(BaseModel):
    algorithm: str
    pqc_status: PqcStatus
    severity: Severity
    remediation: str
    reference: str


@lru_cache(maxsize=8)
def load_policy(policy_path: Path | None = None) -> dict[str, Any]:
    """Load and validate a dated NIST IR 8547 YAML policy file (SG-05)."""
    target = policy_path or DEFAULT_POLICY_PATH
    if not target.exists():
        raise GuardViolationError(
            "SG-05",
            f"Post-quantum policy missing ({target}): cannot classify against NIST IR 8547.",
        )
    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise GuardViolationError(
            "SG-05",
            f"Post-quantum policy invalid ({target}): a YAML object is expected.",
        )
    pub = raw.get("published_date")
    ref = raw.get("reference")
    if not pub or not ref:
        raise GuardViolationError(
            "SG-05",
            "Post-quantum policy incomplete: published_date and reference are required.",
        )
    try:
        date.fromisoformat(str(pub))
    except ValueError as exc:
        raise GuardViolationError(
            "SG-05",
            f"Post-quantum policy invalid: published_date '{pub}' is not YYYY-MM-DD.",
        ) from exc
    return raw


_FAMILY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("ECDH", re.compile(r"\b(ECDH|X25519|X448|ECP-?\d+|GROUP ?(19|20|21))\b", re.I)),
    ("EDDSA", re.compile(r"\b(ED25519|ED448|EDDSA)\b", re.I)),
    ("ECDSA", re.compile(r"\b(ECDSA|P-?256|P-?384|P-?521)\b", re.I)),
    ("DSA", re.compile(r"\bDSA\b", re.I)),
    ("DH", re.compile(r"\b(DH|DIFFIE|MODP|GROUP ?\d+)\b", re.I)),
    ("RSA", re.compile(r"\bRSA", re.I)),
)

_HYBRID_RE = re.compile(
    r"(X25519MLKEM\d+|MLKEM\d+X25519|SNTRUP761X25519|ECDH[-_]?ML[-_]?KEM|HYBRID[-_]?PQC)",
    re.I,
)
_PURE_PQC_RE = re.compile(r"\b(ML-?KEM|ML-?DSA|SLH-?DSA|KYBER|DILITHIUM|HQC|FN-?DSA)\b", re.I)


def classify_algorithm(
    algorithm: str,
    *,
    profile: PqcProfile = "standard",
    policy_path: Path | None = None,
) -> PqcPolicyEntry | None:
    """Return the NIST IR 8547 entry for a quantum-vulnerable asymmetric algorithm, or None."""
    if _HYBRID_RE.search(algorithm) or _PURE_PQC_RE.search(algorithm):
        return None
    policy = load_policy(policy_path)
    prof = policy["profiles"][profile]
    pub_date = date.fromisoformat(str(policy["published_date"]))

    for family, pattern in _FAMILY_PATTERNS:
        if pattern.search(algorithm):
            fam = policy["families"][family]
            kind = str(fam["kind"])
            if kind == "signature":
                dep_str = prof["signature_deprecated_after"]
                dis_str = prof["signature_disallowed_after"]
            else:
                dep_str = prof["key_establishment_deprecated_after"]
                dis_str = prof["key_establishment_disallowed_after"]
            return PqcPolicyEntry(
                family=family,
                kind=kind,
                deprecated_after=date.fromisoformat(str(dep_str)),
                disallowed_after=date.fromisoformat(str(dis_str)),
                classical_min_bits=int(fam["classical_min_bits"]),
                target=str(policy["targets"][kind]),
                reference=str(policy["reference"]),
                published_date=pub_date,
                cbom_primitive=str(fam.get("cbom_primitive", "other")),
            )
    return None


def classify_symmetric_or_hybrid(
    algorithm: str,
    *,
    policy_path: Path | None = None,
) -> SymmetricOrHybridClassification | None:
    """Classify hybrid PQC, pure PQC, or symmetric/hash algorithms against Grover."""
    policy = load_policy(policy_path)
    ref = str(policy["reference"])
    upper = algorithm.upper().strip()

    if _HYBRID_RE.search(algorithm):
        return SymmetricOrHybridClassification(
            algorithm=algorithm,
            pqc_status="hybrid_transition",
            severity="info",
            remediation="Hybrid post-quantum key exchange active (compliant transition posture).",
            reference=ref,
        )
    if _PURE_PQC_RE.search(algorithm):
        return SymmetricOrHybridClassification(
            algorithm=algorithm,
            pqc_status="pqc_ready",
            severity="info",
            remediation="Post-quantum standardized primitive active (NIST FIPS 203/204/205).",
            reference=ref,
        )

    sym = policy.get("symmetric_grover", {})
    if any(re.search(rf"\b{re.escape(tok)}\b", upper) for tok in sym.get("broken_classical", [])):
        return SymmetricOrHybridClassification(
            algorithm=algorithm,
            pqc_status="quantum_vulnerable",
            severity="critical",
            remediation=(
                f"{algorithm} is cryptographically broken classically: replace immediately with "
                f"{policy['targets']['symmetric_target']}."
            ),
            reference=ref,
        )
    if any(re.search(rf"\b{re.escape(tok)}\b", upper) for tok in sym.get("grover_transition", [])):
        return SymmetricOrHybridClassification(
            algorithm=algorithm,
            pqc_status="hybrid_transition",
            severity="low",
            remediation=(
                f"{algorithm}: NIST still accepts it. Stricter policies (CNSA 2.0) do not: "
                f"for new links, prefer {policy['targets']['symmetric_target']}."
            ),
            reference=ref,
        )
    if any(re.search(rf"\b{re.escape(tok)}\b", upper) for tok in sym.get("grover_ready", [])):
        return SymmetricOrHybridClassification(
            algorithm=algorithm,
            pqc_status="pqc_ready",
            severity="info",
            remediation="Holds against a quantum computer (128 bits or more under Grover).",
            reference=ref,
        )
    return None


def quantum_vulnerable_finding(
    *,
    asset_external_id: str,
    protocol: str,
    algorithm: str,
    key_size_bits: int | None,
    evidence_level: EvidenceLevel,
    raw_evidence: dict[str, Any],
    severity: Severity | None = None,
    profile: PqcProfile = "standard",
    policy_path: Path | None = None,
) -> CryptoFinding:
    """Build a CryptoFinding whose deadlines and remediation come from the dated YAML policy."""
    policy = load_policy(policy_path)
    entry = classify_algorithm(algorithm, profile=profile, policy_path=policy_path)
    if entry is None:
        raise ValueError(f"{algorithm!r} is not a known quantum-vulnerable family")

    below_classical_min = key_size_bits is not None and key_size_bits < entry.classical_min_bits
    if severity is None:
        severity = "critical" if below_classical_min else "high"

    steps: list[str] = []
    if below_classical_min:
        steps.append(
            f"{key_size_bits}-bit key is already below the classical minimum "
            f"({entry.classical_min_bits} bits): replace it now."
        )
    steps.append(
        f"{entry.family} is quantum-vulnerable at every key size: deprecated after "
        f"{entry.deprecated_after.isoformat()}, disallowed after "
        f"{entry.disallowed_after.isoformat()} ({entry.reference}). "
        f"Plan the move to {entry.target}."
    )
    if protocol.upper().startswith(("IPSEC", "IKE")):
        steps.append(str(policy["targets"]["ipsec_interim_ppk"]))
    if evidence_level != "observed":
        steps.append("Value not read in the artifact: confirm it on the device.")

    return CryptoFinding(
        asset_external_id=asset_external_id,
        protocol=protocol,
        algorithm=algorithm,
        key_size_bits=key_size_bits,
        pqc_status="quantum_vulnerable",
        severity=severity,
        remediation=" ".join(steps),
        evidence_level=evidence_level,
        pqc_deprecated_after=entry.deprecated_after,
        pqc_disallowed_after=entry.disallowed_after,
        pqc_reference=entry.reference,
        raw_evidence=raw_evidence,
    )
