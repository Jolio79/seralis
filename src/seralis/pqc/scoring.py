"""Deterministic Decimal PQC Readiness Score (0.00–100.00) with SG-05 guarantees."""

from __future__ import annotations

from collections import defaultdict
from decimal import Decimal
from pathlib import Path

from pydantic import BaseModel

from seralis.domain.models import CryptoFinding
from seralis.pqc.policy import PqcProfile, load_policy

_ZERO = Decimal("0.00")
_HUNDRED = Decimal("100.00")
_QUANT = Decimal("0.01")


class PqcScoreSummary(BaseModel):
    """PQC Readiness score always paired with raw critical counts & dated policy (SG-05)."""

    score: Decimal
    profile: PqcProfile
    policy_reference: str
    policy_published_date: str
    total_items: int
    critical_count: int
    quantum_vulnerable_count: int
    hybrid_transition_count: int
    pqc_ready_count: int
    unknown_count: int
    not_observed_count: int


def _item_weight(cf: CryptoFinding) -> Decimal:
    """Return a 0.00–100.00 readiness contribution for a single cryptographic asset."""
    if cf.pqc_status == "pqc_ready":
        return Decimal("100.00")
    if cf.pqc_status == "hybrid_transition":
        if cf.severity == "medium":
            return Decimal("70.00")  # e.g. AES-128 Grover transition
        return Decimal("85.00")  # e.g. X25519MLKEM768 hybrid transition
    if cf.pqc_status == "unknown":
        return Decimal("40.00")
    # quantum_vulnerable
    if cf.severity == "critical":
        return Decimal("0.00")
    return Decimal("25.00")


def compute_pqc_score(
    crypto_findings: list[CryptoFinding],
    *,
    profile: PqcProfile = "standard",
    policy_path: Path | None = None,
) -> PqcScoreSummary:
    """Compute a deterministic Decimal PQC Readiness score (0.00–100.00), never using float."""
    policy = load_policy(policy_path)
    total = len(crypto_findings)
    critical_count = sum(1 for c in crypto_findings if c.severity == "critical")
    vuln_count = sum(1 for c in crypto_findings if c.pqc_status == "quantum_vulnerable")
    hybrid_count = sum(1 for c in crypto_findings if c.pqc_status == "hybrid_transition")
    ready_count = sum(1 for c in crypto_findings if c.pqc_status == "pqc_ready")
    unknown_count = sum(1 for c in crypto_findings if c.pqc_status == "unknown")
    not_observed = sum(1 for c in crypto_findings if c.evidence_level != "observed")

    if total == 0:
        score = _HUNDRED
    else:
        total_points = sum((_item_weight(c) for c in crypto_findings), _ZERO)
        score = (total_points / Decimal(total)).quantize(_QUANT)

    if score < _ZERO:
        score = _ZERO
    elif score > _HUNDRED:
        score = _HUNDRED

    return PqcScoreSummary(
        score=score,
        profile=profile,
        policy_reference=str(policy["reference"]),
        policy_published_date=str(policy["published_date"]),
        total_items=total,
        critical_count=critical_count,
        quantum_vulnerable_count=vuln_count,
        hybrid_transition_count=hybrid_count,
        pqc_ready_count=ready_count,
        unknown_count=unknown_count,
        not_observed_count=not_observed,
    )


def compute_asset_pqc_scores(
    crypto_findings: list[CryptoFinding],
    *,
    profile: PqcProfile = "standard",
    policy_path: Path | None = None,
) -> dict[str, PqcScoreSummary]:
    """Compute per-asset Decimal PQC Readiness scores."""
    grouped: dict[str, list[CryptoFinding]] = defaultdict(list)
    for cf in crypto_findings:
        grouped[cf.asset_external_id].append(cf)
    return {
        asset_id: compute_pqc_score(items, profile=profile, policy_path=policy_path)
        for asset_id, items in sorted(grouped.items())
    }
