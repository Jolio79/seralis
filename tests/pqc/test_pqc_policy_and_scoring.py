"""Tests for NIST IR 8547 YAML policy, Grover, RFC 8784, SG-05 & Decimal PQC score."""

from __future__ import annotations

import inspect
from datetime import date
from decimal import Decimal
from pathlib import Path

import pytest

from seralis.core.errors import GuardViolationError
from seralis.pqc import (
    classify_algorithm,
    classify_symmetric_or_hybrid,
    compute_asset_pqc_scores,
    compute_pqc_score,
    load_policy,
    quantum_vulnerable_finding,
    quick_check_snippet,
)
from seralis.pqc import scoring as scoring_module


def test_nist_ir_8547_standard_vs_sensitive_deadlines() -> None:
    std_rsa = classify_algorithm("RSA-3072", profile="standard")
    sens_rsa = classify_algorithm("RSA-3072", profile="sensitive")
    sens_ecdsa = classify_algorithm("ECDSA-P256", profile="sensitive")

    assert std_rsa is not None
    assert std_rsa.deprecated_after == date(2030, 12, 31)
    assert std_rsa.disallowed_after == date(2035, 12, 31)

    assert sens_rsa is not None
    assert sens_rsa.disallowed_after == date(2030, 12, 31)

    assert sens_ecdsa is not None
    assert sens_ecdsa.disallowed_after == date(2031, 12, 31)


def test_grover_symmetric_and_openssh_hybrid_classification() -> None:
    aes128 = classify_symmetric_or_hybrid("AES-128")
    aes256 = classify_symmetric_or_hybrid("AES-256")
    des3 = classify_symmetric_or_hybrid("3DES")
    hybrid_ssh = classify_symmetric_or_hybrid("X25519MLKEM768")
    openssh_hybrid = classify_symmetric_or_hybrid("sntrup761x25519")
    ml_kem = classify_symmetric_or_hybrid("ML-KEM-768")

    assert aes128 is not None and aes128.pqc_status == "hybrid_transition"
    assert aes128.severity == "low"
    assert aes256 is not None and aes256.pqc_status == "pqc_ready"
    assert des3 is not None and des3.severity == "critical"
    assert hybrid_ssh is not None and hybrid_ssh.pqc_status == "hybrid_transition"
    assert openssh_hybrid is not None and openssh_hybrid.pqc_status == "hybrid_transition"
    assert ml_kem is not None and ml_kem.pqc_status == "pqc_ready"


def test_ipsec_finding_includes_rfc8784_ppk_interim_mitigation() -> None:
    finding = quantum_vulnerable_finding(
        asset_external_id="CISCO-PE-01",
        protocol="IPsec IKEv2",
        algorithm="DH-MODP-2048",
        key_size_bits=2048,
        evidence_level="observed",
        raw_evidence={"dh_group": 14},
    )
    assert "RFC 8784" in finding.remediation
    assert "PPK" in finding.remediation


def test_sg05_rejects_missing_or_undated_policy(tmp_path: Path) -> None:
    with pytest.raises(GuardViolationError) as exc_missing:
        load_policy(tmp_path / "does_not_exist.yaml")
    assert exc_missing.value.guard_id == "SG-05"

    undated = tmp_path / "undated.yaml"
    undated.write_text("reference: NIST IR 8547\n", encoding="utf-8")
    with pytest.raises(GuardViolationError) as exc_undated:
        load_policy(undated)
    assert exc_undated.value.guard_id == "SG-05"


def test_pqc_scoring_is_deterministic_decimal_with_zero_float_in_module() -> None:
    src = inspect.getsource(scoring_module)
    assert "float(" not in src
    assert ": float" not in src

    snippet = "SSH RSA-1024; IPsec IKEv2 DH-MODP-2048 AES-128; TLS X25519MLKEM768 AES-256"
    findings = quick_check_snippet(snippet, asset_external_id="EDGE-01")
    s1 = compute_pqc_score(findings)
    s2 = compute_pqc_score(findings)

    assert s1 == s2
    assert isinstance(s1.score, Decimal)
    assert Decimal("0.00") <= s1.score <= Decimal("100.00")
    assert s1.critical_count >= 1
    assert s1.policy_reference == "NIST IR 8547"
    assert s1.policy_published_date == "2026-10-27"

    per_asset = compute_asset_pqc_scores(findings)
    assert "EDGE-01" in per_asset
    assert per_asset["EDGE-01"].score == s1.score
