"""Tests for SHA-256 audit chain, offline Typst PDF rendering, PAdES signing & seralis verify."""

from __future__ import annotations

import json
from pathlib import Path

from seralis.cli import main
from seralis.cli.verify import verify_deliverables
from seralis.security import AuditChain

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"


def test_audit_chain_detects_single_field_tamper(tmp_path: Path) -> None:
    chain = AuditChain()
    chain.append(
        actor_identity="auditor-1",
        policy_ref="ROE-01",
        action_type="offline_parse",
        outcome="allowed",
        evidence_hash="sha256:aaa",
    )
    chain.append(
        actor_identity="auditor-1",
        policy_ref="ROE-01",
        action_type="pdf_pades_sign",
        outcome="allowed",
        evidence_hash="sha256:bbb",
    )
    chain_path = tmp_path / "chain.json"
    chain.save(chain_path)

    loaded = AuditChain.load(chain_path)
    ok, _ = loaded.verify()
    assert ok

    raw = json.loads(chain_path.read_text(encoding="utf-8"))
    raw["entries"][0]["actor_identity"] = "attacker"
    chain_path.write_text(json.dumps(raw), encoding="utf-8")
    tampered = AuditChain.load(chain_path)
    tampered_ok, reason = tampered.verify()
    assert not tampered_ok
    assert "SG-07" in reason


def test_end_to_end_typst_pdf_pades_sign_verify_and_1byte_tamper_detection(tmp_path: Path) -> None:
    pki_dir = tmp_path / "pki"
    pdf_path = tmp_path / "audit_signed.pdf"
    chain_path = tmp_path / "audit_chain.json"

    rc_kg = main(["keygen", "--out-dir", str(pki_dir), "--org", "Seralis Test CA"])
    assert rc_kg == 0
    key_pem = pki_dir / "seralis_signer.key.pem"
    cert_pem = pki_dir / "seralis_signer.cert.pem"
    assert key_pem.exists() and cert_pem.exists()

    rc_audit = main(
        [
            "audit",
            str(FIXTURES_DIR),
            "--auditor-org",
            "Seralis Advisory",
            "--client-org",
            "Demo Operator RFC 5737",
            "--pdf-out",
            str(pdf_path),
            "--chain-out",
            str(chain_path),
            "--sign-key",
            str(key_pem),
            "--sign-cert",
            str(cert_pem),
        ]
    )
    assert rc_audit == 0
    assert pdf_path.exists()
    assert pdf_path.read_bytes().startswith(b"%PDF-")

    # 1. Valid verification must succeed (CLI exit 0 + trusted root match).
    rc_ver = main(["verify", str(pdf_path), "--chain", str(chain_path), "--cert", str(cert_pem)])
    assert rc_ver == 0

    ok, messages = verify_deliverables(pdf_path, chain_path=chain_path, trusted_cert_pem=cert_pem)
    assert ok, messages

    # 2. Tampering 1 single byte in the signed PDF body must FAIL verification!
    tampered_pdf = tmp_path / "audit_tampered.pdf"
    raw_pdf = bytearray(pdf_path.read_bytes())
    mid = len(raw_pdf) // 3
    raw_pdf[mid] = (raw_pdf[mid] + 1) % 256
    tampered_pdf.write_bytes(bytes(raw_pdf))

    rc_tampered = main(
        ["verify", str(tampered_pdf), "--chain", str(chain_path), "--cert", str(cert_pem)]
    )
    assert rc_tampered != 0
