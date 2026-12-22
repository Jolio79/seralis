"""Offline tests for Juniper Junos, L2/L3 audit, ikeprobe, X.509 & Air-Gap collector."""

from __future__ import annotations

import base64
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from seralis.anonymize import scrub_multivendor_text
from seralis.api import create_app
from seralis.audit_l2l3 import analyze_l2l3_architecture
from seralis.cli.main import main as cli_main
from seralis.collector import (
    CollectorVendor,
    generate_readonly_collector_script,
    pack_airgap_bundle,
    unpack_airgap_bundle,
)
from seralis.core.errors import GuardViolationError
from seralis.domain import ParseContext
from seralis.parsers import JuniperJunosAdapter
from seralis.pqc.ikeprobe import (
    active_probe_ikev2,
    build_ike_sa_init_probe,
    decode_ike_sa_init_packet,
)
from seralis.security.vault import VaultError
from seralis.security.x509_registry import inspect_x509_bytes, scan_x509_path

FIXTURES_VULN = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"
FIXTURES_HARD = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737_hardened"


def _make_test_cert_pem(
    cn: str,
    *,
    days_valid: int,
    now: datetime,
    use_rsa: bool = True,
) -> bytes:
    key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey = (
        rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if use_rsa
        else ec.generate_private_key(ec.SECP384R1())
    )
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=30))
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def test_juniper_junos_parser_vuln_hardened_and_anonymizer() -> None:
    adapter = JuniperJunosAdapter()
    vuln_raw = (FIXTURES_VULN / "juniper_pe_rtr.conf").read_text(encoding="utf-8")
    hard_raw = (FIXTURES_HARD / "juniper_pe_rtr.conf").read_text(encoding="utf-8")

    assert adapter.can_handle(vuln_raw)
    ctx = ParseContext(actor_identity="test", policy_ref="ROE-TEST", filename="juniper_pe_rtr.conf")
    res_vuln = adapter.parse_offline(vuln_raw, ctx)
    res_hard = adapter.parse_offline(hard_raw, ctx)

    assert res_vuln.assets[0].vendor == "Juniper"
    assert res_vuln.assets[0].mgmt_ip == "10.20.0.50"
    assert len(res_vuln.audit_findings) >= 8
    assert len(res_vuln.crypto_findings) >= 2
    assert len(res_hard.audit_findings) == 0

    scrubbed, _, count, _ = scrub_multivendor_text(
        "set system login user ops authentication encrypted-password $6$demoSecretValue\n"
        "set snmp community ProdSecretComm authorization read-only\n",
        salt="seralis-test-salt",
    )
    assert count >= 2
    assert "$6$demoSecretValue" not in scrubbed
    assert "ProdSecretComm" not in scrubbed


def test_l2l3_architectural_analyzer_detects_all_five_rules() -> None:
    sample = """
    interface Tunnel0
     ip address 10.20.99.1 255.255.255.252
     tunnel mode ipsec ipv4
    router ospf 1
     network 10.20.0.0 0.0.0.255 area 0
    router bgp 64512
     neighbor 198.51.100.1 remote-as 64520
    interface Vlan10
     standby 10 ip 10.20.10.1
    spanning-tree mode rapid-pvst
    """
    findings = analyze_l2l3_architecture(sample, asset_external_id="CISCO-TEST", vendor="Cisco")
    rule_ids = {f.rule_id for f in findings}
    assert rule_ids == {
        "SER-L23-001",
        "SER-L23-002",
        "SER-L23-003",
        "SER-L23-004",
        "SER-L23-005",
    }


def test_seralis_ikeprobe_rfc7296_rfc9370_rfc8784_and_auth_guard() -> None:
    # 1. Hybrid RFC 9370 (ML-KEM-768) + RFC 8784 PPK
    pkt_hybrid = build_ike_sa_init_probe(include_ppk_notify=True, include_rfc9370_addke=True)
    dec_hybrid = decode_ike_sa_init_packet(pkt_hybrid)
    assert dec_hybrid.ike_version == "2.0"
    assert "DH-MODP-2048" in dec_hybrid.key_exchanges
    assert "ML-KEM-768" in dec_hybrid.additional_key_exchanges
    assert dec_hybrid.supports_rfc9370_hybrid is True
    assert dec_hybrid.supports_rfc8784_ppk is True
    assert dec_hybrid.pqc_verdict == "hybrid_transition"

    # 2. RFC 8784 PPK interim mitigation only
    pkt_ppk = build_ike_sa_init_probe(include_ppk_notify=True, include_rfc9370_addke=False)
    dec_ppk = decode_ike_sa_init_packet(pkt_ppk)
    assert dec_ppk.supports_rfc8784_ppk is True
    assert dec_ppk.supports_rfc9370_hybrid is False
    assert dec_ppk.pqc_verdict == "hybrid_transition"

    # 3. Classic-only IKEv2 -> quantum_vulnerable
    pkt_classic = build_ike_sa_init_probe(include_ppk_notify=False, include_rfc9370_addke=False)
    dec_classic = decode_ike_sa_init_packet(pkt_classic)
    assert dec_classic.pqc_verdict == "quantum_vulnerable"
    assert dec_classic.disallowed_after == "2035-12-31"

    # 4. Active UDP probe MUST be blocked without written RoE & authorization
    with pytest.raises(GuardViolationError) as exc:
        active_probe_ikev2("198.51.100.1", authorized=False, roe_reference="")
    assert exc.value.guard_id == "SG-04"


def test_x509_registry_expiry_tiers_and_pqc_status(tmp_path: Path) -> None:
    now = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)
    cases = [
        ("expired.pem", -2, "EXPIRED", True),
        ("j7.pem", 5, "J-7", False),
        ("j30.pem", 20, "J-30", True),
        ("j60.pem", 45, "J-60", True),
        ("ok.pem", 180, "OK", False),
    ]
    for fname, days, expected_alert, use_rsa in cases:
        pem = _make_test_cert_pem(f"{fname}.example.net", days_valid=days, now=now, use_rsa=use_rsa)
        (tmp_path / fname).write_bytes(pem)
        rec = inspect_x509_bytes(pem, source_name=fname, now_utc=now)
        assert rec.expiry_alert == expected_alert
        assert rec.pqc_status == "quantum_vulnerable"

    report = scan_x509_path(tmp_path, now_utc=now)
    assert report.certificates_count == 5
    assert report.expired_count == 1
    assert report.expiring_j7_count == 1
    assert report.expiring_j30_count == 1
    assert report.expiring_j60_count == 1
    assert report.quantum_vulnerable_count == 5


def test_readonly_collector_and_airgap_bundle_roundtrip_and_tamper(tmp_path: Path) -> None:
    vendors: tuple[CollectorVendor, ...] = (
        "cisco-ios",
        "huawei-vrp",
        "zte-zxros",
        "mikrotik-routeros",
        "juniper-junos",
    )
    for v in vendors:
        script = generate_readonly_collector_script(v, roe_reference="ROE-FIELD-01")
        assert len(script.commands) >= 4
        assert "READ-ONLY" in script.disclaimer

    src = tmp_path / "collected"
    src.mkdir()
    (src / "juniper_pe.conf").write_text("set system host-name PE-1\n", encoding="utf-8")

    key = os.urandom(32)
    bundle = tmp_path / "usb_transfer.seralis.enc.json"
    manifest = pack_airgap_bundle(src, bundle, master_key=key, roe_reference="ROE-FIELD-01")
    assert len(manifest.files) == 1

    dest = tmp_path / "unpacked"
    restored = unpack_airgap_bundle(bundle, dest, master_key=key, roe_reference="ROE-FIELD-01")
    assert restored.audit_chain_tip == manifest.audit_chain_tip
    assert (dest / "juniper_pe.conf").read_text(encoding="utf-8") == "set system host-name PE-1\n"

    # Wrong RoE must be blocked by SG-07
    with pytest.raises(GuardViolationError):
        unpack_airgap_bundle(bundle, tmp_path / "wrong_roe", master_key=key, roe_reference="OTHER")

    # Tampered ciphertext must fail AES-256-GCM authentication
    tampered = json.loads(bundle.read_text(encoding="utf-8"))
    raw_ct = bytearray(base64.b64decode(tampered["ciphertext_b64"]))
    raw_ct[0] ^= 0xFF
    tampered["ciphertext_b64"] = base64.b64encode(bytes(raw_ct)).decode("ascii")
    bad_bundle = tmp_path / "tampered.enc.json"
    bad_bundle.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(VaultError):
        unpack_airgap_bundle(
            bad_bundle, tmp_path / "tampered_out", master_key=key, roe_reference="ROE-FIELD-01"
        )


def test_lot8_cli_equals_api_parity(tmp_path: Path) -> None:
    client = TestClient(create_app(work_dir=tmp_path / "api"))

    # 1. ike-decode parity
    hex_pkt = build_ike_sa_init_probe().hex()
    ike_out = tmp_path / "ike.json"
    assert cli_main(["ike-decode", hex_pkt, "--json-out", str(ike_out)]) == 0
    api_ike = client.post("/api/v1/ops/ike-decode", json={"hex_payload": hex_pkt})
    assert api_ike.status_code == 200
    assert api_ike.json() == json.loads(ike_out.read_text(encoding="utf-8"))

    # 2. collect-script parity
    cs_out = tmp_path / "cs.json"
    assert cli_main(["collect-script", "--vendor", "juniper-junos", "--json-out", str(cs_out)]) == 0
    api_cs = client.post("/api/v1/ops/collector/script", json={"vendor": "juniper-junos"})
    assert api_cs.status_code == 200
    assert api_cs.json() == json.loads(cs_out.read_text(encoding="utf-8"))

    # 3. x509-inspect endpoint
    pem = _make_test_cert_pem("pe.example.net", days_valid=15, now=datetime.now(UTC))
    api_x509 = client.post("/api/v1/ops/x509-inspect", json={"pem_content": pem.decode("utf-8")})
    assert api_x509.status_code == 200
    assert api_x509.json()["expiry_alert"] == "J-30"
