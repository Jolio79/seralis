"""Tests for multi-vendor netconan anonymization and SG-02 anti-leak verification."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seralis.anonymize import anonymize_path, verify_anonymized_text
from seralis.cli import main
from seralis.core.errors import GuardViolationError


def _synthetic_public_ip(octet_a: int, octet_b: int, octet_c: int, octet_d: int) -> str:
    """Build test public IPs dynamically so no static public IP literal exists in repo."""
    return ".".join(str(x) for x in (octet_a, octet_b, octet_c, octet_d))


def test_anonymize_multivendor_directory_scrubs_public_ips_secrets_and_words(
    tmp_path: Path,
) -> None:
    src_dir = tmp_path / "raw_configs"
    out_dir = tmp_path / "anon_configs"
    map_file = tmp_path / "ip_map.json"
    src_dir.mkdir()

    pub_ip_1 = _synthetic_public_ip(196, 200, 10, 5)
    pub_ip_2 = _synthetic_public_ip(41, 202, 219, 12)

    (src_dir / "huawei_real.cfg").write_text(
        "\n".join(
            [
                "sysname ACME-CORE-NE40E",
                "snmp-agent community read cipher TopSecretComm99",
                "local-user admin password cipher SuperHashValue77",
                "interface GigabitEthernet0/0/1",
                f" ip address {pub_ip_1} 255.255.255.252",
                "bgp 65010",
                f" peer {pub_ip_2} password cipher BgpSecretKey42",
                "return",
            ]
        ),
        encoding="utf-8",
    )
    (src_dir / "mikrotik_real.rsc").write_text(
        "\n".join(
            [
                "# 2026-12-19 by RouterOS 7.16",
                "/system identity",
                'set name="ACME-EDGE-CCR"',
                "/ip address",
                f"add address={pub_ip_2}/30 interface=ether1",
                "/routing bgp connection",
                "add name=uplink tcp-md5-key=UltraBgpPass123",
                "/ppp secret",
                "add name=ops password=ClearAdminPass99",
            ]
        ),
        encoding="utf-8",
    )

    res = anonymize_path(
        src_dir,
        out_dir,
        salt="unit-test-salt",
        sensitive_words=["ACME-CORE", "ACME-EDGE"],
        reversible_map_out=map_file,
    )

    assert res.files_processed == 2
    assert res.public_ips_remapped >= 3
    assert res.vendor_secrets_scrubbed >= 5
    assert map_file.exists()

    mapping = json.loads(map_file.read_text(encoding="utf-8"))["ip_mapping"]
    assert pub_ip_1 in mapping
    assert mapping[pub_ip_1].startswith(("198.51.100.", "203.0.113."))

    for out_file in out_dir.iterdir():
        text = out_file.read_text(encoding="utf-8")
        assert pub_ip_1 not in text
        assert pub_ip_2 not in text
        assert "TopSecretComm99" not in text
        assert "SuperHashValue77" not in text
        assert "BgpSecretKey42" not in text
        assert "UltraBgpPass123" not in text
        assert "ClearAdminPass99" not in text
        assert "ACME-CORE" not in text
        assert "ACME-EDGE" not in text
        verify_anonymized_text(text, sensitive_words=["ACME-CORE", "ACME-EDGE"])


def test_verify_anonymized_text_blocks_residual_public_ip_or_secret() -> None:
    leaked_ip = _synthetic_public_ip(8, 8, 8, 8)
    with pytest.raises(GuardViolationError) as exc_ip:
        verify_anonymized_text(f"ip route 0.0.0.0 0.0.0.0 {leaked_ip}")
    assert exc_ip.value.guard_id == "SG-02"

    with pytest.raises(GuardViolationError) as exc_sec:
        verify_anonymized_text("add name=ops password=NotRedactedSecret")
    assert exc_sec.value.guard_id == "SG-02"


def test_cli_anonymize_subcommand_single_file(tmp_path: Path) -> None:
    pub_ip = _synthetic_public_ip(196, 1, 2, 3)
    src = tmp_path / "router.cfg"
    dst = tmp_path / "router_anon.cfg"
    src.write_text(
        f"hostname Bank-Rtr-1\ninterface Gi0/0\n ip address {pub_ip} 255.255.255.0\n",
        encoding="utf-8",
    )

    rc = main(["anonymize", str(src), "--out", str(dst), "--sensitive-word", "Bank-Rtr"])
    assert rc == 0
    assert dst.exists()
    content = dst.read_text(encoding="utf-8")
    assert pub_ip not in content
    assert "Bank-Rtr" not in content
