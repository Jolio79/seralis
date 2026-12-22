"""Multi-vendor offline parser tests for Seralis (Cisco, Huawei, MikroTik, ZTE, SG-03)."""

from __future__ import annotations

from pathlib import Path

import pytest

from seralis.domain import AdapterRegistry, ParseContext

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"
HARDENED_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737_hardened"


def _build_registry() -> AdapterRegistry:
    registry = AdapterRegistry()
    registry.discover_entrypoints()
    return registry


def test_all_five_adapters_discovered_via_entrypoints() -> None:
    registry = _build_registry()
    names = {meta.name for meta in registry.list_adapters()}
    assert {
        "reference-manifest",
        "cisco-ios",
        "huawei-vrp",
        "mikrotik-routeros",
        "zte-zxros",
    }.issubset(names)


@pytest.mark.parametrize(
    ("filename", "expected_adapter", "expected_vendor", "expected_ip", "min_findings"),
    [
        ("cisco_core_rtr.cfg", "cisco-ios", "Cisco", "10.20.0.10", 5),
        ("huawei_agg_ne40e.cfg", "huawei-vrp", "Huawei", "10.20.0.20", 4),
        ("mikrotik_edge_ccr.rsc", "mikrotik-routeros", "MikroTik", "10.20.0.30", 4),
        ("zte_pe_m6000s.cfg", "zte-zxros", "ZTE", "10.20.0.40", 3),
    ],
)
def test_auto_detect_and_audit_synthetic_configs(
    filename: str,
    expected_adapter: str,
    expected_vendor: str,
    expected_ip: str,
    min_findings: int,
) -> None:
    registry = _build_registry()
    raw = (FIXTURES_DIR / filename).read_text(encoding="utf-8")
    ctx = ParseContext(
        actor_identity="pytest-seralis", policy_ref="ROE-SYNTH-01", filename=filename
    )

    result = registry.parse_auto(raw, context=ctx)

    assert result.adapter_name == expected_adapter
    assert len(result.assets) == 1
    assert result.assets[0].vendor == expected_vendor
    assert result.assets[0].mgmt_ip == expected_ip
    assert len(result.audit_findings) >= min_findings
    assert any(f.rule_id == "SER-NET-001" for f in result.audit_findings)
    assert len(result.crypto_findings) >= 1
    assert any(c.pqc_status == "quantum_vulnerable" for c in result.crypto_findings)
    assert all(c.pqc_status in ("quantum_vulnerable", "unknown") for c in result.crypto_findings)
    assert len(result.ipoe_events) == 1
    assert result.ipoe_events[0].evidence_hash.startswith("sha256:")
    assert result.unparsed_lines == []


@pytest.mark.parametrize(
    "filename",
    [
        "cisco_core_rtr.cfg",
        "huawei_agg_ne40e.cfg",
        "mikrotik_edge_ccr.rsc",
        "zte_pe_m6000s.cfg",
    ],
)
def test_hardened_four_vendor_configs_have_zero_findings(filename: str) -> None:
    registry = _build_registry()
    raw = (HARDENED_DIR / filename).read_text(encoding="utf-8")
    result = registry.parse_auto(raw, context=ParseContext(filename=filename))

    assert len(result.audit_findings) == 0
    assert result.unparsed_lines == []


def test_degraded_mode_surfaces_corrupted_and_unknown_lines_with_numbers() -> None:
    corrupted = "\n".join(
        [
            "version 17.12",
            "service timestamps log datetime msec",
            "hostname Degraded-Edge-01",
            "unknown-vendor-directive foo bar",
            'banner motd "unterminated quote',
            "ip ssh version 2",
            "end",
        ]
    )
    registry = _build_registry()
    result = registry.parse_auto(corrupted, context=ParseContext(filename="degraded.cfg"))

    assert result.adapter_name == "cisco-ios"
    assert len(result.unparsed_lines) == 2
    by_line = {u.line_number: u.reason for u in result.unparsed_lines}
    assert by_line[4] == "unrecognized_directive"
    assert by_line[5] == "unbalanced_quotes"
    assert result.parsed_facts["unparsed_count"] == 2
