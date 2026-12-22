"""Operator core: MPLS and SRv6, PTP budget, CGNAT sizing, IPAM and disaster recovery."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.cli.main import main as cli_main
from seralis.core_net import (
    CoreSizingRequest,
    IpamAuditRequest,
    MplsAuditRequest,
    PcaSimRequest,
    PtpBudgetRequest,
    audit_ipam_plan,
    audit_mpls_srv6_transport,
    compute_core_and_cgnat_sizing,
    compute_ptp_sync_budget,
    simulate_pca_pra,
)


def test_mpls_srv6_detects_rt_leak_and_mtu_deficit() -> None:
    res = audit_mpls_srv6_transport(
        MplsAuditRequest(transport_mode="SRV6", interface_mtu_bytes=1520, max_label_or_sid_depth=4)
    )
    assert res.rt_leak_count >= 1
    assert res.mtu_compliant is False
    assert res.verdict == "CRITICAL_ISOLATION_OR_MTU"
    codes = {f.code for f in res.findings}
    assert "SER-MPLS-001" in codes and "SER-MPLS-002" in codes


def test_ptp_g82711_5g_tdd_budget_and_synce_impact() -> None:
    ok_res = compute_ptp_sync_budget(
        PtpBudgetRequest(prtc_class="PRTC_B", tbc_class="CLASS_C", tbc_hops=6, synce_enabled=True)
    )
    assert ok_res.verdict == "5G_TDD_PASS"
    assert ok_res.total_max_te_ns < 1500

    fail_res = compute_ptp_sync_budget(
        PtpBudgetRequest(
            prtc_class="PRTC_A",
            tbc_class="CLASS_A",
            tbc_hops=24,
            synce_enabled=False,
            fiber_asymmetry_m=150.0,
        )
    )
    assert fail_res.verdict == "5G_TDD_FAIL"
    assert fail_res.total_max_te_ns > 1500


def test_core_sizing_cgnat_rfc7422_tradeoff_and_ipam_pca() -> None:
    c32 = compute_core_and_cgnat_sizing(
        CoreSizingRequest(active_subscribers=120_000, cgnat_sharing_ratio=32)
    )
    assert c32.cgnat_slash24_blocks_needed >= 15
    assert c32.annual_siem_storage_savings_usd > 0
    assert "RFC 7422 RECOMMENDED" in c32.rfc7422_tradeoff_verdict

    c64 = compute_core_and_cgnat_sizing(
        CoreSizingRequest(active_subscribers=120_000, cgnat_sharing_ratio=64)
    )
    assert "USE PBA" in c64.rfc7422_tradeoff_verdict

    ipam = audit_ipam_plan(IpamAuditRequest())
    assert ipam.verdict == "CONFLICT_CRITICAL"
    assert len(ipam.overlap_conflicts) >= 1
    assert ipam.ipv6_dual_stack_ready is True

    pca_ok = simulate_pca_pra(PcaSimRequest(scenario="SUBSEA_CABLE_CUT", target_rto_minutes=30.0))
    pca_bad = simulate_pca_pra(
        PcaSimRequest(
            scenario="RANSOMWARE_CORE_LOCK",
            has_offline_immutable_backups=False,
            target_rto_minutes=60.0,
        )
    )
    assert pca_ok.verdict == "SLA_COMPLIANT"
    assert pca_bad.verdict == "CRITICAL_BREACH"


def test_core_net_cli_and_api_parity(tmp_path: Path) -> None:
    client = TestClient(create_app(work_dir=tmp_path / "api"))
    ptp_json = tmp_path / "ptp.json"
    assert cli_main(["ptp-budget", "--hops", "8", "--json-out", str(ptp_json)]) == 0
    assert cli_main(["mpls-audit"]) == 0
    assert cli_main(["core-sizing", "--subs", "80000"]) == 0
    assert cli_main(["ipam-audit"]) == 0
    assert cli_main(["pca-sim", "--scenario", "PRIMARY_DC_OUTAGE"]) == 0

    api_ptp = client.post("/api/v1/core-net/ptp-budget", json={"tbc_hops": 8})
    assert api_ptp.status_code == 200
    assert api_ptp.json()["total_max_te_ns"] == json.loads(ptp_json.read_text())["total_max_te_ns"]
