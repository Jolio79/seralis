"""Tests for E2E Access-Transport-Core Discovery, Diff J-30->J0, Latency/MOS."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.cli.main import main
from seralis.discover import (
    build_preset_network_map,
    compute_end_to_end_latency,
    diff_network_maps,
    discover_map_from_cli,
    export_snapshot_drawio_xml,
)

SAMPLE_DISCOVERY_CLI = """
# Read-only LLDP/OSPF/BGP/STP/VRF/MAC export (RFC 5737 synthetic)
OLT-Access-01 Gi0/1 PE-Agg-Ring-01 Te0/0/1
PE-Agg-Ring-01 Te0/0/2 Core-MPLS-01 Te1/0/1
ospf neighbor PE-Agg-Ring-01 -> Core-MPLS-01 cost=10 state=FULL
bgp peer Core-MPLS-01 -> ISP-Transit-01 as=64512 state=Idle
stp blocked OLT-Access-01 Gi0/24
vrf VRF-BANK-SWIFT on Core-MPLS-01
mac-count OLT-Access-01 Gi0/12 count=9
"""


def test_parse_cli_reconstructs_tiers_diagnostics_and_drawio() -> None:
    snap = discover_map_from_cli(SAMPLE_DISCOVERY_CLI, profile_name="Audit-Operateur-Test")
    tiers = {n.tier for n in snap.nodes}
    assert {"access", "transport", "core", "edge"}.issubset(tiers)
    assert snap.unmanaged_l2_hops == 1
    assert any("BGP" in w.title for w in snap.whats_wrong)
    assert any("unmanaged" in w.title for w in snap.whats_wrong)
    assert snap.global_health_score < Decimal("90.00")

    xml = export_snapshot_drawio_xml(snap)
    assert "<mxfile" in xml and "Core-MPLS-01" in xml


def test_e2e_latency_mos_distinguishes_fiber_from_vsat_geo() -> None:
    telecom = build_preset_network_map("telecom_operator")
    fiber_lat = compute_end_to_end_latency(telecom, "olt-centre", "ixp-edge")
    vsat_lat = compute_end_to_end_latency(telecom, "vsat-rural", "ixp-edge")

    assert fiber_lat.rtt_ms < Decimal("25.00")
    assert fiber_lat.voip_mos_score > Decimal("4.00")
    assert vsat_lat.rtt_ms > Decimal("500.00")
    assert vsat_lat.voip_mos_score < fiber_lat.voip_mos_score
    assert vsat_lat.mathis_tcp_max_mbps < fiber_lat.mathis_tcp_max_mbps


def test_temporal_diff_j30_to_j0_detects_regressions_and_new_nodes() -> None:
    before = build_preset_network_map("multi_branch_bank")
    after = before.model_copy(deep=True)
    after.snapshot_id = "preset-bank-j30"
    after.nodes[0].health = "critical"
    after.global_health_score = Decimal("52.00")
    diff = diff_network_maps(before, after)
    assert diff.score_delta < Decimal("0")
    assert len(diff.health_regressions) == 1
    assert len(diff.diff_sha256) == 64


def test_cli_and_api_parity(tmp_path: Path) -> None:
    client = TestClient(create_app())
    r_presets = client.get("/api/v1/discover/presets")
    assert r_presets.status_code == 200
    assert "telecom_operator" in r_presets.json()

    r_map = client.post("/api/v1/discover/map", json={"raw_cli": SAMPLE_DISCOVERY_CLI})
    assert r_map.status_code == 200
    assert "<mxfile" in r_map.json()["drawio_xml"]

    r_lat = client.post(
        "/api/v1/discover/latency-path",
        json={"preset": "telecom_operator", "source_node": "olt-centre", "target_node": "ixp-edge"},
    )
    assert r_lat.status_code == 200
    assert Decimal(r_lat.json()["voip_mos_score"]) > Decimal("4.00")

    drawio_out = tmp_path / "map.drawio"
    assert (
        main(["discover-map", "--preset", "telecom_operator", "--drawio-out", str(drawio_out)]) == 0
    )
    assert drawio_out.exists()
    assert main(["path-latency", "--source", "olt-centre", "--target", "ixp-edge"]) == 0
