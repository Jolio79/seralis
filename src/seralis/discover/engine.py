"""Core E2E Network Mapping Engine: Presets, Diagnostics, Temporal Diff & Draw.io XML Export."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from xml.sax.saxutils import escape

from seralis.discover.models import (
    DiscoveryProtocol,
    HealthDiagnosticItem,
    MapDiffReport,
    MappedLink,
    MappedNode,
    NetworkMapSnapshot,
    ServiceFlow,
)
from seralis.discover.parsers import parse_discovery_cli_bundle
from seralis.discover.presets import PresetProfile, preset_bank_data, preset_telecom_data

__all__ = [
    "PresetProfile",
    "build_preset_network_map",
    "diff_network_maps",
    "discover_map_from_cli",
    "export_snapshot_drawio_xml",
    "finalize_snapshot",
]


def _sha256_obj(payload: object) -> str:
    raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _q2(val: float) -> Decimal:
    return Decimal(str(val)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _build_diagnostics(
    nodes: list[MappedNode],
    links: list[MappedLink],
    unmanaged_l2_hops: int,
) -> tuple[list[HealthDiagnosticItem], list[HealthDiagnosticItem], Decimal]:
    working: list[HealthDiagnosticItem] = []
    wrong: list[HealthDiagnosticItem] = []
    penalties = 0.0

    for n in nodes:
        if n.health == "ok":
            working.append(
                HealthDiagnosticItem(
                    item_id=f"ok-{n.node_id}",
                    status="ok",
                    tier=n.tier,
                    target_ref=n.label,
                    title=f"{n.label} ({n.role}) is up",
                    impact="Healthy CPU and control plane",
                    recommended_action="Keep read-only monitoring (SG-04).",
                )
            )
        else:
            penalties += 18.0 if n.health == "critical" else 8.0
            wrong.append(
                HealthDiagnosticItem(
                    item_id=f"err-{n.node_id}",
                    status=n.health,
                    tier=n.tier,
                    target_ref=n.label,
                    title=n.issue_summary or f"Fault detected on {n.label}",
                    impact=f"{n.tier.upper()} layer: traffic through it is at risk",
                    recommended_action=(
                        "Review configuration and telemetry, then test a controlled switchover."
                    ),
                )
            )

    for lk in links:
        if lk.health == "ok":
            continue
        penalties += 15.0 if lk.health == "critical" else 7.0
        wrong.append(
            HealthDiagnosticItem(
                item_id=f"err-{lk.link_id}",
                status=lk.health,
                tier="transport",
                target_ref=lk.label,
                title=lk.issue_summary or f"Degraded link ({lk.source} ↔ {lk.target})",
                impact=f"Load {lk.utilization_pct}% · Loss {lk.packet_loss_pct}%",
                recommended_action=("Move traffic to the backup link or fix the physical layer."),
            )
        )

    if unmanaged_l2_hops > 0:
        penalties += 5.0 * unmanaged_l2_hops
        wrong.append(
            HealthDiagnosticItem(
                item_id="err-unmanaged-l2",
                status="warn",
                tier="access",
                target_ref="Access L2",
                title=f"{unmanaged_l2_hops} unmanaged L2 hop(s) detected",
                impact="Zone d'ombre potentielle (switch sauvage / Shadow IT)",
                recommended_action=(
                    "Inspect the access port on site and enable 802.1X or port security."
                ),
            )
        )

    score = _q2(max(0.0, 100.0 - penalties))
    return working, wrong, score


def finalize_snapshot(
    *,
    snapshot_id: str,
    profile_name: str,
    nodes: list[MappedNode],
    links: list[MappedLink],
    flows: list[ServiceFlow],
    protocols_parsed: list[DiscoveryProtocol],
    unmanaged_l2_hops: int = 0,
) -> NetworkMapSnapshot:
    working, wrong, score = _build_diagnostics(nodes, links, unmanaged_l2_hops)
    digest = _sha256_obj(
        {
            "snapshot_id": snapshot_id,
            "nodes": [n.model_dump(mode="json") for n in nodes],
            "links": [lk.model_dump(mode="json") for lk in links],
        }
    )
    return NetworkMapSnapshot(
        snapshot_id=snapshot_id,
        profile_name=profile_name,
        captured_at_utc=datetime.now(UTC).isoformat(),
        protocols_parsed=protocols_parsed,
        unmanaged_l2_hops=unmanaged_l2_hops,
        nodes=nodes,
        links=links,
        flows=flows,
        whats_working=working,
        whats_wrong=wrong,
        global_health_score=score,
        snapshot_sha256=digest,
    )


def build_preset_network_map(profile: PresetProfile = "telecom_operator") -> NetworkMapSnapshot:
    """Return a rich RFC 5737 synthetic E2E Access-Transport-Core operator or bank network."""
    sid, name, nodes, links, flows, protos = (
        preset_bank_data() if profile == "multi_branch_bank" else preset_telecom_data()
    )
    return finalize_snapshot(
        snapshot_id=sid,
        profile_name=name,
        nodes=nodes,
        links=links,
        flows=flows,
        protocols_parsed=protos,
    )


def discover_map_from_cli(
    raw_cli: str, *, profile_name: str = "Read-only discovery"
) -> NetworkMapSnapshot:
    """Build a complete E2E snapshot by parsing read-only LLDP/CDP/OSPF/BGP/STP/VRF outputs."""
    nodes, links, protos, unmanaged = parse_discovery_cli_bundle(raw_cli)
    if not nodes:
        raise ValueError("No LLDP, CDP, OSPF or BGP neighbour found in these CLI outputs.")
    return finalize_snapshot(
        snapshot_id="discovered-cli-j0",
        profile_name=profile_name,
        nodes=nodes,
        links=links,
        flows=[],
        protocols_parsed=protos,
        unmanaged_l2_hops=unmanaged,
    )


def diff_network_maps(before: NetworkMapSnapshot, after: NetworkMapSnapshot) -> MapDiffReport:
    """Compare two temporal network map snapshots (J-30 vs J0) chained with SHA-256."""
    b_nodes = {n.node_id: n for n in before.nodes}
    a_nodes = {n.node_id: n for n in after.nodes}
    b_links = {f"{lk.source}<->{lk.target}": lk for lk in before.links}
    a_links = {f"{lk.source}<->{lk.target}": lk for lk in after.links}

    rank = {"ok": 0, "warn": 1, "critical": 2}
    regressions: list[str] = []
    improvements: list[str] = []
    for nid, a_n in a_nodes.items():
        if nid in b_nodes:
            b_n = b_nodes[nid]
            if rank[a_n.health] > rank[b_n.health]:
                regressions.append(f"Node {a_n.label}: {b_n.health} → {a_n.health}")
            elif rank[a_n.health] < rank[b_n.health]:
                improvements.append(f"Node {a_n.label}: {b_n.health} → {a_n.health}")

    added_nodes = sorted(set(a_nodes) - set(b_nodes))
    removed_nodes = sorted(set(b_nodes) - set(a_nodes))
    added_links = sorted(set(a_links) - set(b_links))
    removed_links = sorted(set(b_links) - set(a_links))
    delta = (after.global_health_score - before.global_health_score).quantize(Decimal("0.01"))
    diff_sha = _sha256_obj(
        {
            "before": before.snapshot_sha256,
            "after": after.snapshot_sha256,
            "added_nodes": added_nodes,
            "removed_nodes": removed_nodes,
            "regressions": regressions,
        }
    )
    return MapDiffReport(
        before_snapshot_id=before.snapshot_id,
        after_snapshot_id=after.snapshot_id,
        before_sha256=before.snapshot_sha256,
        after_sha256=after.snapshot_sha256,
        diff_sha256=diff_sha,
        added_nodes=added_nodes,
        removed_nodes=removed_nodes,
        added_links=added_links,
        removed_links=removed_links,
        health_regressions=regressions,
        health_improvements=improvements,
        score_before=before.global_health_score,
        score_after=after.global_health_score,
        score_delta=delta,
    )


def export_snapshot_drawio_xml(snapshot: NetworkMapSnapshot) -> str:
    """Export the E2E Access-Transport-Core map as native Draw.io / Diagrams.net XML."""
    tier_y = {"edge": 40, "core": 170, "transport": 310, "access": 450}
    tier_fill = {"ok": "#d1fae5", "warn": "#fef3c7", "critical": "#ffe4e6"}
    tier_counts: dict[str, int] = {}
    cells: list[str] = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>']
    node_cell_id: dict[str, str] = {}

    for idx, n in enumerate(snapshot.nodes, start=2):
        col = tier_counts.get(n.tier, 0)
        tier_counts[n.tier] = col + 1
        cid = f"n{idx}"
        node_cell_id[n.node_id] = cid
        x = 60 + col * 220
        y = tier_y[n.tier]
        lbl = escape(f"{n.label}\n[{n.tier.upper()}] {n.mgmt_ip}")
        fill = tier_fill[n.health]
        geom = f'<mxGeometry x="{x}" y="{y}" width="170" height="58" as="geometry"/>'
        style = f"rounded=1;whiteSpace=wrap;fillColor={fill};"
        cells.append(
            f'<mxCell id="{cid}" value="{lbl}" style="{style}" vertex="1" parent="1">'
            f"{geom}</mxCell>"
        )

    for e_idx, lk in enumerate(snapshot.links, start=100):
        src_id = node_cell_id.get(lk.source)
        dst_id = node_cell_id.get(lk.target)
        if not src_id or not dst_id:
            continue
        stroke = (
            "#e11d48"
            if lk.health == "critical"
            else ("#d97706" if lk.health == "warn" else "#059669")
        )
        style = f"endArrow=none;strokeColor={stroke};strokeWidth=2;"
        cells.append(
            f'<mxCell id="e{e_idx}" value="{escape(lk.label)}" style="{style}" '
            f'edge="1" parent="1" source="{src_id}" target="{dst_id}">'
            '<mxGeometry relative="1" as="geometry"/></mxCell>'
        )

    body = "".join(cells)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<mxfile host="seralis"><diagram name="{escape(snapshot.profile_name)}">'
        f"<mxGraphModel><root>{body}</root></mxGraphModel></diagram></mxfile>"
    )
