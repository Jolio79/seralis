"""CLI subcommands for E2E Network Discovery, Temporal Diff & Latency/MOS."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from seralis.discover import (
    NetworkMapSnapshot,
    PresetProfile,
    build_preset_network_map,
    compute_end_to_end_latency,
    diff_network_maps,
    discover_map_from_cli,
    export_snapshot_drawio_xml,
)


def register_discover_subparsers(sub: Any) -> None:
    """Register discover-map, discover-diff and path-latency subcommands."""
    p_map = sub.add_parser(
        "discover-map",
        help="Build an Access-Transport-Core E2E map from read-only LLDP/OSPF/BGP CLI or preset.",
    )
    p_map.add_argument(
        "--preset", choices=("telecom_operator", "multi_branch_bank"), default="telecom_operator"
    )
    p_map.add_argument("--cli-file", type=Path, default=None, help="Read-only show outputs file.")
    p_map.add_argument("--json-out", type=Path, default=None)
    p_map.add_argument("--drawio-out", type=Path, default=None, help="Export Draw.io XML diagram.")

    p_diff = sub.add_parser(
        "discover-diff",
        help="Compare two temporal network map snapshots (J-30 -> J0, SHA-256 chained).",
    )
    p_diff.add_argument("before", type=Path)
    p_diff.add_argument("after", type=Path)
    p_diff.add_argument("--json-out", type=Path, default=None)

    p_lat = sub.add_parser(
        "path-latency",
        help="Compute E2E RTT, jitter, ITU-T G.107 VoIP MOS & Mathis TCP cap between two nodes.",
    )
    p_lat.add_argument(
        "--preset", choices=("telecom_operator", "multi_branch_bank"), default="telecom_operator"
    )
    p_lat.add_argument("--source", required=True)
    p_lat.add_argument("--target", required=True)
    p_lat.add_argument("--json-out", type=Path, default=None)


def cmd_discover_map(args: argparse.Namespace) -> int:
    if args.cli_file is not None:
        raw = args.cli_file.read_text(encoding="utf-8")
        snap = discover_map_from_cli(raw, profile_name=args.cli_file.name)
    else:
        prof: PresetProfile = args.preset
        snap = build_preset_network_map(prof)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(snap.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if args.drawio_out is not None:
        args.drawio_out.parent.mkdir(parents=True, exist_ok=True)
        args.drawio_out.write_text(export_snapshot_drawio_xml(snap), encoding="utf-8")
    print(
        f"Seralis Discover Map | nodes={len(snap.nodes)} links={len(snap.links)} "
        f"score={snap.global_health_score}/100 issues={len(snap.whats_wrong)} "
        f"sha256={snap.snapshot_sha256[:16]}"
    )
    return 0


def cmd_discover_diff(args: argparse.Namespace) -> int:
    before = NetworkMapSnapshot.model_validate_json(args.before.read_text(encoding="utf-8"))
    after = NetworkMapSnapshot.model_validate_json(args.after.read_text(encoding="utf-8"))
    report = diff_network_maps(before, after)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis Discover Diff | score={report.score_before}->{report.score_after} "
        f"(delta={report.score_delta}) added_nodes={len(report.added_nodes)} "
        f"regressions={len(report.health_regressions)}"
    )
    return 0


def cmd_path_latency(args: argparse.Namespace) -> int:
    prof: PresetProfile = args.preset
    snap = build_preset_network_map(prof)
    report = compute_end_to_end_latency(snap, args.source, args.target)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis Path Latency | {report.source_node}->{report.target_node} "
        f"rtt={report.rtt_ms}ms jitter={report.cumulative_jitter_ms}ms "
        f"mos={report.voip_mos_score} tcp_max={report.mathis_tcp_max_mbps}Mbps"
    )
    return 0


DISCOVER_HANDLERS = {
    "discover-map": cmd_discover_map,
    "discover-diff": cmd_discover_diff,
    "path-latency": cmd_path_latency,
}
