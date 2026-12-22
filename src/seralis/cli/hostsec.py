"""CLI subcommands for seralis-hostsec (Windows 11 / Linux)."""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from pathlib import Path

from seralis.hostsec import (
    HostSnapshot,
    audit_host_snapshot,
    build_hostsec_sarif,
    build_synthetic_linux_snapshot,
    build_synthetic_windows11_snapshot,
    collect_local_snapshot,
    diff_host_snapshots,
    generate_remediation_bundle,
)


def register_hostsec_subparsers(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_ha = sub.add_parser(
        "host-audit",
        help="Read-only local Windows 11 / Linux CIS + PQC OS security audit (no admin needed).",
    )
    p_ha.add_argument(
        "--live",
        action="store_true",
        help="Collect a live 100 %% read-only snapshot from the current machine.",
    )
    p_ha.add_argument("--snapshot", type=Path, default=None, help="Offline HostSnapshot JSON file.")
    p_ha.add_argument(
        "--preset",
        choices=("windows11_dev", "windows11_hardened", "linux_edge"),
        default="windows11_dev",
        help="Synthetic RFC 5737 preset when neither --live nor --snapshot is given.",
    )
    p_ha.add_argument("--snapshot-out", type=Path, default=None, help="Save collected snapshot.")
    p_ha.add_argument("--json-out", type=Path, default=None, help="Save JSON audit report.")
    p_ha.add_argument("--sarif-out", type=Path, default=None, help="Save SARIF 2.1.0 report.")
    p_ha.add_argument(
        "--remediation-out",
        type=Path,
        default=None,
        help="Save reversible Dry-Run + Backup + Rollback script (.ps1/.sh).",
    )

    p_hd = sub.add_parser(
        "host-diff",
        help="Compare two HostSnapshot JSON files (J-N -> J0) to detect drift & new exposed ports.",
    )
    p_hd.add_argument("baseline", type=Path, help="Baseline HostSnapshot JSON path.")
    p_hd.add_argument("current", type=Path, help="Current HostSnapshot JSON path.")
    p_hd.add_argument("--json-out", type=Path, default=None, help="Save drift report JSON.")


def cmd_host_audit(args: argparse.Namespace) -> int:
    if args.snapshot is not None:
        snap = HostSnapshot.model_validate_json(args.snapshot.read_text(encoding="utf-8"))
    elif args.live:
        snap = collect_local_snapshot()
    elif args.preset == "windows11_hardened":
        snap = build_synthetic_windows11_snapshot(hardened=True)
    elif args.preset == "linux_edge":
        snap = build_synthetic_linux_snapshot()
    else:
        snap = build_synthetic_windows11_snapshot(hardened=False)

    report = audit_host_snapshot(snap)
    remediation = generate_remediation_bundle(report)

    if args.snapshot_out is not None:
        args.snapshot_out.parent.mkdir(parents=True, exist_ok=True)
        args.snapshot_out.write_text(snap.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "report": report.model_dump(mode="json"),
            "remediation": remediation.model_dump(mode="json"),
        }
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if args.sarif_out is not None:
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(
            json.dumps(build_hostsec_sarif(report), indent=2) + "\n", encoding="utf-8"
        )
    if args.remediation_out is not None:
        args.remediation_out.parent.mkdir(parents=True, exist_ok=True)
        args.remediation_out.write_text(remediation.script_content, encoding="utf-8")

    print(
        f"Seralis HostSec | host={report.hostname_masked} os={report.os_family} "
        f"hardening_index={report.hardening_index}/100 fail={report.failed_count} "
        f"warn={report.warn_count} skip_admin={report.skipped_admin_count} "
        f"exposed_ports={report.exposed_network_ports_count} "
        f"loopback_ports={report.loopback_ports_count}"
    )
    return 0


def cmd_host_diff(args: argparse.Namespace) -> int:
    base = HostSnapshot.model_validate_json(args.baseline.read_text(encoding="utf-8"))
    curr = HostSnapshot.model_validate_json(args.current.read_text(encoding="utf-8"))
    drift = diff_host_snapshots(base, curr)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(drift.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis HostSec Drift | severity={drift.drift_severity} "
        f"delta={drift.score_delta} new_exposed_ports={len(drift.new_exposed_ports)} "
        f"new_failed_rules={len(drift.new_failed_rules)}"
    )
    return 0


HOSTSEC_HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    "host-audit": cmd_host_audit,
    "host-diff": cmd_host_diff,
}
