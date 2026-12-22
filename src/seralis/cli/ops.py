"""CLI subcommands for ops: ike-decode, x509-scan, collect-script, collect-pack/unpack."""

from __future__ import annotations

import argparse
import base64
from pathlib import Path
from typing import Any

from seralis.ai_surface import scan_ai_surface_path
from seralis.collector import (
    CollectorVendor,
    generate_readonly_collector_script,
    pack_airgap_bundle,
    unpack_airgap_bundle,
)
from seralis.core.errors import GuardViolationError
from seralis.domain import AdapterRegistry
from seralis.pqc.firmware_db import load_pqc_firmware_db, lookup_vendor_pqc_firmware
from seralis.pqc.ikeprobe import decode_ike_sa_init_packet
from seralis.pqc.policy import PqcProfile
from seralis.security.x509_registry import scan_x509_path
from seralis.services import SUPPORTED_SUFFIXES, audit_files_in_memory
from seralis.topology import analyze_netgraph, extract_logical_topology, simulate_node_failure


def register_ops_subparsers(sub: Any) -> None:
    """Register the ops CLI subcommands."""
    p_ike = sub.add_parser(
        "ike-decode", help="Decode an IKEv2 SA_INIT hex capture (RFC 7296/9370/8784 PQC check)."
    )
    p_ike.add_argument("hex_payload", help="Hex-encoded IKEv2 packet or path to a .hex file.")
    p_ike.add_argument("--pqc-profile", choices=("standard", "sensitive"), default="standard")
    p_ike.add_argument("--json-out", type=Path, default=None)

    p_x509 = sub.add_parser(
        "x509-scan", help="Scan PEM/DER X.509 certificates offline (expiry J-60/J-30/J-7 & PQC)."
    )
    p_x509.add_argument("target", type=Path, help="Certificate file or directory.")
    p_x509.add_argument("--pqc-profile", choices=("standard", "sensitive"), default="standard")
    p_x509.add_argument("--json-out", type=Path, default=None)

    p_cs = sub.add_parser(
        "collect-script", help="Generate strictly read-only field collector CLI commands."
    )
    p_cs.add_argument(
        "--vendor",
        choices=("cisco-ios", "huawei-vrp", "zte-zxros", "mikrotik-routeros", "juniper-junos"),
        required=True,
    )
    p_cs.add_argument("--roe", default="ROE-OFFLINE-DEFAULT")
    p_cs.add_argument("--json-out", type=Path, default=None)

    p_cp = sub.add_parser(
        "collect-pack", help="Pack collected configs into an AES-256-GCM Air-Gap USB bundle."
    )
    p_cp.add_argument("source_dir", type=Path)
    p_cp.add_argument("--out", type=Path, required=True)
    p_cp.add_argument("--key-b64", required=True, help="32-byte AES-256 master key (base64).")
    p_cp.add_argument("--roe", default="ROE-OFFLINE-DEFAULT")

    p_cu = sub.add_parser("collect-unpack", help="Decrypt and verify an Air-Gap USB bundle.")
    p_cu.add_argument("bundle", type=Path)
    p_cu.add_argument("--dest", type=Path, required=True)
    p_cu.add_argument("--key-b64", required=True, help="32-byte AES-256 master key (base64).")
    p_cu.add_argument("--roe", default="ROE-OFFLINE-DEFAULT")

    p_fw = sub.add_parser(
        "pqc-firmware", help="Query the dated PQC firmware readiness matrix (ML-KEM/RFC 8784)."
    )
    p_fw.add_argument("--vendor", default=None, help="Optional vendor/OS filter.")
    p_fw.add_argument("--json-out", type=Path, default=None)

    p_ai = sub.add_parser(
        "ai-surface-scan", help="Scan local configs/compose/mcp.json for Shadow AI & MCP risks."
    )
    p_ai.add_argument("target", type=Path, help="Config file or directory to scan offline.")
    p_ai.add_argument("--json-out", type=Path, default=None)

    p_vn = sub.add_parser(
        "vendors", help="List all registered network vendors (Python plugins + YAML profiles)."
    )
    p_vn.add_argument("--json-out", type=Path, default=None)

    p_ng = sub.add_parser(
        "netgraph-analyze",
        help="Run seralis-netgraph SPOF (Tarjan), attack paths (Dijkstra) & What-if N-1.",
    )
    p_ng.add_argument("target", type=Path, help="Config file or directory to analyze offline.")
    p_ng.add_argument("--fail-node", default=None, help="Optional node ID for What-if N-1 test.")
    p_ng.add_argument("--json-out", type=Path, default=None)


def cmd_ike_decode(args: argparse.Namespace) -> int:
    candidate = Path(args.hex_payload)
    hex_str = (
        candidate.read_text(encoding="utf-8").strip()
        if candidate.is_file()
        else str(args.hex_payload).strip()
    )
    raw = bytes.fromhex(hex_str.replace(" ", "").replace("\n", ""))
    profile: PqcProfile = args.pqc_profile
    res = decode_ike_sa_init_packet(raw, profile=profile)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis IKEv2 Decode | version={res.ike_version} verdict={res.pqc_verdict} "
        f"rfc9370={res.supports_rfc9370_hybrid} rfc8784_ppk={res.supports_rfc8784_ppk}"
    )
    return 0


def cmd_x509_scan(args: argparse.Namespace) -> int:
    profile: PqcProfile = args.pqc_profile
    report = scan_x509_path(args.target, profile=profile)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis X.509 Scan | certs={report.certificates_count} expired={report.expired_count} "
        f"j7={report.expiring_j7_count} j30={report.expiring_j30_count} "
        f"j60={report.expiring_j60_count} pqc_vuln={report.quantum_vulnerable_count}"
    )
    return 0


def cmd_collect_script(args: argparse.Namespace) -> int:
    vendor: CollectorVendor = args.vendor
    script = generate_readonly_collector_script(vendor, roe_reference=args.roe)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(script.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(f"Seralis Read-Only Collector | vendor={script.vendor} commands={len(script.commands)}")
    return 0


def cmd_collect_pack(args: argparse.Namespace) -> int:
    key = base64.b64decode(args.key_b64)
    manifest = pack_airgap_bundle(args.source_dir, args.out, master_key=key, roe_reference=args.roe)
    print(
        f"Seralis Air-Gap Pack OK | files={len(manifest.files)} "
        f"chain_tip={manifest.audit_chain_tip}"
    )
    return 0


def cmd_collect_unpack(args: argparse.Namespace) -> int:
    key = base64.b64decode(args.key_b64)
    try:
        manifest = unpack_airgap_bundle(
            args.bundle, args.dest, master_key=key, roe_reference=args.roe
        )
    except GuardViolationError as exc:
        print(f"error: {exc}")
        return 3
    print(f"Seralis Air-Gap Unpack OK | files={len(manifest.files)} dest={args.dest}")
    return 0


def cmd_pqc_firmware(args: argparse.Namespace) -> int:
    db = load_pqc_firmware_db()
    entries = lookup_vendor_pqc_firmware(args.vendor) if args.vendor else db.entries
    payload = {
        "reference": db.reference,
        "verified_date": db.verified_date,
        "entries": [e.model_dump(mode="json") for e in entries],
    }
    if args.json_out is not None:
        import json

        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Seralis PQC Firmware DB | verified={db.verified_date} matched_entries={len(entries)}")
    return 0


def cmd_ai_surface_scan(args: argparse.Namespace) -> int:
    report = scan_ai_surface_path(args.target)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis AI Surface Scan | files={report.files_scanned} "
        f"findings={report.findings_count} critical={report.critical_count} "
        f"high={report.high_count}"
    )
    return 0


def cmd_vendors(args: argparse.Namespace) -> int:
    reg = AdapterRegistry()
    reg.discover_entrypoints()
    adapters = [
        {
            "name": m.name,
            "vendor": m.vendor,
            "supported_os": list(m.supported_os),
            "declarative": "declarative_yaml" in m.capabilities,
        }
        for m in reg.list_adapters()
        if m.name != "reference-manifest"
    ]
    if args.json_out is not None:
        import json

        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(adapters, indent=2) + "\n", encoding="utf-8")
    print(f"Seralis Registered Vendors | count={len(adapters)}")
    return 0


def cmd_netgraph_analyze(args: argparse.Namespace) -> int:
    target: Path = args.target
    if target.is_file():
        files = {target.name: target.read_bytes()}
    elif target.is_dir():
        files = {
            p.name: p.read_bytes()
            for p in sorted(target.rglob("*"))
            if p.is_file() and p.suffix.lower() in SUPPORTED_SUFFIXES
        }
    else:
        raise FileNotFoundError(f"Target path does not exist: {target}")

    report = audit_files_in_memory(files, target_path=str(target))
    topo = extract_logical_topology(report)
    analysis = analyze_netgraph(topo)
    what_if = (
        simulate_node_failure(topo, args.fail_node)
        if args.fail_node is not None
        else analysis.default_what_if
    )
    if args.json_out is not None:
        import json

        payload = {
            "analysis": analysis.model_dump(mode="json"),
            "what_if": what_if.model_dump(mode="json") if what_if is not None else None,
        }
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis NetGraph | nodes={analysis.nodes_count} edges={analysis.edges_count} "
        f"spofs={analysis.spof_count} paths={len(analysis.attack_paths)} "
        f"resilience={analysis.resilience_score}"
    )
    return 0
