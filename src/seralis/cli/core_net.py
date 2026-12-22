"""Operator core CLI subcommands: mpls-audit, ptp-budget, core-sizing, ipam-audit, pca-sim."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path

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
from seralis.core_net.core_sizing import CoreGeneration
from seralis.core_net.ipam_pca import DisasterScenario
from seralis.core_net.mpls_srv6 import TransportMode
from seralis.core_net.sync_ptp import PrtcClass, TbcClass


def register_core_net_subparsers(
    sub: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    """Register the operator core CLI subcommands."""
    p_mpls = sub.add_parser("mpls-audit", help="Audit MPLS/SRv6 VRF RT leaks, SIDs & MTU.")
    p_mpls.add_argument("--mode", choices=("MPLS_LDP", "SR_MPLS", "SRV6"), default="SR_MPLS")
    p_mpls.add_argument("--mtu", type=int, default=1526)
    p_mpls.add_argument("--json-out", type=Path, default=None)

    p_ptp = sub.add_parser("ptp-budget", help="ITU-T G.8271.1 SyncE / PTP 1588v2 5G TDD budget.")
    p_ptp.add_argument("--prtc", choices=("PRTC_A", "PRTC_B", "E_PRTC"), default="PRTC_B")
    p_ptp.add_argument("--tbc", choices=("CLASS_A", "CLASS_B", "CLASS_C"), default="CLASS_B")
    p_ptp.add_argument("--hops", type=int, default=10)
    p_ptp.add_argument("--json-out", type=Path, default=None)

    p_core = sub.add_parser("core-sizing", help="5GC/EPC/BNG & CGNAT (Stateful vs RFC 7422).")
    p_core.add_argument(
        "--type", choices=("4G_EPC", "5G_SA_5GC", "FIXED_BNG_FTTH"), default="5G_SA_5GC"
    )
    p_core.add_argument("--subs", type=int, default=120_000)
    p_core.add_argument("--ratio", type=int, choices=(16, 32, 64, 128), default=32)
    p_core.add_argument("--json-out", type=Path, default=None)

    p_ipam = sub.add_parser("ipam-audit", help="Audit CIDR overlaps, >85 pct saturation & IPv6.")
    p_ipam.add_argument("--json-out", type=Path, default=None)

    p_pca = sub.add_parser("pca-sim", help="Simulate PCA/PRA RTO/RPO vs COBAC/DORA/ISO 22301.")
    p_pca.add_argument(
        "--scenario",
        choices=(
            "PRIMARY_DC_OUTAGE",
            "SUBSEA_CABLE_CUT",
            "CORE_UPF_BNG_FAILURE",
            "RANSOMWARE_CORE_LOCK",
        ),
        default="PRIMARY_DC_OUTAGE",
    )
    p_pca.add_argument("--json-out", type=Path, default=None)


def _cmd_mpls_audit(args: argparse.Namespace) -> int:
    mode: TransportMode = args.mode
    res = audit_mpls_srv6_transport(
        MplsAuditRequest(transport_mode=mode, interface_mtu_bytes=args.mtu)
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis MPLS {mode} | score={res.score} rt_leaks={res.rt_leak_count} "
        f"mtu_ok={res.mtu_compliant} verdict={res.verdict}"
    )
    return 0


def _cmd_ptp_budget(args: argparse.Namespace) -> int:
    prtc: PrtcClass = args.prtc
    tbc: TbcClass = args.tbc
    res = compute_ptp_sync_budget(
        PtpBudgetRequest(prtc_class=prtc, tbc_class=tbc, tbc_hops=args.hops)
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis PTP G.8271.1 | te={res.total_max_te_ns}ns margin={res.remaining_margin_ns}ns "
        f"holdover={res.holdover_autonomy_hours}h verdict={res.verdict}"
    )
    return 0


def _cmd_core_sizing(args: argparse.Namespace) -> int:
    ctype: CoreGeneration = args.type
    res = compute_core_and_cgnat_sizing(
        CoreSizingRequest(
            core_type=ctype,
            active_subscribers=args.subs,
            cgnat_sharing_ratio=args.ratio,
        )
    )
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis Core {ctype} | upf={res.upf_or_bng_throughput_gbps}Gbps "
        f"cgnat={res.cgnat_slash24_blocks_needed}x/24 "
        f"save=${res.annual_siem_storage_savings_usd}/yr"
    )
    return 0


def _cmd_ipam_audit(args: argparse.Namespace) -> int:
    res = audit_ipam_plan(IpamAuditRequest())
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis IPAM | prefixes={res.total_prefixes} overlaps={len(res.overlap_conflicts)} "
        f"saturated={len(res.saturated_subnets)} verdict={res.verdict}"
    )
    return 0


def _cmd_pca_sim(args: argparse.Namespace) -> int:
    scen: DisasterScenario = args.scenario
    res = simulate_pca_pra(PcaSimRequest(scenario=scen))
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis PCA/PRA {scen} | rto={res.simulated_rto_minutes}m "
        f"rpo={res.simulated_rpo_minutes}m loss=${res.estimated_outage_financial_loss_usd} "
        f"verdict={res.verdict}"
    )
    return 0


CORE_NET_HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    "mpls-audit": _cmd_mpls_audit,
    "ptp-budget": _cmd_ptp_budget,
    "core-sizing": _cmd_core_sizing,
    "ipam-audit": _cmd_ipam_audit,
    "pca-sim": _cmd_pca_sim,
}
