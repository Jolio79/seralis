"""CLI subcommands for telemetry-profiles, telemetry-analyze, sla-pdf."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from seralis.agent import AgentTransport, CollectionPlanRequest, collect_readonly_snapshot
from seralis.core.errors import GuardViolationError
from seralis.reporting import render_sla_telemetry_pdf
from seralis.security import AuditChain
from seralis.telemetry import (
    TelemetryAnalysisRequest,
    analyze_telemetry,
    load_telemetry_profiles,
)


def register_telemetry_subparsers(sub: Any) -> None:
    """Register unified anti-lock-in telemetry & SLA proof CLI subcommands."""
    p_prof = sub.add_parser(
        "telemetry-profiles",
        help="List anti-lock-in YAML telemetry profiles (gNMI, SNMPv3 MIBs, read-only CLI).",
    )
    p_prof.add_argument("--json-out", type=Path, default=None)

    p_ana = sub.add_parser(
        "telemetry-analyze",
        help="Analyze 4-layer telemetry (Optical DOM, FH, VSAT, Core): Root-Cause, RUL & SLA.",
    )
    p_ana.add_argument("batch_json", type=Path, help="TelemetryAnalysisRequest JSON file.")
    p_ana.add_argument("--json-out", type=Path, default=None)
    p_ana.add_argument("--prom-out", type=Path, default=None, help="OpenMetrics .prom output.")

    p_sla = sub.add_parser(
        "sla-pdf",
        help="Render a PAdES-signable Typst PDF SLA proof & predictive drift report.",
    )
    p_sla.add_argument("batch_json", type=Path, help="TelemetryAnalysisRequest JSON file.")
    p_sla.add_argument("--pdf-out", type=Path, required=True)
    p_sla.add_argument("--auditor-org", default="Seralis Advisory")
    p_sla.add_argument("--client-org", default="Confidential Client")
    p_sla.add_argument("--sign-key", type=Path, default=None)
    p_sla.add_argument("--sign-cert", type=Path, default=None)

    p_ag = sub.add_parser(
        "agent-collect",
        help="Run strictly read-only seralis-agent telemetry collection (SG-04 RoE enforced).",
    )
    p_ag.add_argument("--target", required=True, help="Target host IP/hostname.")
    p_ag.add_argument("--allow-host", action="append", default=[], help="Explicit allowlist host.")
    p_ag.add_argument("--profile", default="cisco_ios_xe_optical_core")
    p_ag.add_argument("--roe", default="", help="Mandatory Rules of Engagement reference.")
    p_ag.add_argument("--transport", choices=("dry-run", "snmp-udp"), default="dry-run")
    p_ag.add_argument("--snmp-port", type=int, default=161)
    p_ag.add_argument("--snmp-community", default="seralis-ro")
    p_ag.add_argument("--cmd", action="append", default=[], help="Optional read-only CLI command.")
    p_ag.add_argument("--json-out", type=Path, default=None)
    p_ag.add_argument("--chain-out", type=Path, default=None)


def cmd_telemetry_profiles(args: argparse.Namespace) -> int:
    catalog = load_telemetry_profiles()
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(catalog.model_dump_json(indent=2) + "\n", encoding="utf-8")
    print(
        f"Seralis Telemetry Profiles | verified={catalog.verified_date} "
        f"profiles={len(catalog.profiles)}"
    )
    return 0


def cmd_telemetry_analyze(args: argparse.Namespace) -> int:
    req = TelemetryAnalysisRequest.model_validate_json(args.batch_json.read_text(encoding="utf-8"))
    report = analyze_telemetry(req)
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if args.prom_out is not None:
        args.prom_out.parent.mkdir(parents=True, exist_ok=True)
        args.prom_out.write_text(report.openmetrics_text, encoding="utf-8")
    print(
        f"Seralis Telemetry | site={report.site_name} health={report.health_score} "
        f"incidents={len(report.correlated_incidents)} drifts={len(report.predictive_drifts)} "
        f"sla_ok={report.sla_verdict.compliant}"
    )
    return 0


def cmd_sla_pdf(args: argparse.Namespace) -> int:
    req = TelemetryAnalysisRequest.model_validate_json(args.batch_json.read_text(encoding="utf-8"))
    report = analyze_telemetry(req)
    pdf_path, sha = render_sla_telemetry_pdf(
        report,
        args.pdf_out,
        auditor_org=args.auditor_org,
        client_org=args.client_org,
        sign_key=args.sign_key,
        sign_cert=args.sign_cert,
    )
    signed = bool(args.sign_key and args.sign_cert)
    print(f"Seralis SLA PDF OK | out={pdf_path} pades={signed} sha256={sha[:16]}")
    return 0


def cmd_agent_collect(args: argparse.Namespace) -> int:
    transport: AgentTransport = args.transport
    chain = AuditChain()
    try:
        res = collect_readonly_snapshot(
            CollectionPlanRequest(
                roe_reference=args.roe,
                target_host=args.target,
                allowed_hosts=list(args.allow_host),
                profile_id=args.profile,
                commands=list(args.cmd),
                transport=transport,
                snmp_port=args.snmp_port,
                snmp_community=args.snmp_community,
            ),
            chain=chain,
        )
    except GuardViolationError as exc:
        print(f"error: [{exc.guard_id}] {exc.reason}")
        return 3
    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(res.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if args.chain_out is not None:
        chain.save(args.chain_out)
    print(
        f"Seralis Agent OK | host={res.target_host} transport={res.transport} "
        f"obs={len(res.observations)} tip={res.audit_chain_tip[:18]}"
    )
    return 0


TELEMETRY_HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    "telemetry-profiles": cmd_telemetry_profiles,
    "telemetry-analyze": cmd_telemetry_analyze,
    "sla-pdf": cmd_sla_pdf,
    "agent-collect": cmd_agent_collect,
}
