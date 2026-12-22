"""Readable terminal summary of an audit, and the zero-setup `seralis demo` command."""

from __future__ import annotations

import argparse
from typing import Any

from seralis.core.resources import resource_path
from seralis.reporting import AuditRunReport
from seralis.services import audit_files_in_memory

_STATUS_LABELS = {
    "quantum_vulnerable": "BREAKS",
    "pqc_ready": "ok",
    "hybrid_transition": "ok (hybrid)",
}


def format_quantum_table(report: AuditRunReport) -> str:
    """One line per cryptographic algorithm found, grouped by device."""
    rows = [("DEVICE", "PROTOCOL", "ALGORITHM", "VS QUANTUM", "NIST CUT-OFF")]
    for result in report.results:
        for f in result.crypto_findings:
            # Critical means below the classical minimum: waiting for the NIST date is wrong.
            weak = f.severity == "critical"
            rows.append(
                (
                    f.asset_external_id,
                    f.protocol,
                    f.algorithm,
                    "TOO WEAK TODAY" if weak else _STATUS_LABELS.get(f.pqc_status, "unknown"),
                    "now" if weak else str(f.pqc_disallowed_after or "-"),
                )
            )
    if len(rows) == 1:
        return "No cryptographic algorithm found in these files."
    widths = [max(len(row[i]) for row in rows) for i in range(5)]
    return "\n".join(
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in rows
    )


def register_demo_subparser(sub: Any) -> None:
    sub.add_parser("demo", help="Audit five bundled sample routers. Needs no file and no setup.")


def cmd_demo(_args: argparse.Namespace) -> int:
    folder = resource_path("tests", "fixtures", "rfc5737")
    files = {p.name: p.read_bytes() for p in sorted(folder.iterdir()) if p.is_file()}
    report = audit_files_in_memory(files, target_path="bundled samples")
    s = report.summary
    print(format_quantum_table(report))
    print(
        f"\n{s.assets_count} routers, {s.pqc_vulnerable_count} algorithms a quantum computer "
        f"breaks, readiness {s.pqc_readiness_score}/100.\n"
        f"{s.audit_findings_count} configuration findings, "
        f"{s.findings_by_severity.get('critical', 0)} critical.\n\n"
        "Now try your own exports:  seralis audit ./configs --cbom-out cbom.json"
    )
    return 0


DEMO_HANDLERS = {"demo": cmd_demo}
