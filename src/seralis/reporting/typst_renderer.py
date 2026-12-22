"""Offline deterministic Typst PDF report renderer with co-branding and SVG integrity QR code."""

from __future__ import annotations

import json
import tempfile
from decimal import Decimal
from pathlib import Path
from typing import Any

import segno
import typst

from seralis.core.resources import resource_path
from seralis.domain import Severity, compute_sha256
from seralis.reporting.executive import SEVERITY_ORDER, AuditRunReport

_HYGIENE_PENALTY: dict[Severity, Decimal] = {
    "critical": Decimal("20.00"),
    "high": Decimal("10.00"),
    "medium": Decimal("5.00"),
    "low": Decimal("2.00"),
    "info": Decimal("0.00"),
}


def _hygiene_score(report: AuditRunReport) -> Decimal:
    assets_count = max(report.summary.assets_count, 1)
    total = sum(
        (_HYGIENE_PENALTY[f.severity] for r in report.results for f in r.audit_findings),
        Decimal("0.00"),
    )
    score = Decimal("100.00") - (total / Decimal(assets_count)).quantize(Decimal("0.01"))
    return max(Decimal("0.00"), min(Decimal("100.00"), score)).quantize(Decimal("0.01"))


DEFAULT_TYPST_TEMPLATE = resource_path("templates", "typst", "audit_report.typ")


def _build_template_payload(
    report: AuditRunReport,
    *,
    auditor_org: str,
    client_org: str,
    chain_tip_hash: str,
) -> dict[str, Any]:
    s = report.summary
    hygiene = _hygiene_score(report)
    rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

    assets = [
        {
            "external_id": asset.external_id,
            "name": asset.name,
            "vendor": asset.vendor or "-",
            "os_version": asset.os_version or "-",
            "mgmt_ip": asset.mgmt_ip or "-",
        }
        for res in report.results
        for asset in res.assets
    ]
    all_findings = sorted(
        (f for res in report.results for f in res.audit_findings),
        key=lambda item: (rank[item.severity], item.rule_id),
    )
    findings = [
        {
            "severity": f.severity,
            "rule_id": f.rule_id,
            "asset_external_id": f.asset_external_id,
            "title": f.title,
            "remediation": f.remediation,
            "risk_tag": f.remediation_plan.risk if f.remediation_plan else "-",
        }
        for f in all_findings
    ]
    crypto = [
        {
            "asset_external_id": c.asset_external_id,
            "protocol": c.protocol,
            "algorithm": c.algorithm,
            "evidence_level": c.evidence_level,
            "disallowed_after": (
                c.pqc_disallowed_after.isoformat() if c.pqc_disallowed_after else "-"
            ),
            "remediation": c.remediation,
        }
        for res in report.results
        for c in res.crypto_findings
    ]

    core_body: dict[str, Any] = {
        "auditor_org": auditor_org,
        "client_org": client_org,
        "generated_at_utc": report.generated_at.isoformat(),
        "policy_ref": report.policy_ref,
        "target_path": report.target_path,
        "pqc_policy_reference": s.pqc_policy_reference,
        "pqc_policy_date": s.pqc_policy_published_date,
        "hygiene_score": str(hygiene),
        "pqc_readiness_score": str(s.pqc_readiness_score),
        "critical_count": s.findings_by_severity.get("critical", 0),
        "high_count": s.findings_by_severity.get("high", 0),
        "pqc_vulnerable_count": s.pqc_vulnerable_count,
        "pqc_critical_count": s.pqc_critical_count,
        "assets": assets,
        "findings": findings,
        "crypto_findings": crypto,
        "chain_tip_hash": chain_tip_hash,
    }
    report_data_sha256 = compute_sha256(json.dumps(core_body, sort_keys=True))
    core_body["report_data_sha256"] = report_data_sha256
    return core_body


def render_pdf_typst(
    report: AuditRunReport,
    output_pdf: Path,
    *,
    auditor_org: str = "Seralis Advisory",
    client_org: str = "Confidential Client",
    chain_tip_hash: str = "unsigned-local-run",
    template_path: Path | None = None,
) -> tuple[Path, str]:
    """Compile a co-branded AuditRunReport to PDF via Typst 100 % offline."""
    tpl = template_path or DEFAULT_TYPST_TEMPLATE
    if not tpl.exists():
        raise FileNotFoundError(f"Typst template not found: {tpl}")

    payload = _build_template_payload(
        report,
        auditor_org=auditor_org,
        client_org=client_org,
        chain_tip_hash=chain_tip_hash,
    )
    qr_payload = (
        f"seralis://verify?data={payload['report_data_sha256']}"
        f"&chain={chain_tip_hash}&policy={report.summary.pqc_policy_reference}"
    )

    with tempfile.TemporaryDirectory(prefix="seralis_typst_") as tmp_dir:
        stage = Path(tmp_dir)
        (stage / "audit_report.typ").write_text(tpl.read_text(encoding="utf-8"), encoding="utf-8")
        (stage / "report_data.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
        qr = segno.make(qr_payload, error="m")
        qr.save(str(stage / "qr_integrity.svg"), kind="svg", scale=3, border=1)

        output_pdf.parent.mkdir(parents=True, exist_ok=True)
        pdf_bytes = typst.compile(str(stage / "audit_report.typ"), root=str(stage))
        if pdf_bytes is None:
            raise RuntimeError("Typst compilation returned empty output.")
        output_pdf.write_bytes(pdf_bytes)

    return output_pdf, str(payload["report_data_sha256"])
