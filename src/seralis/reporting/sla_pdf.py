"""Offline Typst PDF renderer & PAdES signer for SLA Proof & Multi-Layer Telemetry."""

from __future__ import annotations

import json
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import segno
import typst

from seralis.core.resources import resource_path
from seralis.domain import compute_sha256
from seralis.security import generate_local_signing_identity, sign_pdf_pades
from seralis.telemetry.models import TelemetryAnalysisReport

DEFAULT_SLA_TYPST_TEMPLATE = resource_path("templates", "typst", "sla_telemetry_report.typ")


def _build_sla_payload(
    report: TelemetryAnalysisReport,
    *,
    auditor_org: str,
    client_org: str,
) -> dict[str, Any]:
    sla = report.sla_verdict
    body: dict[str, Any] = {
        "auditor_org": auditor_org,
        "client_org": client_org,
        "generated_at_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "site_name": report.site_name,
        "window_hours": str(sla.observation_window_hours),
        "contract_sla_pct": str(sla.contract_sla_pct),
        "measured_avail_pct": str(sla.measured_availability_pct),
        "excess_downtime_min": str(sla.excess_downtime_minutes),
        "sla_compliant": sla.compliant,
        "sla_summary": sla.verdict_summary,
        "health_score": str(report.health_score),
        "incidents": [
            {
                "severity": i.severity,
                "root_layer": i.root_layer,
                "root_cause": i.root_cause,
                "effects": ", ".join(i.downstream_effects) or "No effect on the core",
                "action": i.recommended_action,
            }
            for i in report.correlated_incidents
        ],
        "drifts": [
            {
                "severity": d.severity,
                "device_id": d.device_id,
                "metric_name": d.metric_name,
                "days_left": (
                    str(d.estimated_days_to_failure)
                    if d.estimated_days_to_failure is not None
                    else "-"
                ),
                "summary": d.summary,
            }
            for d in report.predictive_drifts
        ],
    }
    body["report_data_sha256"] = compute_sha256(json.dumps(body, sort_keys=True))
    return body


def render_sla_telemetry_pdf(
    report: TelemetryAnalysisReport,
    output_pdf: Path,
    *,
    auditor_org: str = "Seralis Advisory",
    client_org: str = "Confidential Client",
    sign_key: Path | None = None,
    sign_cert: Path | None = None,
    template_path: Path | None = None,
) -> tuple[Path, str]:
    """Compile a TelemetryAnalysisReport to Typst PDF (optionally PAdES signed)."""
    tpl = template_path or DEFAULT_SLA_TYPST_TEMPLATE
    if not tpl.exists():
        raise FileNotFoundError(f"Typst SLA template not found: {tpl}")

    payload = _build_sla_payload(report, auditor_org=auditor_org, client_org=client_org)
    qr_payload = (
        f"seralis://verify-sla?data={payload['report_data_sha256']}"
        f"&site={report.site_name}&avail={report.sla_verdict.measured_availability_pct}"
    )

    with tempfile.TemporaryDirectory(prefix="seralis_sla_pdf_") as tmp_dir:
        stage = Path(tmp_dir)
        (stage / "sla_telemetry_report.typ").write_text(
            tpl.read_text(encoding="utf-8"), encoding="utf-8"
        )
        (stage / "sla_report_data.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
        qr = segno.make(qr_payload, error="m")
        qr.save(str(stage / "qr_integrity.svg"), kind="svg", scale=3, border=1)

        pdf_bytes = typst.compile(str(stage / "sla_telemetry_report.typ"), root=str(stage))
        if pdf_bytes is None:
            raise RuntimeError("Typst SLA PDF compilation returned empty output.")

        output_pdf.parent.mkdir(parents=True, exist_ok=True)
        if sign_key is not None and sign_cert is not None:
            unsigned_path = stage / "unsigned_sla.pdf"
            unsigned_path.write_bytes(pdf_bytes)
            sign_pdf_pades(unsigned_path, output_pdf, key_pem=sign_key, cert_pem=sign_cert)
        else:
            output_pdf.write_bytes(pdf_bytes)

    return output_pdf, str(payload["report_data_sha256"])


def render_signed_sla_pdf_bytes(
    report: TelemetryAnalysisReport,
    *,
    auditor_org: str = "Seralis Advisory",
    client_org: str = "Confidential Client",
) -> bytes:
    """Render an ephemeral PAdES-signed SLA PDF byte stream for instant API download."""
    with tempfile.TemporaryDirectory(prefix="seralis_sla_api_pdf_") as tmp_dir:
        base = Path(tmp_dir)
        ident = generate_local_signing_identity(
            base / "pki",
            common_name="Seralis SLA Proof Signer",
            organization=auditor_org,
        )
        out_pdf = base / "sla_signed.pdf"
        render_sla_telemetry_pdf(
            report,
            out_pdf,
            auditor_org=auditor_org,
            client_org=client_org,
            sign_key=Path(ident.key_pem_path),
            sign_cert=Path(ident.cert_pem_path),
        )
        return out_pdf.read_bytes()
