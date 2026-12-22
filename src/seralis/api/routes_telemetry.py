"""FastAPI routes for Anti-Lock-In Telemetry, DOM CLI parser & SLA PDF."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, Field

from seralis.agent import (
    CollectionPlanRequest,
    CollectionPlanValidation,
    validate_collection_plan,
)
from seralis.reporting import render_signed_sla_pdf_bytes
from seralis.telemetry import (
    OpticalTelemetry,
    TelemetryAnalysisReport,
    TelemetryAnalysisRequest,
    TelemetryProfileCatalog,
    analyze_telemetry,
    load_telemetry_profiles,
    parse_optical_dom_cli,
)

router = APIRouter(prefix="/api/v1/telemetry", tags=["telemetry"])


class OpticalCliParseRequest(BaseModel):
    """Raw read-only Cisco/Huawei optical DOM CLI output to normalize offline."""

    raw_output: str = Field(min_length=5, max_length=200_000)
    device_id: str = Field(default="CORE-OPTICAL-01", max_length=80)
    rx_sensitivity_dbm: float = -24.0


class SlaPdfRequest(BaseModel):
    """Telemetry batch + branding metadata for PAdES-signed SLA proof PDF generation."""

    batch: TelemetryAnalysisRequest
    auditor_org: str = "Seralis Advisory"
    client_org: str = "Confidential Client"


@router.get("/profiles", response_model=TelemetryProfileCatalog)
def telemetry_profiles_endpoint() -> TelemetryProfileCatalog:
    """Return dated anti-lock-in YAML profiles (gNMI, SNMPv3 MIBs, read-only CLI)."""
    return load_telemetry_profiles()


@router.post("/analyze", response_model=TelemetryAnalysisReport)
def telemetry_analyze_endpoint(payload: TelemetryAnalysisRequest) -> TelemetryAnalysisReport:
    """Run cross-layer Root-Cause correlation, RUL drift forecast & SLA audit (CLI == API)."""
    return analyze_telemetry(payload)


@router.post("/parse-cli", response_model=list[OpticalTelemetry])
def telemetry_parse_cli_endpoint(payload: OpticalCliParseRequest) -> list[OpticalTelemetry]:
    """Parse Cisco IOS-XE or Huawei VRP read-only optical transceiver DOM CLI output."""
    return parse_optical_dom_cli(
        payload.raw_output,
        device_id=payload.device_id,
        rx_sensitivity_dbm=payload.rx_sensitivity_dbm,
    )


@router.post("/sla-pdf")
def telemetry_sla_pdf_endpoint(payload: SlaPdfRequest) -> Response:
    """Compile and sign (PAdES ECDSA P-384) a SLA proof & predictive drift PDF report."""
    report = analyze_telemetry(payload.batch)
    pdf_bytes = render_signed_sla_pdf_bytes(
        report,
        auditor_org=payload.auditor_org,
        client_org=payload.client_org,
    )
    fname = f"seralis_sla_proof_{report.site_name}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post("/agent/validate-plan", response_model=CollectionPlanValidation)
def telemetry_validate_agent_plan(payload: CollectionPlanRequest) -> CollectionPlanValidation:
    """Validate a strictly read-only seralis-agent collection plan against SG-04."""
    try:
        return validate_collection_plan(payload)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
