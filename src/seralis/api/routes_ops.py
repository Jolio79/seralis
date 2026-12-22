"""FastAPI routes for ops: IKEv2 PQC decode, X.509 scan & read-only collector scripts."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from seralis.ai_surface import AiSurfaceFinding, scan_ai_surface_text
from seralis.collector import (
    CollectorVendor,
    ReadOnlyCollectorScript,
    generate_readonly_collector_script,
)
from seralis.domain import AdapterRegistry
from seralis.pqc.firmware_db import (
    PqcFirmwareDatabase,
    load_pqc_firmware_db,
    lookup_vendor_pqc_firmware,
)
from seralis.pqc.ikeprobe import IkeDecodedResult, decode_ike_sa_init_packet
from seralis.pqc.policy import PqcProfile
from seralis.security.x509_registry import X509CertificateRecord, inspect_x509_bytes

router = APIRouter(prefix="/api/v1/ops", tags=["ops"])


class IkeDecodeRequest(BaseModel):
    """Offline hex-encoded IKEv2 SA_INIT packet decode request."""

    hex_payload: str = Field(min_length=56, max_length=32_768)
    profile: PqcProfile = "standard"


class X509InspectRequest(BaseModel):
    """Offline PEM X.509 certificate inspection request."""

    pem_content: str = Field(min_length=40, max_length=65_536)
    source_name: str = Field(default="uploaded.pem", max_length=120)
    profile: PqcProfile = "standard"


class CollectorScriptRequest(BaseModel):
    """Read-only field collector script request."""

    vendor: CollectorVendor
    roe_reference: str = Field(default="ROE-OFFLINE-DEFAULT", min_length=1, max_length=120)


class AiSurfaceScanRequest(BaseModel):
    """Offline AI Surface / Shadow MCP config scan request."""

    content: str = Field(min_length=1, max_length=200_000)
    source_file: str = Field(default="inline-config", max_length=120)


class VendorInfoItem(BaseModel):
    """Summary of one registered network vendor parser (Python plugin or YAML declarative)."""

    name: str
    vendor: str
    supported_os: list[str]
    declarative: bool


@router.post("/ike-decode", response_model=IkeDecodedResult)
def ike_decode_endpoint(payload: IkeDecodeRequest) -> IkeDecodedResult:
    """Decode an IKEv2 SA_INIT hex packet offline (RFC 7296 / RFC 9370 / RFC 8784)."""
    try:
        raw = bytes.fromhex(payload.hex_payload.replace(" ", "").replace("\n", ""))
        return decode_ike_sa_init_packet(raw, profile=payload.profile)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/x509-inspect", response_model=X509CertificateRecord)
def x509_inspect_endpoint(payload: X509InspectRequest) -> X509CertificateRecord:
    """Inspect a PEM X.509 certificate offline for expiry alerts (J-60/J-30/J-7) & PQC status."""
    try:
        return inspect_x509_bytes(
            payload.pem_content.encode("utf-8"),
            source_name=payload.source_name,
            profile=payload.profile,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid X.509 certificate: {exc}") from exc


@router.post("/collector/script", response_model=ReadOnlyCollectorScript)
def collector_script_endpoint(payload: CollectorScriptRequest) -> ReadOnlyCollectorScript:
    """Generate a strictly read-only field collector command list for a supported vendor."""
    return generate_readonly_collector_script(payload.vendor, roe_reference=payload.roe_reference)


@router.get("/pqc-firmware", response_model=PqcFirmwareDatabase)
def pqc_firmware_endpoint(vendor: str | None = None) -> PqcFirmwareDatabase:
    """Return the dated PQC firmware readiness matrix (optionally filtered by vendor)."""
    db = load_pqc_firmware_db()
    if not vendor:
        return db
    return db.model_copy(update={"entries": lookup_vendor_pqc_firmware(vendor)})


@router.post("/ai-surface-scan", response_model=list[AiSurfaceFinding])
def ai_surface_scan_endpoint(payload: AiSurfaceScanRequest) -> list[AiSurfaceFinding]:
    """Scan a config/compose/mcp.json snippet offline for Shadow AI & MCP exposures."""
    return scan_ai_surface_text(payload.content, source_file=payload.source_file)


@router.get("/vendors", response_model=list[VendorInfoItem])
def list_vendors_endpoint() -> list[VendorInfoItem]:
    """List all registered network vendor parsers (Python plugins + declarative YAML profiles)."""
    reg = AdapterRegistry()
    reg.discover_entrypoints()
    return [
        VendorInfoItem(
            name=m.name,
            vendor=m.vendor,
            supported_os=list(m.supported_os),
            declarative="declarative_yaml" in m.capabilities,
        )
        for m in reg.list_adapters()
        if m.name != "reference-manifest"
    ]
