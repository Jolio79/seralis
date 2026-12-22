"""FastAPI routes for seralis-hostsec (CIS + PQC OS)."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter
from pydantic import BaseModel

from seralis.hostsec import (
    HostAuditReport,
    HostDriftReport,
    HostSnapshot,
    RemediationBundle,
    audit_host_snapshot,
    build_hostsec_sarif,
    build_synthetic_linux_snapshot,
    build_synthetic_windows11_snapshot,
    diff_host_snapshots,
    generate_remediation_bundle,
)

router = APIRouter(prefix="/api/v1", tags=["hostsec"])


class HostAuditRequest(BaseModel):
    preset: Literal["windows11_dev", "windows11_hardened", "linux_edge"] = "windows11_dev"
    snapshot: HostSnapshot | None = None


class HostAuditResponse(BaseModel):
    report: HostAuditReport
    remediation: RemediationBundle
    sarif: dict[str, Any]


class HostDiffRequest(BaseModel):
    baseline: HostSnapshot
    current: HostSnapshot


@router.post("/hostsec/audit-snapshot", response_model=HostAuditResponse)
async def api_hostsec_audit(req: HostAuditRequest) -> HostAuditResponse:
    if req.snapshot is not None:
        snap = req.snapshot
    elif req.preset == "windows11_hardened":
        snap = build_synthetic_windows11_snapshot(hardened=True)
    elif req.preset == "linux_edge":
        snap = build_synthetic_linux_snapshot()
    else:
        snap = build_synthetic_windows11_snapshot(hardened=False)

    report = audit_host_snapshot(snap)
    return HostAuditResponse(
        report=report,
        remediation=generate_remediation_bundle(report),
        sarif=build_hostsec_sarif(report),
    )


@router.post("/hostsec/diff-snapshots", response_model=HostDriftReport)
async def api_hostsec_diff(req: HostDiffRequest) -> HostDriftReport:
    return diff_host_snapshots(req.baseline, req.current)
