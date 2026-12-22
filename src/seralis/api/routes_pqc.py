"""Public read-only PQC Express Tester & 1-Click RFC 5737 Demo endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, Field

from seralis.core.resources import resource_path
from seralis.diff import AuditDiffReport, compare_reports
from seralis.domain import CryptoFinding
from seralis.exports import build_cyclonedx_cbom, build_sarif_report
from seralis.pqc import PqcProfile, PqcScoreSummary, compute_pqc_score, quick_check_snippet
from seralis.reporting import AuditRunReport
from seralis.services import audit_files_in_memory
from seralis.topology import (
    NetGraphAnalysisResult,
    TopologyGraph,
    analyze_netgraph,
    extract_logical_topology,
)

router = APIRouter(prefix="/api/v1", tags=["pqc-and-demo"])

_FIXTURES_ROOT = resource_path("tests", "fixtures")


class PqcQuickCheckRequest(BaseModel):
    snippet: str = Field(min_length=2, max_length=16_000)
    profile: PqcProfile = "standard"


class PqcQuickCheckResponse(BaseModel):
    summary: PqcScoreSummary
    findings: list[CryptoFinding]


class DemoSnapshotResponse(BaseModel):
    before: AuditRunReport
    after: AuditRunReport
    diff: AuditDiffReport
    cbom: dict[str, Any]
    sarif: dict[str, Any]
    topology: TopologyGraph
    netgraph: NetGraphAnalysisResult
    before_configs: dict[str, str]
    after_configs: dict[str, str]


@router.post("/pqc/quick-check", response_model=PqcQuickCheckResponse)
def pqc_quick_check(payload: PqcQuickCheckRequest) -> PqcQuickCheckResponse:
    """Zero-login NIST IR 8547 PQC Express Tester on a pasted SSH/TLS/IKE snippet."""
    findings = quick_check_snippet(payload.snippet, profile=payload.profile)
    summary = compute_pqc_score(findings, profile=payload.profile)
    return PqcQuickCheckResponse(summary=summary, findings=findings)


@router.get("/demo/rfc5737", response_model=DemoSnapshotResponse)
def demo_rfc5737() -> DemoSnapshotResponse:
    """Zero-login 1-click synthetic RFC 5737 4-vendor demo snapshot (SG-02 compliant)."""
    before_dir = _FIXTURES_ROOT / "rfc5737"
    after_dir = _FIXTURES_ROOT / "rfc5737_hardened"
    before_files = {p.name: p.read_bytes() for p in sorted(before_dir.glob("*")) if p.is_file()}
    after_files = {p.name: p.read_bytes() for p in sorted(after_dir.glob("*")) if p.is_file()}

    before = audit_files_in_memory(
        before_files,
        actor_identity="demo-rfc5737",
        policy_ref="DEMO-RFC5737-BEFORE",
        target_path="demo/rfc5737",
    )
    after = audit_files_in_memory(
        after_files,
        actor_identity="demo-rfc5737",
        policy_ref="DEMO-RFC5737-AFTER",
        target_path="demo/rfc5737_hardened",
    )
    topo = extract_logical_topology(before)
    return DemoSnapshotResponse(
        before=before,
        after=after,
        diff=compare_reports(before, after),
        cbom=build_cyclonedx_cbom(before),
        sarif=build_sarif_report(before),
        topology=topo,
        netgraph=analyze_netgraph(topo),
        before_configs={k: v.decode("utf-8") for k, v in before_files.items()},
        after_configs={k: v.decode("utf-8") for k, v in after_files.items()},
    )
