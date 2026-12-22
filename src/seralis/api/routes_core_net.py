"""Operator core FastAPI routes: MPLS/SRv6, PTP 1588v2, 5GC/EPC/CGNAT, IPAM & PCA/PRA."""

from __future__ import annotations

from fastapi import APIRouter

from seralis.core_net import (
    CoreSizingRequest,
    CoreSizingResult,
    IpamAuditRequest,
    IpamAuditResult,
    MplsAuditRequest,
    MplsAuditResult,
    PcaSimRequest,
    PcaSimResult,
    PtpBudgetRequest,
    PtpBudgetResult,
    audit_ipam_plan,
    audit_mpls_srv6_transport,
    compute_core_and_cgnat_sizing,
    compute_ptp_sync_budget,
    simulate_pca_pra,
)

router = APIRouter(prefix="/api/v1/core-net", tags=["operator-core-and-pca"])


@router.post("/mpls-audit", response_model=MplsAuditResult)
def mpls_audit_endpoint(payload: MplsAuditRequest) -> MplsAuditResult:
    """Audit MPLS/SR-MPLS/SRv6 VRF RT isolation, SID collisions, MTU & TI-LFA FRR."""
    return audit_mpls_srv6_transport(payload)


@router.post("/ptp-budget", response_model=PtpBudgetResult)
def ptp_budget_endpoint(payload: PtpBudgetRequest) -> PtpBudgetResult:
    """Compute ITU-T G.8271.1 SyncE / PTP IEEE 1588v2 5G TDD timing budget."""
    return compute_ptp_sync_budget(payload)


@router.post("/core-sizing", response_model=CoreSizingResult)
def core_sizing_endpoint(payload: CoreSizingRequest) -> CoreSizingResult:
    """Size 4G EPC / 5G 5GC / BNG & CGNAT (Stateful vs RFC 7422 deterministic logs)."""
    return compute_core_and_cgnat_sizing(payload)


@router.post("/ipam-audit", response_model=IpamAuditResult)
def ipam_audit_endpoint(payload: IpamAuditRequest) -> IpamAuditResult:
    """Detect IPAM CIDR overlaps, >85% saturation & IPv6 dual-stack readiness."""
    return audit_ipam_plan(payload)


@router.post("/pca-sim", response_model=PcaSimResult)
def pca_sim_endpoint(payload: PcaSimRequest) -> PcaSimResult:
    """Simulate PCA/PRA RTO/RPO & financial outage impact vs COBAC/DORA/ISO 22301."""
    return simulate_pca_pra(payload)
