"""Audit, CBOM, SARIF, signed PDF, Diff & Purge routes (CLI == API, SG-06, SG-09)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel

from seralis.api.auth import TokenPayload, get_current_user, require_roles
from seralis.api.state import AuditStore, StoredAuditRun
from seralis.diff import AuditDiffReport, compare_reports
from seralis.exports import build_cyclonedx_cbom, build_sarif_report
from seralis.pqc import PqcProfile
from seralis.security import PurgeCertificate
from seralis.services import audit_files_in_memory, extract_safe_zip
from seralis.topology import (
    NetGraphAnalysisResult,
    TopologyGraph,
    WhatIfFailureResult,
    analyze_netgraph,
    extract_logical_topology,
    simulate_node_failure,
)

router = APIRouter(prefix="/api/v1", tags=["audits"])


class DiffRequest(BaseModel):
    before_run_id: str
    after_run_id: str


class WhatIfRequest(BaseModel):
    failed_node_id: str


class AuditChainStatus(BaseModel):
    intact: bool
    message: str
    entries_count: int
    tip_hash: str | None


def _get_store(request: Request) -> AuditStore:
    store: AuditStore = request.app.state.audit_store
    return store


CurrentUser = Annotated[TokenPayload, Depends(get_current_user)]
AuditorUser = Annotated[TokenPayload, Depends(require_roles("admin", "auditor"))]
AdminUser = Annotated[TokenPayload, Depends(require_roles("admin"))]
StoreDep = Annotated[AuditStore, Depends(_get_store)]


@router.get("/audits", response_model=list[StoredAuditRun])
def list_audits(_user: CurrentUser, store: StoreDep) -> list[StoredAuditRun]:
    return store.list_runs()


@router.post("/audits", response_model=StoredAuditRun)
async def create_audit(
    files: Annotated[list[UploadFile], File(...)],
    user: AuditorUser,
    store: StoreDep,
    auditor_org: Annotated[str, Form()] = "Seralis Advisory",
    client_org: Annotated[str, Form()] = "Confidential Client",
    policy_ref: Annotated[str, Form()] = "ROE-OFFLINE-DEFAULT",
    pqc_profile: Annotated[PqcProfile, Form()] = "standard",
    anonymize: Annotated[bool, Form()] = True,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> StoredAuditRun:
    if idempotency_key:
        existing = store.get_by_idempotency_key(idempotency_key)
        if existing is not None:
            return existing

    collected: dict[str, bytes] = {}
    for upload in files:
        raw = await upload.read()
        fname = upload.filename or "unnamed.cfg"
        if fname.lower().endswith(".zip"):
            collected.update(extract_safe_zip(raw))
        else:
            collected[fname] = raw

    if not collected:
        raise HTTPException(status_code=400, detail="No supported configuration files provided.")

    report = audit_files_in_memory(
        collected,
        actor_identity=user.sub,
        policy_ref=policy_ref,
        target_path="api-upload",
        pqc_profile=pqc_profile,
        anonymize_before_audit=anonymize,
    )
    return store.save_run(
        report=report,
        raw_files=collected,
        actor_identity=user.sub,
        auditor_org=auditor_org,
        client_org=client_org,
        pqc_profile=pqc_profile,
        idempotency_key=idempotency_key,
    )


@router.get("/audits/{run_id}", response_model=StoredAuditRun)
def get_audit(run_id: str, _user: CurrentUser, store: StoreDep) -> StoredAuditRun:
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    return run


@router.get("/audits/{run_id}/cbom")
def get_audit_cbom(run_id: str, _user: CurrentUser, store: StoreDep) -> dict[str, Any]:
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    return build_cyclonedx_cbom(run.report, profile=run.pqc_profile)


@router.get("/audits/{run_id}/sarif")
def get_audit_sarif(run_id: str, _user: CurrentUser, store: StoreDep) -> dict[str, Any]:
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    return build_sarif_report(run.report)


@router.get("/audits/{run_id}/topology", response_model=TopologyGraph)
def get_audit_topology(run_id: str, _user: CurrentUser, store: StoreDep) -> TopologyGraph:
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    return extract_logical_topology(run.report)


@router.get("/audits/{run_id}/netgraph", response_model=NetGraphAnalysisResult)
def get_audit_netgraph(run_id: str, _user: CurrentUser, store: StoreDep) -> NetGraphAnalysisResult:
    """Run seralis-netgraph Tarjan SPOF, Brandes centrality & Dijkstra attack-path analysis."""
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    return analyze_netgraph(extract_logical_topology(run.report))


@router.post("/audits/{run_id}/what-if", response_model=WhatIfFailureResult)
def simulate_audit_what_if(
    run_id: str,
    payload: WhatIfRequest,
    _user: CurrentUser,
    store: StoreDep,
) -> WhatIfFailureResult:
    """Simulate losing a single topology node (What-if N-1 resilience test)."""
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    topo = extract_logical_topology(run.report)
    try:
        return simulate_node_failure(topo, payload.failed_node_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/audits/{run_id}/pdf")
def get_audit_pdf(run_id: str, _user: CurrentUser, store: StoreDep) -> Response:
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    pdf_bytes = store.render_signed_pdf_bytes(run_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="seralis_{run_id}.pdf"'},
    )


@router.post("/audits/{run_id}/purge", response_model=PurgeCertificate)
def purge_audit(run_id: str, user: AdminUser, store: StoreDep) -> PurgeCertificate:
    run = store.get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail=f"Audit run '{run_id}' not found.")
    return store.purge_run(run_id, actor_identity=user.sub)


@router.post("/audits/diff", response_model=AuditDiffReport)
def diff_audits(
    payload: DiffRequest,
    _user: CurrentUser,
    store: StoreDep,
) -> AuditDiffReport:
    before = store.get_run(payload.before_run_id)
    after = store.get_run(payload.after_run_id)
    if before is None or after is None:
        raise HTTPException(status_code=404, detail="One or both audit runs were not found.")
    return compare_reports(before.report, after.report)


@router.get("/chain", response_model=AuditChainStatus)
def get_chain_status(_user: CurrentUser, store: StoreDep) -> AuditChainStatus:
    ok, msg = store.chain.verify()
    return AuditChainStatus(
        intact=ok,
        message=msg,
        entries_count=len(store.chain.entries),
        tip_hash=store.chain.tip_hash,
    )
