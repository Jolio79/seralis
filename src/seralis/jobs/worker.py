"""Asynchronous PostgreSQL job worker via Procrastinate (MIT, zero Redis, D008)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import procrastinate
from procrastinate.testing import InMemoryConnector

from seralis.pqc import PqcProfile
from seralis.reporting import render_pdf_typst
from seralis.services import audit_files_in_memory


def create_procrastinate_app(dsn: str | None = None) -> procrastinate.App:
    """Create a Procrastinate app backed by PostgreSQL (PsycopgConnector) or InMemoryConnector."""
    resolved_dsn = dsn if dsn is not None else os.environ.get("SERALIS_DB_URL")
    connector: Any
    if resolved_dsn:
        connector = procrastinate.PsycopgConnector(conninfo=resolved_dsn)
    else:
        connector = InMemoryConnector()

    app = procrastinate.App(connector=connector)

    @app.task(name="seralis.run_batch_audit_job", queue="audits")
    def run_batch_audit_job(
        target_dir: str,
        output_json: str,
        actor_identity: str = "seralis-worker",
        policy_ref: str = "ROE-OFFLINE-DEFAULT",
        pqc_profile: str = "standard",
    ) -> dict[str, Any]:
        target = Path(target_dir)
        files = {p.name: p.read_bytes() for p in sorted(target.glob("*")) if p.is_file()}
        profile: PqcProfile = "sensitive" if pqc_profile == "sensitive" else "standard"
        report = audit_files_in_memory(
            files,
            actor_identity=actor_identity,
            policy_ref=policy_ref,
            target_path=target_dir,
            pqc_profile=profile,
        )
        out = Path(output_json)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
        return {
            "files_scanned": report.summary.files_scanned,
            "findings_count": report.summary.audit_findings_count,
            "pqc_score": str(report.summary.pqc_readiness_score),
            "output_json": str(out),
        }

    @app.task(name="seralis.compile_pdf_job", queue="reports")
    def compile_pdf_job(
        report_json: str,
        output_pdf: str,
        auditor_org: str = "Seralis Advisory",
        client_org: str = "Confidential Client",
        chain_tip_hash: str = "worker-run",
    ) -> dict[str, str]:
        from seralis.reporting import AuditRunReport

        report = AuditRunReport.model_validate_json(Path(report_json).read_text(encoding="utf-8"))
        pdf_path, data_hash = render_pdf_typst(
            report,
            Path(output_pdf),
            auditor_org=auditor_org,
            client_org=client_org,
            chain_tip_hash=chain_tip_hash,
        )
        return {"output_pdf": str(pdf_path), "report_data_sha256": data_hash}

    return app


app = create_procrastinate_app()
