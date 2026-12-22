"""Offline tests for Procrastinate asynchronous job queue using InMemoryConnector (0 Redis)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from procrastinate.testing import InMemoryConnector

from seralis.jobs import create_procrastinate_app

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"


def test_procrastinate_in_memory_batch_audit_and_pdf_jobs(tmp_path: Path) -> None:
    app = create_procrastinate_app(dsn="")
    assert isinstance(app.connector, InMemoryConnector)

    out_json = tmp_path / "worker_report.json"
    out_pdf = tmp_path / "worker_report.pdf"

    async def _run() -> None:
        async with app.open_async():
            await app.tasks["seralis.run_batch_audit_job"].defer_async(
                target_dir=str(FIXTURES_DIR),
                output_json=str(out_json),
                actor_identity="pytest-worker",
            )
            await app.run_worker_async(wait=False)

            assert out_json.exists()
            payload = json.loads(out_json.read_text(encoding="utf-8"))
            assert payload["summary"]["files_scanned"] == 5

            await app.tasks["seralis.compile_pdf_job"].defer_async(
                report_json=str(out_json),
                output_pdf=str(out_pdf),
                auditor_org="Seralis Worker",
                client_org="Demo RFC 5737",
            )
            await app.run_worker_async(wait=False)

            assert out_pdf.exists()
            assert out_pdf.read_bytes().startswith(b"%PDF-")

    asyncio.run(_run())
