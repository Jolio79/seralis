"""Strict CLI == API parity tests (SG-06) on all 4 RFC 5737 vendor fixtures."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient

from seralis.api import AuditStore, AuthService, create_app
from seralis.cli import run_audit_path
from seralis.exports import build_cyclonedx_cbom, validate_cyclonedx_cbom, validate_sarif_report
from seralis.security import verify_pdf_pades

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"


def test_cli_and_api_produce_identical_findings_pqc_score_and_cbom(tmp_path: Path) -> None:
    # 1. Run via CLI pipeline
    cli_report = run_audit_path(FIXTURES_DIR, actor_identity="auditor-1", policy_ref="ROE-PARITY")
    cli_cbom = build_cyclonedx_cbom(cli_report)

    # 2. Run via FastAPI upload endpoint
    auth = AuthService(jwt_secret="unit-test-secret-key-32-bytes-min!")
    auth.create_user(username="auditor-1", password="StrongPassword2026!", role="auditor")
    app = create_app(auth_service=auth, audit_store=AuditStore(work_dir=tmp_path / "work"))
    client = TestClient(app)

    login = client.post(
        "/api/v1/auth/login",
        json={"username": "auditor-1", "password": "StrongPassword2026!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": "parity-key-001"}

    multipart_files = [
        ("files", (p.name, p.read_bytes(), "text/plain"))
        for p in sorted(FIXTURES_DIR.glob("*"))
        if p.is_file()
    ]
    res = client.post(
        "/api/v1/audits",
        files=multipart_files,
        data={"policy_ref": "ROE-PARITY", "anonymize": "false"},
        headers=headers,
    )
    assert res.status_code == 200, res.text
    run_payload = res.json()
    run_id = run_payload["run_id"]
    api_summary = run_payload["report"]["summary"]

    # 3. Verify strict CLI == API parity
    assert api_summary["files_scanned"] == cli_report.summary.files_scanned
    assert api_summary["assets_count"] == cli_report.summary.assets_count
    assert api_summary["audit_findings_count"] == cli_report.summary.audit_findings_count
    assert api_summary["pqc_vulnerable_count"] == cli_report.summary.pqc_vulnerable_count
    assert (
        Decimal(str(api_summary["pqc_readiness_score"])) == cli_report.summary.pqc_readiness_score
    )

    cli_finding_keys = sorted(
        (f.asset_external_id, f.rule_id, f.severity)
        for r in cli_report.results
        for f in r.audit_findings
    )
    api_finding_keys = sorted(
        (f["asset_external_id"], f["rule_id"], f["severity"])
        for r in run_payload["report"]["results"]
        for f in r["audit_findings"]
    )
    assert api_finding_keys == cli_finding_keys

    # 4. Verify CBOM, SARIF, and signed PDF endpoints
    cbom_res = client.get(f"/api/v1/audits/{run_id}/cbom", headers=headers)
    assert cbom_res.status_code == 200
    api_cbom = cbom_res.json()
    validate_cyclonedx_cbom(api_cbom)
    assert len(api_cbom["components"]) == len(cli_cbom["components"])

    sarif_res = client.get(f"/api/v1/audits/{run_id}/sarif", headers=headers)
    assert sarif_res.status_code == 200
    validate_sarif_report(sarif_res.json())

    pdf_res = client.get(f"/api/v1/audits/{run_id}/pdf", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.content.startswith(b"%PDF-")
    pdf_file = tmp_path / "api_signed.pdf"
    pdf_file.write_bytes(pdf_res.content)
    ver = verify_pdf_pades(pdf_file)
    assert ver.ok and ver.intact
