"""Host hardening audit (Windows 11, Linux): findings, drift, reversible script, parity."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

from fastapi.testclient import TestClient

from seralis.api.app import create_app
from seralis.cli.main import main
from seralis.hostsec import (
    audit_host_snapshot,
    build_hostsec_sarif,
    build_synthetic_linux_snapshot,
    build_synthetic_windows11_snapshot,
    collect_local_snapshot,
    diff_host_snapshots,
    generate_remediation_bundle,
)


def test_hostsec_windows11_and_linux_audits_and_remediation() -> None:
    win_dev = build_synthetic_windows11_snapshot(hardened=False)
    rep_dev = audit_host_snapshot(win_dev)
    assert rep_dev.os_family == "windows"
    assert rep_dev.exposed_network_ports_count == 2
    assert rep_dev.loopback_ports_count == 1
    assert rep_dev.failed_count >= 5
    assert rep_dev.skipped_admin_count >= 1
    assert rep_dev.hardening_index < Decimal("50")
    statuses = {f.rule_id: f.status for f in rep_dev.findings}
    assert statuses["SER-HOST-001"] == "FAIL"
    assert statuses["SER-HOST-002"] == "FAIL"
    assert statuses["SER-HOST-005"] == "FAIL"
    assert statuses["SER-HOST-009"] == "FAIL"
    assert statuses["SER-HOST-012"] == "SKIP_NEEDS_ADMIN"

    ps_bundle = generate_remediation_bundle(rep_dev)
    assert ps_bundle.script_filename.endswith(".ps1")
    assert "# 1. BACKUP" in ps_bundle.script_content
    assert "# 2. DRY-RUN" in ps_bundle.script_content
    assert "# 3. ROLLBACK" in ps_bundle.script_content
    assert "[switch]$DryRun = $true" in ps_bundle.script_content

    win_ok = build_synthetic_windows11_snapshot(hardened=True)
    rep_ok = audit_host_snapshot(win_ok)
    assert rep_ok.failed_count == 0
    assert rep_ok.hardening_index == Decimal("100.00")

    linux_rep = audit_host_snapshot(build_synthetic_linux_snapshot())
    assert linux_rep.os_family == "linux"
    lin_statuses = {f.rule_id: f.status for f in linux_rep.findings}
    assert lin_statuses["SER-HOST-007"] == "FAIL"
    assert lin_statuses["SER-HOST-013"] == "FAIL"
    sh_bundle = generate_remediation_bundle(linux_rep)
    assert sh_bundle.script_filename.endswith(".sh")
    assert "--rollback" in sh_bundle.script_content

    sarif = build_hostsec_sarif(rep_dev)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == rep_dev.failed_count + rep_dev.warn_count


def test_hostsec_drift_diff_and_local_readonly_collector() -> None:
    base = build_synthetic_windows11_snapshot(hardened=True)
    curr = build_synthetic_windows11_snapshot(hardened=False)
    drift = diff_host_snapshots(base, curr)
    assert drift.drift_severity == "CRITICAL"
    assert drift.score_delta < Decimal("0")
    assert any("3389" in p for p in drift.new_exposed_ports)
    assert any("5432" in p for p in drift.new_exposed_ports)
    assert "LegacyBackupAgent" in drift.new_services
    assert "SER-HOST-001" in drift.new_failed_rules
    assert drift.audit_chain_hash.startswith("sha256:")
    assert len(drift.audit_chain_hash) == 71

    local_snap = collect_local_snapshot()
    local_rep = audit_host_snapshot(local_snap)
    assert local_rep.hostname_masked.startswith("host-")
    assert Decimal("5.00") <= local_rep.hardening_index <= Decimal("100.00")


def test_hostsec_cli_and_api_parity(tmp_path: Path) -> None:
    snap_base = tmp_path / "base.json"
    snap_curr = tmp_path / "curr.json"
    audit_json = tmp_path / "audit.json"
    diff_json = tmp_path / "diff.json"
    rem_ps1 = tmp_path / "remediate.ps1"

    snap_base.write_text(
        build_synthetic_windows11_snapshot(hardened=True).model_dump_json(), encoding="utf-8"
    )
    snap_curr.write_text(
        build_synthetic_windows11_snapshot(hardened=False).model_dump_json(), encoding="utf-8"
    )

    rc_audit = main(
        [
            "host-audit",
            "--snapshot",
            str(snap_curr),
            "--json-out",
            str(audit_json),
            "--remediation-out",
            str(rem_ps1),
        ]
    )
    assert rc_audit == 0
    assert rem_ps1.exists()
    cli_audit = json.loads(audit_json.read_text(encoding="utf-8"))

    rc_diff = main(["host-diff", str(snap_base), str(snap_curr), "--json-out", str(diff_json)])
    assert rc_diff == 0
    cli_diff = json.loads(diff_json.read_text(encoding="utf-8"))

    client = TestClient(create_app(work_dir=tmp_path))
    resp_audit = client.post("/api/v1/hostsec/audit-snapshot", json={"preset": "windows11_dev"})
    assert resp_audit.status_code == 200
    api_audit = resp_audit.json()
    assert api_audit["report"]["hardening_index"] == cli_audit["report"]["hardening_index"]
    assert api_audit["report"]["failed_count"] == cli_audit["report"]["failed_count"]

    resp_diff = client.post(
        "/api/v1/hostsec/diff-snapshots",
        json={
            "baseline": json.loads(snap_base.read_text(encoding="utf-8")),
            "current": json.loads(snap_curr.read_text(encoding="utf-8")),
        },
    )
    assert resp_diff.status_code == 200
    assert resp_diff.json()["drift_severity"] == cli_diff["drift_severity"]
