"""Offline JSON Schema validation tests for CycloneDX 1.7 CBOM, SARIF 2.1.0 & GitHub Action."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from seralis.cli import main, run_audit_path
from seralis.exports import (
    build_cyclonedx_cbom,
    build_sarif_report,
    validate_cyclonedx_cbom,
    validate_sarif_report,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "rfc5737"


def test_cyclonedx_1_7_cbom_passes_offline_schema_validation() -> None:
    report = run_audit_path(FIXTURES_DIR)
    cbom = build_cyclonedx_cbom(report, profile="standard")

    validate_cyclonedx_cbom(cbom)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.7"
    assert cbom["serialNumber"].startswith("urn:uuid:")

    crypto_components = [c for c in cbom["components"] if c["type"] == "cryptographic-asset"]
    device_components = [c for c in cbom["components"] if c["type"] == "device"]
    assert len(device_components) == 5
    assert len(crypto_components) >= 6
    assert len(cbom["dependencies"]) == 5


def test_sarif_2_1_0_passes_offline_schema_validation() -> None:
    report = run_audit_path(FIXTURES_DIR)
    sarif = build_sarif_report(report)

    validate_sarif_report(sarif)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "Seralis"
    assert len(run["tool"]["driver"]["rules"]) >= 5
    assert len(run["results"]) >= 20
    assert any(r["ruleId"] == "SER-NET-001" for r in run["results"])
    assert any(r["ruleId"].startswith("SER-PQC-") for r in run["results"])


def test_cli_exports_cbom_sarif_and_pqc_check(tmp_path: Path) -> None:
    cbom_out = tmp_path / "cbom.json"
    sarif_out = tmp_path / "results.sarif"
    pqc_out = tmp_path / "pqc_check.json"

    rc_audit = main(
        [
            "audit",
            str(FIXTURES_DIR),
            "--pqc-profile",
            "sensitive",
            "--cbom-out",
            str(cbom_out),
            "--sarif-out",
            str(sarif_out),
        ]
    )
    assert rc_audit == 0
    validate_cyclonedx_cbom(json.loads(cbom_out.read_text(encoding="utf-8")))
    validate_sarif_report(json.loads(sarif_out.read_text(encoding="utf-8")))

    rc_pqc = main(
        [
            "pqc-check",
            "SSH RSA-2048; IKEv2 DH-MODP-2048 AES-128; TLS X25519MLKEM768 AES-256",
            "--pqc-profile",
            "sensitive",
            "--json-out",
            str(pqc_out),
        ]
    )
    assert rc_pqc == 0
    pqc_payload = json.loads(pqc_out.read_text(encoding="utf-8"))
    assert pqc_payload["summary"]["profile"] == "sensitive"
    assert pqc_payload["summary"]["total_items"] >= 5


def test_github_action_yaml_is_valid_composite_action() -> None:
    action_file = REPO_ROOT / "action.yml"
    assert action_file.exists()
    data = yaml.safe_load(action_file.read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    assert "target" in data["inputs"]
    assert "sarif-out" in data["inputs"]
