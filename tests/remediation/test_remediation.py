"""Tests for vendor CLI remediation generator, rollback, risk tags & SG-04 Dry-Run."""

from __future__ import annotations

from pathlib import Path

import pytest

from seralis.cli.main import run_audit_path
from seralis.domain import DRY_RUN_WARNING
from seralis.remediation import build_remediation_plan, classify_remediation_risk

FIXTURES_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"


def test_all_critical_and_high_findings_have_remediation_plan_with_rollback() -> None:
    report = run_audit_path(FIXTURES_DIR)
    critical_or_high = [
        finding
        for res in report.results
        for finding in res.audit_findings
        if finding.severity in ("critical", "high")
    ]
    assert len(critical_or_high) >= 12
    for finding in critical_or_high:
        plan = finding.remediation_plan
        assert plan is not None, f"Missing remediation_plan on {finding.rule_id}"
        assert len(plan.commands) >= 1
        assert len(plan.rollback) >= 1
        assert plan.risk in ("SAFE_LIVE", "MAINTENANCE_WINDOW", "LOCKOUT_RISK")
        assert plan.dry_run_warning == DRY_RUN_WARNING
        assert "SG-04" in plan.dry_run_warning


def test_risk_classification_defaults_conservatively() -> None:
    assert classify_remediation_risk(category="weak_ssh") == "LOCKOUT_RISK"
    assert classify_remediation_risk(category="legacy_snmp") == "MAINTENANCE_WINDOW"
    assert classify_remediation_risk(category="observability") == "SAFE_LIVE"


def test_remediation_plan_rejects_empty_commands_or_rollback() -> None:
    with pytest.raises(ValueError, match="command"):
        build_remediation_plan(
            vendor="Cisco", category="observability", commands=[], rollback=["no ntp"]
        )
    with pytest.raises(ValueError, match="rollback"):
        build_remediation_plan(
            vendor="Cisco",
            category="observability",
            commands=["ntp server 192.0.2.123"],
            rollback=[],
        )
