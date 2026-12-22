"""Tests for the sandboxed declarative cel-python YAML rule engine (SG-01)."""

from __future__ import annotations

import pytest

from seralis.core.errors import GuardViolationError
from seralis.rules import (
    CelRuleEngine,
    RuleDefinition,
    VendorRemediationSpec,
    get_default_rule_engine,
)


def _dummy_spec() -> dict[str, VendorRemediationSpec]:
    return {
        "cisco-ios": VendorRemediationSpec(
            summary="Disable telnet",
            risk="LOCKOUT_RISK",
            commands=["transport input ssh"],
            rollback=["transport input telnet ssh"],
        )
    }


def test_default_yaml_rule_pack_loads_and_covers_all_four_vendors() -> None:
    engine = get_default_rule_engine()
    assert len(engine.rules) >= 10
    vendors_covered = {v for rule in engine.rules for v in rule.vendors}
    assert vendors_covered == {
        "cisco-ios",
        "huawei-vrp",
        "zte-zxros",
        "mikrotik-routeros",
        "juniper-junos",
        "fortinet-fortios",
        "arista-eos",
        "nokia-sros",
    }


@pytest.mark.parametrize(
    "malicious_expr",
    [
        "__import__('os').system('echo pwned')",
        "eval('1+1') == 2",
        "exec('import sys')",
        "lambda x: x",
        "facts.telnet_enabled === invalid syntax",
    ],
)
def test_cel_engine_rejects_python_injection_and_invalid_expressions(malicious_expr: str) -> None:
    bad_rule = RuleDefinition(
        id="SER-BAD-001",
        vendors=["cisco-ios"],
        category="cleartext_management",
        severity="high",
        title="Malicious rule",
        description="Must be blocked by SG-01",
        condition_cel=malicious_expr,
        remediation_by_vendor=_dummy_spec(),
    )
    with pytest.raises(GuardViolationError) as exc_info:
        CelRuleEngine([bad_rule])
    assert exc_info.value.guard_id == "SG-01"


def test_cel_engine_evaluates_bgp_unauthenticated_rule() -> None:
    engine = get_default_rule_engine()
    findings = engine.evaluate(
        adapter_name="huawei-vrp",
        asset_external_id="HUAWEI-PE-01",
        facts={
            "vendor": "Huawei",
            "telnet_enabled": False,
            "http_enabled": False,
            "ftp_enabled": False,
            "cleartext_api_enabled": False,
            "snmp_legacy_enabled": False,
            "snmp_default_community": False,
            "snmp_rw_enabled": False,
            "ssh_v1_enabled": False,
            "ssh_strong_crypto": True,
            "password_encryption_enabled": True,
            "aaa_configured": True,
            "ntp_configured": True,
            "syslog_configured": True,
            "vty_acl_configured": True,
            "bgp_configured": True,
            "bgp_auth_configured": False,
        },
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "SER-NET-010"
    assert findings[0].severity == "high"
    assert findings[0].remediation_plan is not None
    assert findings[0].remediation_plan.risk == "MAINTENANCE_WINDOW"
