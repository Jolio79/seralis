"""CLI remediation & rollback generator with operational risk tagging (SG-04)."""

from __future__ import annotations

from seralis.domain import DRY_RUN_WARNING, RemediationPlan, RemediationRisk

_LOCKOUT_CATEGORIES = frozenset({"weak_ssh", "access_control", "aaa_hardening"})


def classify_remediation_risk(
    *,
    category: str,
    explicit_risk: RemediationRisk | None = None,
) -> RemediationRisk:
    """Return operational outage risk tag, defaulting conservatively for access-plane changes."""
    if explicit_risk is not None:
        return explicit_risk
    if category in _LOCKOUT_CATEGORIES:
        return "LOCKOUT_RISK"
    if category in {"cleartext_management", "legacy_snmp", "routing_security"}:
        return "MAINTENANCE_WINDOW"
    return "SAFE_LIVE"


def build_remediation_plan(
    *,
    vendor: str,
    category: str,
    commands: list[str],
    rollback: list[str],
    risk: RemediationRisk | None = None,
) -> RemediationPlan:
    """Construct a validated Dry-Run remediation plan (never auto-applied in v1, SG-04)."""
    clean_commands = [cmd.strip() for cmd in commands if cmd.strip()]
    clean_rollback = [cmd.strip() for cmd in rollback if cmd.strip()]
    if not clean_commands:
        raise ValueError("RemediationPlan requires at least one remediation command.")
    if not clean_rollback:
        raise ValueError("RemediationPlan requires at least one rollback command.")

    return RemediationPlan(
        vendor=vendor,
        risk=classify_remediation_risk(category=category, explicit_risk=risk),
        commands=clean_commands,
        rollback=clean_rollback,
        dry_run_warning=DRY_RUN_WARNING,
    )
