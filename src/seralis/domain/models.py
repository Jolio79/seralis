"""Canonical Pydantic v2 domain models for Seralis (zero I/O, Decimal exact types)."""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Literal

from pydantic import BaseModel, Field

from seralis.core.clock import utc_now

Severity = Literal["critical", "high", "medium", "low", "info"]
PqcStatus = Literal["quantum_vulnerable", "hybrid_transition", "pqc_ready", "unknown"]
IpoeOutcome = Literal["allowed", "denied", "dry_run_ok", "failed"]
OrganizationRole = Literal["auditor", "client"]
RemediationRisk = Literal["SAFE_LIVE", "MAINTENANCE_WINDOW", "LOCKOUT_RISK"]
# observed: value read in artifact; inferred: vendor default/deduction to confirm;
# unknown: not visible in the artifact.
EvidenceLevel = Literal["observed", "inferred", "unknown"]
Capability = Literal[
    "offline_config_parse",
    "cbom_extract",
    "topology_discover",
    "live_read_only",
    "declarative_yaml",
]

DRY_RUN_WARNING = (
    "DRY-RUN ONLY [SG-04]: validate commands in staging or a maintenance window before "
    "applying. Seralis v1 never auto-applies changes to network devices."
)


def compute_sha256(payload: str | bytes) -> str:
    """Return a prefixed SHA-256 hex digest for IPOE evidence integrity."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class OrganizationRecord(BaseModel):
    """Distinguishes auditor_org (cabinet/consultant) from client_org (audited entity)."""

    slug: str
    name: str
    role: OrganizationRole
    metadata: dict[str, Any] = Field(default_factory=dict)


class UnparsedLine(BaseModel):
    """Explicitly surfaces unrecognized or malformed config lines (SG-03)."""

    line_number: int
    content: str
    reason: str


class RemediationPlan(BaseModel):
    """Vendor-specific CLI hardening commands, rollback steps, and operational risk."""

    vendor: str
    risk: RemediationRisk
    commands: list[str]
    rollback: list[str]
    dry_run_warning: str = DRY_RUN_WARNING


class AssetRecord(BaseModel):
    external_id: str
    name: str
    asset_type: str
    vendor: str | None = None
    model: str | None = None
    os_version: str | None = None
    mgmt_ip: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class LinkRecord(BaseModel):
    external_id: str
    name: str
    link_type: str
    src_external_id: str
    dst_external_id: str
    capacity_mbps: Decimal | None = None
    length_km: Decimal | None = None
    srlg_group: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class CryptoFinding(BaseModel):
    asset_external_id: str
    protocol: str
    algorithm: str
    key_size_bits: int | None = None
    pqc_status: PqcStatus
    severity: Severity
    remediation: str
    evidence_level: EvidenceLevel = "unknown"
    pqc_deprecated_after: date | None = None
    pqc_disallowed_after: date | None = None
    pqc_reference: str | None = None
    raw_evidence: dict[str, Any] = Field(default_factory=dict)


class AuditFinding(BaseModel):
    rule_id: str
    asset_external_id: str
    category: str
    severity: Severity
    title: str
    description: str
    remediation: str
    evidence_level: EvidenceLevel = "observed"
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation_plan: RemediationPlan | None = None


class IpoeEvent(BaseModel):
    event_time: datetime = Field(default_factory=utc_now)
    actor_identity: str
    policy_ref: str
    action_type: str
    target_ref: str | None = None
    outcome: IpoeOutcome
    evidence_hash: str
    details: dict[str, Any] = Field(default_factory=dict)


class AdapterResult(BaseModel):
    adapter_name: str
    adapter_version: str
    assets: list[AssetRecord] = Field(default_factory=list)
    links: list[LinkRecord] = Field(default_factory=list)
    crypto_findings: list[CryptoFinding] = Field(default_factory=list)
    audit_findings: list[AuditFinding] = Field(default_factory=list)
    ipoe_events: list[IpoeEvent] = Field(default_factory=list)
    unparsed_lines: list[UnparsedLine] = Field(default_factory=list)
    parsed_facts: dict[str, Any] = Field(default_factory=dict)
