"""Read-only telemetry collector agent (`seralis-agent`) with strict SG-04 RoE enforcement.

Never executes write, configuration, or destructive commands. Every collection run requires an
explicit Rules of Engagement reference (`roe_reference`) and an explicit host allowlist, and
appends a verifiable SHA-256 entry to `AuditChain` (SG-07).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from seralis.agent.snmp_codec import snmp_get_udp
from seralis.core.errors import GuardViolationError
from seralis.domain import compute_sha256
from seralis.security import AuditChain
from seralis.telemetry import load_telemetry_profiles

AgentTransport = Literal["dry-run", "snmp-udp"]

_ALLOWED_READONLY_PREFIXES = (
    "show ",
    "display ",
    "radio show ",
    "radio pm ",
    "get ",
)

_FORBIDDEN_WRITE_RE = re.compile(
    r"(?:^|\s)(?:configure|conf\b|config\b|set\b|delete\b|write\b|reload\b|reboot\b|"
    r"commit\b|system-view\b|undo\b|shutdown\b|erase\b|format\b|copy\b|debug\b)",
    re.IGNORECASE,
)

_SHELL_INJECTION_RE = re.compile(r"[;&|`$]|\$\(")

_OID_PREFIX_RE = re.compile(r"^(\d+(?:\.\d+){3,})")


class CollectionPlanRequest(BaseModel):
    """Input to validate or run a strictly read-only telemetry collection plan."""

    roe_reference: str = Field(default="", max_length=120)
    target_host: str = Field(min_length=1, max_length=120)
    allowed_hosts: list[str] = Field(default_factory=list)
    profile_id: str = "cisco_ios_xe_optical_core"
    commands: list[str] = Field(default_factory=list)
    transport: AgentTransport = "dry-run"
    snmp_port: int = Field(default=161, ge=1, le=65535)
    snmp_community: str = Field(default="seralis-ro", min_length=1, max_length=64)
    oids: list[str] = Field(default_factory=list)


class CommandCheckResult(BaseModel):
    command: str
    allowed: bool
    reason: str


class CollectionPlanValidation(BaseModel):
    """Verdict of SG-04 read-only plan validation."""

    guard_id: str = "SG-04"
    approved: bool
    roe_reference: str
    target_host: str
    profile_id: str
    allowed_commands: list[str] = Field(default_factory=list)
    resolved_oids: list[str] = Field(default_factory=list)
    checks: list[CommandCheckResult] = Field(default_factory=list)


class SnmpObservation(BaseModel):
    oid: str
    value: int | str | None


class AgentCollectionResult(BaseModel):
    """Output of a read-only `seralis-agent` collection run with SHA-256 audit tip."""

    agent_version: str = "seralis-agent/1.0 (read-only SG-04)"
    timestamp_utc: str
    roe_reference: str
    target_host: str
    transport: AgentTransport
    profile_id: str
    observations: list[SnmpObservation] = Field(default_factory=list)
    planned_readonly_commands: list[str] = Field(default_factory=list)
    audit_chain_tip: str


def enforce_readonly_command(command: str) -> None:
    """Raise GuardViolationError(SG-04) if `command` is not strictly read-only."""
    cleaned = command.strip()
    if not cleaned:
        raise GuardViolationError("SG-04", "Empty CLI command rejected by read-only guard.")
    if _SHELL_INJECTION_RE.search(cleaned):
        raise GuardViolationError(
            "SG-04",
            f"Shell metacharacters forbidden in read-only command: '{cleaned}'.",
        )
    if _FORBIDDEN_WRITE_RE.search(cleaned):
        raise GuardViolationError(
            "SG-04",
            f"Write/configuration/reboot command blocked by SG-04: '{cleaned}'.",
        )
    lowered = cleaned.lower()
    if not any(lowered.startswith(prefix) for prefix in _ALLOWED_READONLY_PREFIXES):
        raise GuardViolationError(
            "SG-04",
            f"Command '{cleaned}' is not in the strict read-only allowlist "
            f"({', '.join(p.strip() for p in _ALLOWED_READONLY_PREFIXES)}).",
        )


def _extract_numeric_oids(raw_entries: list[str]) -> list[str]:
    oids: list[str] = []
    for item in raw_entries:
        m = _OID_PREFIX_RE.match(item.strip())
        if m:
            oids.append(m.group(1))
    return oids


def validate_collection_plan(req: CollectionPlanRequest) -> CollectionPlanValidation:
    """Validate RoE reference, explicit host allowlist & read-only commands under SG-04."""
    if not req.roe_reference.strip():
        raise GuardViolationError(
            "SG-04",
            "Missing Rules of Engagement (--roe): active or planned collection refused.",
        )
    if req.allowed_hosts and req.target_host not in req.allowed_hosts:
        raise GuardViolationError(
            "SG-04",
            f"Target host '{req.target_host}' is outside the explicit allowlist.",
        )

    catalog = load_telemetry_profiles()
    profile = next((p for p in catalog.profiles if p.id == req.profile_id), None)
    if profile is None:
        raise ValueError(f"Unknown telemetry profile '{req.profile_id}'.")

    cmds = req.commands if req.commands else list(profile.readonly_cli)
    checks: list[CommandCheckResult] = []
    for cmd in cmds:
        enforce_readonly_command(cmd)
        checks.append(CommandCheckResult(command=cmd, allowed=True, reason="Read-only allowlisted"))

    resolved_oids = req.oids if req.oids else _extract_numeric_oids(profile.snmpv3_oids)
    return CollectionPlanValidation(
        approved=True,
        roe_reference=req.roe_reference.strip(),
        target_host=req.target_host,
        profile_id=profile.id,
        allowed_commands=cmds,
        resolved_oids=resolved_oids,
        checks=checks,
    )


def collect_readonly_snapshot(
    req: CollectionPlanRequest,
    *,
    chain: AuditChain | None = None,
    timeout_s: float = 1.5,
) -> AgentCollectionResult:
    """Execute a strictly read-only dry-run or UDP SNMP collection & record in AuditChain."""
    plan = validate_collection_plan(req)
    observations: list[SnmpObservation] = []

    if req.transport == "snmp-udp":
        if not req.allowed_hosts:
            raise GuardViolationError(
                "SG-04",
                "Active snmp-udp collection requires an explicit non-empty allowed_hosts list.",
            )
        for idx, oid in enumerate(plan.resolved_oids, start=1):
            pkt = snmp_get_udp(
                req.target_host,
                req.snmp_port,
                oid,
                community=req.snmp_community,
                request_id=2000 + idx,
                timeout_s=timeout_s,
            )
            observations.append(SnmpObservation(oid=pkt.oid, value=pkt.value))

    audit_chain = chain if chain is not None else AuditChain()
    payload_hash = compute_sha256(
        f"{plan.roe_reference}|{req.target_host}|{req.transport}|{len(observations)}"
    )
    audit_chain.append(
        actor_identity="seralis-agent-readonly",
        policy_ref=plan.roe_reference,
        action_type=f"agent_collect_{req.transport}",
        target_ref=req.target_host,
        outcome="allowed",
        evidence_hash=payload_hash,
        details={"profile_id": plan.profile_id, "oids_polled": len(observations)},
    )

    return AgentCollectionResult(
        timestamp_utc=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        roe_reference=plan.roe_reference,
        target_host=req.target_host,
        transport=req.transport,
        profile_id=plan.profile_id,
        observations=observations,
        planned_readonly_commands=plan.allowed_commands,
        audit_chain_tip=audit_chain.tip_hash or payload_hash,
    )
