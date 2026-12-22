"""Data models for Seralis HostSec (osquery-style OS snapshot tables, audit & drift)."""

from __future__ import annotations

from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from seralis.domain import Severity

OsFamily = Literal["windows", "linux"]
PortExposure = Literal["loopback", "network_exposed"]
CheckStatus = Literal["PASS", "FAIL", "WARN", "SKIP_NEEDS_ADMIN"]
PillarKey = Literal[
    "network_ports",
    "services_privileges",
    "crypto_pqc_os",
    "defense_encryption",
    "secrets_hygiene",
]


class ListeningPort(BaseModel):
    """Normalized listening socket entry distinguishing loopback vs network exposure."""

    protocol: Literal["tcp", "udp"] = "tcp"
    bind_address: str
    port: int
    process_name: str = "unknown"
    exposure: PortExposure = "loopback"


class HostService(BaseModel):
    """Normalized OS service / daemon entry."""

    name: str
    state: str = "running"
    image_path: str = ""
    unquoted_with_spaces: bool = False


class FirewallProfile(BaseModel):
    """Normalized host firewall profile status."""

    name: str
    enabled: bool | None = None


class CryptoPqcOsState(BaseModel):
    """OS-level TLS (Schannel / OpenSSL) and OpenSSH PQC posture."""

    tls10_enabled: bool | None = None
    tls11_enabled: bool | None = None
    tls13_enabled: bool | None = None
    openssh_pqc_kex_supported: bool | None = None
    openssh_kex_sample: list[str] = Field(default_factory=list)
    sshd_permit_root_login: bool | None = None
    sshd_password_auth: bool | None = None


class DefensePosture(BaseModel):
    """Endpoint defense, disk encryption and execution policy posture."""

    defender_realtime_enabled: bool | None = None
    bitlocker_or_luks_enabled: bool | None = None
    smbv1_enabled: bool | None = None
    powershell_execution_policy: str | None = None


class ScheduledTaskEntry(BaseModel):
    """Scheduled task or cron entry inspected for suspicious user-temp execution."""

    name: str
    action_path: str
    runs_from_temp: bool = False


class SecretHygieneEntry(BaseModel):
    """Metadata-only hygiene finding (NEVER stores raw secret or key content)."""

    kind: Literal["ssh_key_permissions", "exposed_secret_file"]
    path_masked: str
    issue: str


class HostSnapshot(BaseModel):
    """Complete read-only normalized snapshot of a Windows 11 or Linux host."""

    schema_version: str = "1.0"
    captured_at_utc: str
    hostname_masked: str
    os_family: OsFamily
    os_version: str
    elevated_privilege: bool = False
    listening_ports: list[ListeningPort] = Field(default_factory=list)
    services: list[HostService] = Field(default_factory=list)
    firewall_profiles: list[FirewallProfile] = Field(default_factory=list)
    crypto_pqc: CryptoPqcOsState = Field(default_factory=CryptoPqcOsState)
    defense: DefensePosture = Field(default_factory=DefensePosture)
    scheduled_tasks: list[ScheduledTaskEntry] = Field(default_factory=list)
    secrets_hygiene: list[SecretHygieneEntry] = Field(default_factory=list)


class HostFinding(BaseModel):
    """Deterministic CIS / PQC OS evaluation outcome for one rule."""

    rule_id: str
    pillar: PillarKey
    cis_ref: str
    status: CheckStatus
    severity: Severity
    title: str
    evidence_masked: str
    remediation: str


class PillarScore(BaseModel):
    """Hardening score breakdown for one security pillar."""

    pillar: PillarKey
    label: str
    score: Decimal
    failed_count: int
    skipped_admin_count: int


class HostAuditReport(BaseModel):
    """Complete local host security audit report with Hardening Index (/100)."""

    engine: str = "seralis-hostsec/1.0 (read-only CIS + PQC OS)"
    hostname_masked: str
    os_family: OsFamily
    os_version: str
    elevated_privilege: bool
    hardening_index: Decimal
    exposed_network_ports_count: int
    loopback_ports_count: int
    failed_count: int
    warn_count: int
    skipped_admin_count: int
    pillar_scores: list[PillarScore] = Field(default_factory=list)
    findings: list[HostFinding] = Field(default_factory=list)
    audit_chain_hash: str


class HostDriftReport(BaseModel):
    """J-N -> J0 host integrity drift comparison between two snapshots."""

    baseline_captured_at: str
    current_captured_at: str
    baseline_hardening_index: Decimal
    current_hardening_index: Decimal
    score_delta: Decimal
    new_exposed_ports: list[str] = Field(default_factory=list)
    closed_exposed_ports: list[str] = Field(default_factory=list)
    new_services: list[str] = Field(default_factory=list)
    new_scheduled_tasks: list[str] = Field(default_factory=list)
    new_failed_rules: list[str] = Field(default_factory=list)
    resolved_rules: list[str] = Field(default_factory=list)
    drift_severity: Literal["NONE", "LOW", "HIGH", "CRITICAL"]
    audit_chain_hash: str


class RemediationBundle(BaseModel):
    """Reversible Dry-Run + Backup + Rollback script (NEVER auto-executed)."""

    os_family: OsFamily
    script_filename: str
    rules_addressed: list[str] = Field(default_factory=list)
    script_content: str
