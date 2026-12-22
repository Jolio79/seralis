"""Seralis HostSec — Read-only Windows 11 & Linux CIS + PQC OS posture auditor."""

from seralis.hostsec.auditor import (
    audit_host_snapshot,
    build_hostsec_sarif,
    diff_host_snapshots,
    load_hostsec_catalog,
)
from seralis.hostsec.collector import collect_local_snapshot
from seralis.hostsec.fixtures import (
    build_synthetic_linux_snapshot,
    build_synthetic_windows11_snapshot,
)
from seralis.hostsec.models import (
    HostAuditReport,
    HostDriftReport,
    HostFinding,
    HostSnapshot,
    RemediationBundle,
)
from seralis.hostsec.remediation import generate_remediation_bundle

__all__ = [
    "HostAuditReport",
    "HostDriftReport",
    "HostFinding",
    "HostSnapshot",
    "RemediationBundle",
    "audit_host_snapshot",
    "build_hostsec_sarif",
    "build_synthetic_linux_snapshot",
    "build_synthetic_windows11_snapshot",
    "collect_local_snapshot",
    "diff_host_snapshots",
    "generate_remediation_bundle",
    "load_hostsec_catalog",
]
