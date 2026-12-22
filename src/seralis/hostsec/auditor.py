"""Deterministic YAML-driven CIS + PQC OS host auditor, J-N->J0 drift diff & SARIF export."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal, cast

import yaml

from seralis.core.resources import resource_path
from seralis.domain import Severity, compute_sha256
from seralis.hostsec.models import (
    CheckStatus,
    HostAuditReport,
    HostDriftReport,
    HostFinding,
    HostSnapshot,
    PillarKey,
    PillarScore,
)

_RISKY_NETWORK_PORTS = frozenset({23, 445, 1433, 2375, 3306, 5432, 5900, 6379, 9200, 27017})
_DEFAULT_CATALOG = resource_path("config", "hostsec", "cis_baselines.yaml")


def load_hostsec_catalog(path: Path | None = None) -> dict[str, Any]:
    target = path or _DEFAULT_CATALOG
    data = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "rules" not in data:
        raise ValueError(f"Invalid hostsec catalog: {target}")
    return data


def _eval_rule(rule_id: str, snap: HostSnapshot) -> tuple[CheckStatus, str]:
    if rule_id == "SER-HOST-001":
        risky = [
            f"{p.protocol}/{p.port} ({p.bind_address}, {p.process_name})"
            for p in snap.listening_ports
            if p.exposure == "network_exposed" and p.port in _RISKY_NETWORK_PORTS
        ]
        if risky:
            return "FAIL", f"Critical ports exposed: {', '.join(risky[:5])}"
        return "PASS", "No critical port (DB, Docker, Telnet, SMB) exposed on 0.0.0.0."

    if rule_id == "SER-HOST-002":
        if snap.defense.smbv1_enabled is None:
            return "SKIP_NEEDS_ADMIN", "SMBv1 state needs admin rights to read."
        if snap.defense.smbv1_enabled:
            return "FAIL", "Registry LanmanServer\\SMB1=1 (SMBv1 is on)."
        return "PASS", "SMBv1 is off."

    if rule_id == "SER-HOST-003":
        if not snap.firewall_profiles or all(p.enabled is None for p in snap.firewall_profiles):
            return "SKIP_NEEDS_ADMIN", "Firewall profiles need admin rights to read."
        disabled = [p.name for p in snap.firewall_profiles if p.enabled is False]
        if disabled:
            return "FAIL", f"Firewall off on profile(s): {', '.join(disabled)}"
        return "PASS", "Every firewall profile is on."

    if rule_id == "SER-HOST-004":
        rdp = [
            p for p in snap.listening_ports if p.exposure == "network_exposed" and p.port == 3389
        ]
        if rdp:
            return "FAIL", f"RDP TCP/3389 exposed on {rdp[0].bind_address}"
        return "PASS", "RDP TCP/3389 not exposed to the network."

    if rule_id == "SER-HOST-005":
        unquoted = [s.name for s in snap.services if s.unquoted_with_spaces]
        if unquoted:
            return "FAIL", f"Unquoted services ({len(unquoted)}): {', '.join(unquoted[:4])}"
        return "PASS", "No unquoted service path with a space."

    if rule_id == "SER-HOST-006":
        pol = (snap.defense.powershell_execution_policy or "").strip().lower()
        if not pol:
            return "SKIP_NEEDS_ADMIN", "PowerShell ExecutionPolicy not determined."
        if pol in ("bypass", "unrestricted"):
            return "WARN", f"PowerShell ExecutionPolicy={snap.defense.powershell_execution_policy}"
        return "PASS", f"PowerShell ExecutionPolicy={snap.defense.powershell_execution_policy}"

    if rule_id == "SER-HOST-007":
        r_login = snap.crypto_pqc.sshd_permit_root_login
        p_auth = snap.crypto_pqc.sshd_password_auth
        if r_login is None and p_auth is None:
            return "SKIP_NEEDS_ADMIN", "sshd_config not readable, or no OpenSSH server."
        issues = []
        if r_login:
            issues.append("PermitRootLogin=yes")
        if p_auth:
            issues.append("PasswordAuthentication=yes")
        if issues:
            return "FAIL", ", ".join(issues)
        return "PASS", "SSH root and password sign-in are off."

    if rule_id == "SER-HOST-008":
        susp = [t.name for t in snap.scheduled_tasks if t.runs_from_temp]
        if susp:
            return "WARN", f"Task(s) running from Temp or Downloads: {', '.join(susp[:4])}"
        return "PASS", "No suspicious scheduled task from Temp."

    if rule_id == "SER-HOST-009":
        if snap.crypto_pqc.tls10_enabled is None and snap.crypto_pqc.tls11_enabled is None:
            return "SKIP_NEEDS_ADMIN", "Schannel keys need admin rights to read."
        bad = []
        if snap.crypto_pqc.tls10_enabled:
            bad.append("TLS 1.0")
        if snap.crypto_pqc.tls11_enabled:
            bad.append("TLS 1.1")
        if bad:
            return "FAIL", f"Obsolete Schannel protocols active: {', '.join(bad)}"
        return "PASS", "TLS 1.0 and TLS 1.1 are off in Schannel."

    if rule_id == "SER-HOST-010":
        if snap.crypto_pqc.openssh_pqc_kex_supported is None:
            return "SKIP_NEEDS_ADMIN", "OpenSSH client not in PATH."
        if not snap.crypto_pqc.openssh_pqc_kex_supported:
            return "WARN", "No hybrid post-quantum exchange (mlkem768/sntrup761) in `ssh -Q kex`."
        return "PASS", "OpenSSH hybrid post-quantum key exchange available."

    if rule_id == "SER-HOST-011":
        if snap.defense.defender_realtime_enabled is None:
            return (
                "SKIP_NEEDS_ADMIN",
                "Windows Defender real-time state needs admin rights to read.",
            )
        if not snap.defense.defender_realtime_enabled:
            return "FAIL", "DisableRealtimeMonitoring=1 (real-time protection is off)."
        return "PASS", "Windows Defender real-time protection is on."

    if rule_id == "SER-HOST-012":
        if snap.defense.bitlocker_or_luks_enabled is None:
            return "SKIP_NEEDS_ADMIN", "BitLocker/LUKS state needs admin or root rights to read."
        if not snap.defense.bitlocker_or_luks_enabled:
            return "FAIL", "System volume not encrypted (BitLocker/LUKS off)."
        return "PASS", "System disk encryption is on."

    if rule_id == "SER-HOST-013":
        bad_ssh = [e.path_masked for e in snap.secrets_hygiene if e.kind == "ssh_key_permissions"]
        if bad_ssh:
            return "FAIL", f"SSH keys too open: {', '.join(bad_ssh[:4])}"
        return "PASS", "~/.ssh permissions are correct, or no key is at fault."

    if rule_id == "SER-HOST-014":
        exposed = [e.path_masked for e in snap.secrets_hygiene if e.kind == "exposed_secret_file"]
        if exposed:
            return "WARN", f"Sensitive files in exposed folders: {', '.join(exposed[:4])}"
        return "PASS", "No .env, .pem or .key file on Desktop or in Downloads."

    return "SKIP_NEEDS_ADMIN", f"Unknown rule: {rule_id}"


def audit_host_snapshot(snap: HostSnapshot, *, catalog_path: Path | None = None) -> HostAuditReport:
    """Evaluate a HostSnapshot deterministically against CIS + PQC OS baselines."""
    catalog = load_hostsec_catalog(catalog_path)
    pillar_labels = {str(p["id"]): str(p["label"]) for p in catalog.get("pillars", [])}
    findings: list[HostFinding] = []
    pillar_penalties: dict[str, int] = {k: 0 for k in pillar_labels}
    pillar_failed: dict[str, int] = {k: 0 for k in pillar_labels}
    pillar_skipped: dict[str, int] = {k: 0 for k in pillar_labels}
    total_penalty = 0

    for rule in catalog["rules"]:
        if snap.os_family not in rule.get("os_targets", []):
            continue
        rid = str(rule["rule_id"])
        pillar = cast(PillarKey, str(rule["pillar"]))
        severity = cast(Severity, str(rule["severity"]))
        penalty = int(rule.get("penalty", 5))
        status, evidence = _eval_rule(rid, snap)
        findings.append(
            HostFinding(
                rule_id=rid,
                pillar=pillar,
                cis_ref=str(rule["cis_ref"]),
                status=status,
                severity=severity,
                title=str(rule["title"]),
                evidence_masked=evidence,
                remediation=str(rule["remediation"]),
            )
        )
        if status == "FAIL":
            total_penalty += penalty
            pillar_penalties[pillar] = pillar_penalties.get(pillar, 0) + penalty * 2
            pillar_failed[pillar] = pillar_failed.get(pillar, 0) + 1
        elif status == "WARN":
            half = max(3, penalty // 2)
            total_penalty += half
            pillar_penalties[pillar] = pillar_penalties.get(pillar, 0) + penalty
        elif status == "SKIP_NEEDS_ADMIN":
            pillar_skipped[pillar] = pillar_skipped.get(pillar, 0) + 1

    hardening_index = Decimal(str(max(5, min(100, 100 - total_penalty)))).quantize(Decimal("0.01"))
    pillar_scores = [
        PillarScore(
            pillar=cast(PillarKey, pid),
            label=label,
            score=Decimal(str(max(10, min(100, 100 - pillar_penalties.get(pid, 0))))).quantize(
                Decimal("0.01")
            ),
            failed_count=pillar_failed.get(pid, 0),
            skipped_admin_count=pillar_skipped.get(pid, 0),
        )
        for pid, label in pillar_labels.items()
    ]
    exposed_cnt = sum(1 for p in snap.listening_ports if p.exposure == "network_exposed")
    loopback_cnt = sum(1 for p in snap.listening_ports if p.exposure == "loopback")
    failed_cnt = sum(1 for f in findings if f.status == "FAIL")
    warn_cnt = sum(1 for f in findings if f.status == "WARN")
    skipped_cnt = sum(1 for f in findings if f.status == "SKIP_NEEDS_ADMIN")

    digest_payload = json.dumps(
        {
            "host": snap.hostname_masked,
            "captured_at": snap.captured_at_utc,
            "score": str(hardening_index),
            "failed": [f.rule_id for f in findings if f.status == "FAIL"],
        },
        sort_keys=True,
    ).encode("utf-8")

    return HostAuditReport(
        hostname_masked=snap.hostname_masked,
        os_family=snap.os_family,
        os_version=snap.os_version,
        elevated_privilege=snap.elevated_privilege,
        hardening_index=hardening_index,
        exposed_network_ports_count=exposed_cnt,
        loopback_ports_count=loopback_cnt,
        failed_count=failed_cnt,
        warn_count=warn_cnt,
        skipped_admin_count=skipped_cnt,
        pillar_scores=pillar_scores,
        findings=findings,
        audit_chain_hash=compute_sha256(digest_payload),
    )


def diff_host_snapshots(baseline: HostSnapshot, current: HostSnapshot) -> HostDriftReport:
    """Compare two host snapshots (J-N -> J0) to detect newly exposed ports, services or tasks."""
    rep_base = audit_host_snapshot(baseline)
    rep_curr = audit_host_snapshot(current)

    base_ports = {
        f"{p.protocol}/{p.port} ({p.bind_address})"
        for p in baseline.listening_ports
        if p.exposure == "network_exposed"
    }
    curr_ports = {
        f"{p.protocol}/{p.port} ({p.bind_address})"
        for p in current.listening_ports
        if p.exposure == "network_exposed"
    }
    base_svcs = {s.name for s in baseline.services}
    curr_svcs = {s.name for s in current.services}
    base_tasks = {t.name for t in baseline.scheduled_tasks}
    curr_tasks = {t.name for t in current.scheduled_tasks}
    base_fails = {f.rule_id for f in rep_base.findings if f.status == "FAIL"}
    curr_fails = {f.rule_id for f in rep_curr.findings if f.status == "FAIL"}

    new_ports = sorted(curr_ports - base_ports)
    closed_ports = sorted(base_ports - curr_ports)
    new_svcs = sorted(curr_svcs - base_svcs)
    new_tasks = sorted(curr_tasks - base_tasks)
    new_fails = sorted(curr_fails - base_fails)
    resolved = sorted(base_fails - curr_fails)
    delta = (rep_curr.hardening_index - rep_base.hardening_index).quantize(Decimal("0.01"))

    drift_sev: Literal["NONE", "LOW", "HIGH", "CRITICAL"] = "NONE"
    if new_fails or any(any(f"/{rp} " in np for rp in _RISKY_NETWORK_PORTS) for np in new_ports):
        drift_sev = "CRITICAL"
    elif new_ports or new_tasks:
        drift_sev = "HIGH"
    elif new_svcs or delta < Decimal("0"):
        drift_sev = "LOW"

    chain_input = json.dumps(
        {
            "base": rep_base.audit_chain_hash,
            "curr": rep_curr.audit_chain_hash,
            "new_ports": new_ports,
            "new_fails": new_fails,
        },
        sort_keys=True,
    ).encode("utf-8")

    return HostDriftReport(
        baseline_captured_at=baseline.captured_at_utc,
        current_captured_at=current.captured_at_utc,
        baseline_hardening_index=rep_base.hardening_index,
        current_hardening_index=rep_curr.hardening_index,
        score_delta=delta,
        new_exposed_ports=new_ports,
        closed_exposed_ports=closed_ports,
        new_services=new_svcs,
        new_scheduled_tasks=new_tasks,
        new_failed_rules=new_fails,
        resolved_rules=resolved,
        drift_severity=drift_sev,
        audit_chain_hash=compute_sha256(chain_input),
    )


def build_hostsec_sarif(report: HostAuditReport) -> dict[str, Any]:
    """Export failed/warned host checks as standard SARIF 2.1.0."""
    results = []
    for f in report.findings:
        if f.status not in ("FAIL", "WARN"):
            continue
        level = "error" if f.severity in ("critical", "high") else "warning"
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": f"[{f.cis_ref}] {f.title} — {f.evidence_masked}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"host://{report.hostname_masked}"}
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Seralis HostSec",
                        "informationUri": "https://github.com/Jolio79/seralis",
                    }
                },
                "results": results,
            }
        ],
    }
