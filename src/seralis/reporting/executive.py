"""Audit run aggregation and JSON / Markdown executive report generation."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from pydantic import BaseModel, Field

from seralis.core.clock import utc_now
from seralis.domain import (
    AdapterResult,
    AuditFinding,
    CryptoFinding,
    IpoeEvent,
    Severity,
)
from seralis.pqc import PqcProfile, compute_pqc_score

SEVERITY_ORDER: tuple[Severity, ...] = ("critical", "high", "medium", "low", "info")


class SkippedFile(BaseModel):
    filename: str
    reason: str


class AuditSummary(BaseModel):
    files_scanned: int
    files_skipped: int
    assets_count: int
    audit_findings_count: int
    crypto_findings_count: int
    pqc_vulnerable_count: int
    pqc_readiness_score: Decimal = Decimal("100.00")
    pqc_critical_count: int = 0
    pqc_policy_reference: str = "NIST IR 8547"
    pqc_policy_published_date: str = "2026-10-27"
    crypto_not_observed_count: int = 0
    findings_by_severity: dict[str, int] = Field(default_factory=dict)


class AuditRunReport(BaseModel):
    generated_at: datetime = Field(default_factory=utc_now)
    actor_identity: str
    policy_ref: str
    target_path: str
    summary: AuditSummary
    results: list[AdapterResult] = Field(default_factory=list)
    skipped: list[SkippedFile] = Field(default_factory=list)


def build_report(
    *,
    actor_identity: str,
    policy_ref: str,
    target_path: str,
    results: list[AdapterResult],
    skipped: list[SkippedFile],
    pqc_profile: PqcProfile = "standard",
) -> AuditRunReport:
    all_assets = [asset for res in results for asset in res.assets]
    all_findings = [finding for res in results for finding in res.audit_findings]
    all_crypto = [cf for res in results for cf in res.crypto_findings]

    sev_counts = Counter(f.severity for f in all_findings)
    ordered_sev: dict[str, int] = {str(sev): sev_counts.get(sev, 0) for sev in SEVERITY_ORDER}
    pqc_summary = compute_pqc_score(all_crypto, profile=pqc_profile)

    summary = AuditSummary(
        files_scanned=len(results),
        files_skipped=len(skipped),
        assets_count=len(all_assets),
        audit_findings_count=len(all_findings),
        crypto_findings_count=len(all_crypto),
        pqc_vulnerable_count=pqc_summary.quantum_vulnerable_count,
        pqc_readiness_score=pqc_summary.score,
        pqc_critical_count=pqc_summary.critical_count,
        pqc_policy_reference=pqc_summary.policy_reference,
        pqc_policy_published_date=pqc_summary.policy_published_date,
        crypto_not_observed_count=pqc_summary.not_observed_count,
        findings_by_severity=ordered_sev,
    )
    return AuditRunReport(
        actor_identity=actor_identity,
        policy_ref=policy_ref,
        target_path=target_path,
        summary=summary,
        results=results,
        skipped=skipped,
    )


def render_markdown(report: AuditRunReport) -> str:
    s = report.summary
    lines: list[str] = [
        "# Seralis Offline Infrastructure & PQC Audit Report",
        "",
        f"- **Generated (UTC):** `{report.generated_at.isoformat()}`",
        f"- **Actor:** `{report.actor_identity}`",
        f"- **Policy / RoE:** `{report.policy_ref}`",
        f"- **PQC Policy:** `{s.pqc_policy_reference}` (published `{s.pqc_policy_published_date}`)",
        f"- **Target Scope:** `{report.target_path}`",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| :--- | :---: |",
        f"| Files audited | {s.files_scanned} |",
        f"| Files skipped | {s.files_skipped} |",
        f"| Assets inventoried | {s.assets_count} |",
        f"| Configuration findings (total) | {s.audit_findings_count} |",
        f"| Critical / High findings | "
        f"{s.findings_by_severity.get('critical', 0)} / "
        f"{s.findings_by_severity.get('high', 0)} |",
        f"| **PQC Readiness Score (0–100)** | **{s.pqc_readiness_score}** |",
        f"| Cryptographic items (CBOM) | {s.crypto_findings_count} |",
        f"| Quantum-vulnerable items (PQC) | {s.pqc_vulnerable_count} "
        f"(critical: {s.pqc_critical_count}) |",
        f"| Crypto items not read in the artifact (to confirm) | {s.crypto_not_observed_count} |",
        "",
        "## Audited Assets",
        "",
        "| External ID | Hostname | Vendor | Model | OS | Mgmt IP | Adapter |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]

    for res in report.results:
        for asset in res.assets:
            lines.append(
                f"| `{asset.external_id}` | {asset.name} | {asset.vendor or '-'} | "
                f"{asset.model or '-'} | {asset.os_version or '-'} | "
                f"`{asset.mgmt_ip or '-'}` | `{res.adapter_name}` |"
            )

    all_findings: list[AuditFinding] = [f for r in report.results for f in r.audit_findings]
    lines.extend(["", "## Configuration & Security Findings", ""])
    if not all_findings:
        lines.append("No configuration vulnerabilities detected.")
    else:
        lines.extend(
            [
                "| Severity | Rule | Asset | Title | Risk Tag | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        rank = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}
        for f in sorted(all_findings, key=lambda item: (rank[item.severity], item.rule_id)):
            risk_tag = f.remediation_plan.risk if f.remediation_plan else "-"
            lines.append(
                f"| **{f.severity.upper()}** | `{f.rule_id}` | `{f.asset_external_id}` | "
                f"{f.title} | `{risk_tag}` | {f.remediation} |"
            )

    all_crypto: list[CryptoFinding] = [c for r in report.results for c in r.crypto_findings]
    lines.extend(["", "## Post-Quantum Cryptography (CBOM) Inventory", ""])
    if not all_crypto:
        lines.append("No cryptographic primitives extracted.")
    else:
        lines.extend(
            [
                "| Asset | Protocol | Algorithm | Evidence | PQC Status | Disallowed after "
                "| Severity | Remediation |",
                "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for c in all_crypto:
            lines.append(
                f"| `{c.asset_external_id}` | {c.protocol} | `{c.algorithm}` | "
                f"`{c.evidence_level}` | `{c.pqc_status}` | "
                f"{c.pqc_disallowed_after.isoformat() if c.pqc_disallowed_after else '-'} | "
                f"{c.severity.upper()} | {c.remediation} |"
            )

    all_ipoe: list[IpoeEvent] = [e for r in report.results for e in r.ipoe_events]
    lines.extend(["", "## IPOE Chain of Custody", ""])
    lines.extend(
        [
            "| Target | Action | Outcome | Evidence Hash (SHA-256) |",
            "| :--- | :--- | :--- | :--- |",
        ]
    )
    for ev in all_ipoe:
        lines.append(
            f"| `{ev.target_ref or '-'}` | `{ev.action_type}` | `{ev.outcome}` | "
            f"`{ev.evidence_hash}` |"
        )

    if report.skipped:
        lines.extend(["", "## Skipped Files", ""])
        for sk in report.skipped:
            lines.append(f"- `{sk.filename}`: {sk.reason}")

    return "\n".join(lines) + "\n"


def write_reports(
    report: AuditRunReport,
    *,
    json_out: Path | None = None,
    md_out: Path | None = None,
) -> None:
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_markdown(report), encoding="utf-8")
