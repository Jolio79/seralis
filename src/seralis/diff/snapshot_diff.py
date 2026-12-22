"""Before/After audit snapshot comparator using exact Decimal scoring."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path

from pydantic import BaseModel, Field

from seralis.domain import AuditFinding, Severity
from seralis.reporting.executive import AuditRunReport

_SEVERITY_PENALTY: dict[Severity, Decimal] = {
    "critical": Decimal("20.00"),
    "high": Decimal("10.00"),
    "medium": Decimal("5.00"),
    "low": Decimal("2.00"),
    "info": Decimal("0.00"),
}

_ZERO = Decimal("0.00")
_HUNDRED = Decimal("100.00")


class FindingDelta(BaseModel):
    rule_id: str
    asset_external_id: str
    severity: Severity
    title: str


class AuditDiffReport(BaseModel):
    score_before: Decimal
    score_after: Decimal
    score_delta: Decimal
    pqc_vulnerable_before: int
    pqc_vulnerable_after: int
    pqc_delta: int
    resolved: list[FindingDelta] = Field(default_factory=list)
    introduced: list[FindingDelta] = Field(default_factory=list)
    persistent: list[FindingDelta] = Field(default_factory=list)


def compute_hygiene_score(report: AuditRunReport) -> Decimal:
    """Compute a deterministic 0.00–100.00 Decimal security hygiene score across audited assets."""
    assets_count = max(report.summary.assets_count, 1)
    total_penalty = _ZERO
    for res in report.results:
        for finding in res.audit_findings:
            total_penalty += _SEVERITY_PENALTY[finding.severity]
    avg_penalty = (total_penalty / Decimal(assets_count)).quantize(Decimal("0.01"))
    score = _HUNDRED - avg_penalty
    if score < _ZERO:
        return _ZERO
    if score > _HUNDRED:
        return _HUNDRED
    return score.quantize(Decimal("0.01"))


def _finding_key(finding: AuditFinding) -> tuple[str, str, str]:
    return (finding.asset_external_id, finding.rule_id, finding.severity)


def _index_findings(report: AuditRunReport) -> dict[tuple[str, str, str], FindingDelta]:
    indexed: dict[tuple[str, str, str], FindingDelta] = {}
    for res in report.results:
        for f in res.audit_findings:
            indexed[_finding_key(f)] = FindingDelta(
                rule_id=f.rule_id,
                asset_external_id=f.asset_external_id,
                severity=f.severity,
                title=f.title,
            )
    return indexed


def compare_reports(before: AuditRunReport, after: AuditRunReport) -> AuditDiffReport:
    """Compare two AuditRunReports (Before vs After hardening) with exact Decimal deltas."""
    score_before = compute_hygiene_score(before)
    score_after = compute_hygiene_score(after)
    score_delta = (score_after - score_before).quantize(Decimal("0.01"))

    before_map = _index_findings(before)
    after_map = _index_findings(after)

    resolved = [before_map[k] for k in sorted(before_map.keys() - after_map.keys())]
    introduced = [after_map[k] for k in sorted(after_map.keys() - before_map.keys())]
    persistent = [after_map[k] for k in sorted(before_map.keys() & after_map.keys())]

    pqc_before = before.summary.pqc_vulnerable_count
    pqc_after = after.summary.pqc_vulnerable_count

    return AuditDiffReport(
        score_before=score_before,
        score_after=score_after,
        score_delta=score_delta,
        pqc_vulnerable_before=pqc_before,
        pqc_vulnerable_after=pqc_after,
        pqc_delta=pqc_after - pqc_before,
        resolved=resolved,
        introduced=introduced,
        persistent=persistent,
    )


def render_diff_markdown(diff: AuditDiffReport) -> str:
    sign = "+" if diff.score_delta >= _ZERO else ""
    lines = [
        "# Seralis Remediation Diff Report (Before vs After)",
        "",
        "| Metric | Before | After | Delta |",
        "| :--- | :---: | :---: | :---: |",
        f"| Hygiene Score (0–100) | {diff.score_before} | {diff.score_after} "
        f"| {sign}{diff.score_delta} |",
        f"| PQC Vulnerable Items | {diff.pqc_vulnerable_before} | {diff.pqc_vulnerable_after} "
        f"| {diff.pqc_delta:+d} |",
        f"| Resolved Findings | — | — | {len(diff.resolved)} |",
        f"| Persistent Findings | — | — | {len(diff.persistent)} |",
        f"| Introduced Regressions | — | — | {len(diff.introduced)} |",
        "",
    ]
    if diff.resolved:
        lines.extend(["## Resolved Findings", ""])
        for item in diff.resolved:
            lines.append(
                f"- **[{item.severity.upper()}]** `{item.rule_id}` on `{item.asset_external_id}`: "
                f"{item.title}"
            )
        lines.append("")
    if diff.introduced:
        lines.extend(["## Introduced Regressions", ""])
        for item in diff.introduced:
            lines.append(
                f"- **[{item.severity.upper()}]** `{item.rule_id}` on `{item.asset_external_id}`: "
                f"{item.title}"
            )
        lines.append("")
    return "\n".join(lines) + "\n"


def write_diff_reports(
    diff: AuditDiffReport,
    *,
    json_out: Path | None = None,
    md_out: Path | None = None,
) -> None:
    if json_out is not None:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(diff.model_dump_json(indent=2) + "\n", encoding="utf-8")
    if md_out is not None:
        md_out.parent.mkdir(parents=True, exist_ok=True)
        md_out.write_text(render_diff_markdown(diff), encoding="utf-8")
