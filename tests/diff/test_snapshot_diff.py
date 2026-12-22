"""Tests for Before/After remediation diffing and exact Decimal score deltas."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

from seralis.cli import main, run_audit_path
from seralis.diff import compare_reports, compute_hygiene_score

BEFORE_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737"
AFTER_DIR = Path(__file__).resolve().parents[1] / "fixtures" / "rfc5737_hardened"


def test_before_after_diff_uses_decimal_and_tracks_all_resolved_findings() -> None:
    before = run_audit_path(BEFORE_DIR)
    after = run_audit_path(AFTER_DIR)

    diff = compare_reports(before, after)

    assert isinstance(diff.score_before, Decimal)
    assert isinstance(diff.score_after, Decimal)
    assert isinstance(diff.score_delta, Decimal)
    assert diff.score_before == compute_hygiene_score(before)
    assert diff.score_after == Decimal("100.00")
    assert diff.score_delta > Decimal("0.00")
    assert len(diff.resolved) == before.summary.audit_findings_count
    assert len(diff.persistent) == 0
    assert len(diff.introduced) == 0


def test_cli_diff_subcommand_writes_json_and_markdown(tmp_path: Path) -> None:
    json_out = tmp_path / "diff.json"
    md_out = tmp_path / "diff.md"

    rc = main(
        [
            "diff",
            str(BEFORE_DIR),
            str(AFTER_DIR),
            "--json-out",
            str(json_out),
            "--md-out",
            str(md_out),
        ]
    )

    assert rc == 0
    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert Decimal(str(payload["score_after"])) == Decimal("100.00")
    assert len(payload["resolved"]) >= 16
    assert len(payload["introduced"]) == 0

    md_text = md_out.read_text(encoding="utf-8")
    assert "# Seralis Remediation Diff Report (Before vs After)" in md_text
    assert "Resolved Findings" in md_text
