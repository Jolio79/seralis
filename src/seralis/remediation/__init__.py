"""Vendor CLI remediation & rollback generator (SG-04)."""

from __future__ import annotations

from seralis.remediation.generator import build_remediation_plan, classify_remediation_risk

__all__ = ["build_remediation_plan", "classify_remediation_risk"]
