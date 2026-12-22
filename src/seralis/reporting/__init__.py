"""Reporting exports for Seralis (JSON, Markdown, and offline Typst PDF)."""

from __future__ import annotations

from seralis.reporting.executive import (
    SEVERITY_ORDER,
    AuditRunReport,
    AuditSummary,
    SkippedFile,
    build_report,
    render_markdown,
    write_reports,
)
from seralis.reporting.sla_pdf import (
    render_signed_sla_pdf_bytes,
    render_sla_telemetry_pdf,
)
from seralis.reporting.typst_renderer import DEFAULT_TYPST_TEMPLATE, render_pdf_typst

__all__ = [
    "render_signed_sla_pdf_bytes",
    "render_sla_telemetry_pdf",
    "DEFAULT_TYPST_TEMPLATE",
    "SEVERITY_ORDER",
    "AuditRunReport",
    "AuditSummary",
    "SkippedFile",
    "build_report",
    "render_markdown",
    "render_pdf_typst",
    "write_reports",
]
