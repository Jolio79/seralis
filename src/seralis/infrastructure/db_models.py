"""SQLAlchemy 2.x schema metadata for Seralis v1 (PostgreSQL 16 + Alembic)."""

from __future__ import annotations

from sqlalchemy import (
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    Numeric,
    String,
    Table,
    Text,
    func,
)
from sqlalchemy.types import JSON

metadata = MetaData()

organizations = Table(
    "organizations",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("slug", String(128), unique=True, nullable=False),
    Column("name", String(255), nullable=False),
    Column("role", String(16), nullable=False),
    Column("metadata_json", JSON, nullable=False, server_default="{}"),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint("role IN ('auditor', 'client')", name="ck_organizations_role"),
)

projects = Table(
    "projects",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("auditor_org_id", String(36), ForeignKey("organizations.id"), nullable=False),
    Column("client_org_id", String(36), ForeignKey("organizations.id"), nullable=False),
    Column("name", String(255), nullable=False),
    Column("policy_ref", String(128), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

artifacts = Table(
    "artifacts",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("project_id", String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
    Column("filename", String(255), nullable=False),
    Column("sha256_hash", String(80), nullable=False),
    Column("kek_version", String(32), nullable=False, server_default="v1"),
    Column("storage_ref", Text, nullable=True),
    Column("purged_at", DateTime(timezone=True), nullable=True),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

audit_runs = Table(
    "audit_runs",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("project_id", String(36), ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
    Column("idempotency_key", String(128), unique=True, nullable=True),
    Column("actor_identity", String(255), nullable=False),
    Column("status", String(32), nullable=False, server_default="completed"),
    Column("pqc_score", Numeric(5, 2), nullable=True),
    Column("started_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("finished_at", DateTime(timezone=True), nullable=True),
    CheckConstraint(
        "status IN ('queued', 'running', 'completed', 'failed', 'purged')",
        name="ck_audit_runs_status",
    ),
)

assets = Table(
    "assets",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("org_id", String(36), ForeignKey("organizations.id"), nullable=True),
    Column("external_id", String(255), unique=True, nullable=False),
    Column("name", String(255), nullable=False),
    Column("asset_type", String(64), nullable=False),
    Column("vendor", String(128), nullable=True),
    Column("model", String(128), nullable=True),
    Column("os_version", String(128), nullable=True),
    Column("mgmt_ip", String(64), nullable=True),
    Column("metadata_json", JSON, nullable=False, server_default="{}"),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
)

audit_findings = Table(
    "audit_findings",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("asset_id", String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
    Column("run_id", String(36), ForeignKey("audit_runs.id", ondelete="SET NULL"), nullable=True),
    Column("rule_id", String(64), nullable=False),
    Column("category", String(64), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("title", String(255), nullable=False),
    Column("description", Text, nullable=False),
    Column("remediation", Text, nullable=False),
    Column("evidence_level", String(16), nullable=False, server_default="observed"),
    Column("evidence_json", JSON, nullable=False, server_default="{}"),
    Column("detected_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint(
        "severity IN ('critical', 'high', 'medium', 'low', 'info')",
        name="ck_audit_findings_severity",
    ),
    CheckConstraint(
        "evidence_level IN ('observed', 'inferred', 'unknown')",
        name="ck_audit_findings_evidence_level",
    ),
)

crypto_findings = Table(
    "crypto_findings",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("asset_id", String(36), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False),
    Column("run_id", String(36), ForeignKey("audit_runs.id", ondelete="SET NULL"), nullable=True),
    Column("protocol", String(64), nullable=False),
    Column("algorithm", String(128), nullable=False),
    Column("key_size_bits", Integer, nullable=True),
    Column("pqc_status", String(32), nullable=False),
    Column("severity", String(16), nullable=False),
    Column("remediation", Text, nullable=False),
    Column("evidence_level", String(16), nullable=False, server_default="unknown"),
    Column("pqc_deprecated_after", Date, nullable=True),
    Column("pqc_disallowed_after", Date, nullable=True),
    Column("pqc_reference", String(128), nullable=True),
    Column("raw_evidence_json", JSON, nullable=False, server_default="{}"),
    Column("detected_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint(
        "pqc_status IN ('quantum_vulnerable', 'hybrid_transition', 'pqc_ready', 'unknown')",
        name="ck_crypto_findings_pqc_status",
    ),
    CheckConstraint(
        "severity IN ('critical', 'high', 'medium', 'low', 'info')",
        name="ck_crypto_findings_severity",
    ),
    CheckConstraint(
        "evidence_level IN ('observed', 'inferred', 'unknown')",
        name="ck_crypto_findings_evidence_level",
    ),
)

audit_log = Table(
    "audit_log",
    metadata,
    Column("id", String(36), primary_key=True),
    Column("event_time", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("actor_identity", String(255), nullable=False),
    Column("policy_ref", String(128), nullable=False),
    Column("action_type", String(64), nullable=False),
    Column("target_ref", String(255), nullable=True),
    Column("outcome", String(32), nullable=False),
    Column("evidence_hash", String(80), nullable=False),
    Column("prev_hash", String(80), nullable=True),
    Column("entry_hash", String(80), nullable=False),
    Column("sig_alg", String(64), nullable=False, server_default="sha256-chain-v1"),
    Column("schema_version", String(16), nullable=False, server_default="1.0"),
    Column("details_json", JSON, nullable=False, server_default="{}"),
    CheckConstraint(
        "outcome IN ('allowed', 'denied', 'dry_run_ok', 'failed')",
        name="ck_audit_log_outcome",
    ),
)

Index("idx_audit_findings_asset", audit_findings.c.asset_id)
Index("idx_audit_findings_sev", audit_findings.c.severity)
Index("idx_crypto_findings_asset", crypto_findings.c.asset_id)
Index("idx_crypto_findings_disallowed", crypto_findings.c.pqc_disallowed_after)
Index("idx_audit_log_time", audit_log.c.event_time)
