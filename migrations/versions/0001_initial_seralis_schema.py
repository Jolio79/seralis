"""Initial Seralis v1 canonical schema (UUIDv7, auditor/client orgs, kek_version, SHA-256 chain).

Revision ID: 0001_initial_seralis_schema
Revises:
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0001_initial_seralis_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("slug", sa.String(128), unique=True, nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("metadata_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("role IN ('auditor', 'client')", name="ck_organizations_role"),
    )

    op.create_table(
        "projects",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "auditor_org_id",
            sa.String(36),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column(
            "client_org_id",
            sa.String(36),
            sa.ForeignKey("organizations.id"),
            nullable=False,
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("policy_ref", sa.String(128), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "artifacts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("filename", sa.String(255), nullable=False),
        sa.Column("sha256_hash", sa.String(80), nullable=False),
        sa.Column("kek_version", sa.String(32), nullable=False, server_default="v1"),
        sa.Column("storage_ref", sa.Text(), nullable=True),
        sa.Column("purged_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "audit_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "project_id",
            sa.String(36),
            sa.ForeignKey("projects.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("idempotency_key", sa.String(128), unique=True, nullable=True),
        sa.Column("actor_identity", sa.String(255), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="completed"),
        sa.Column("pqc_score", sa.Numeric(5, 2), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed', 'purged')",
            name="ck_audit_runs_status",
        ),
    )

    op.create_table(
        "assets",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("org_id", sa.String(36), sa.ForeignKey("organizations.id"), nullable=True),
        sa.Column("external_id", sa.String(255), unique=True, nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("asset_type", sa.String(64), nullable=False),
        sa.Column("vendor", sa.String(128), nullable=True),
        sa.Column("model", sa.String(128), nullable=True),
        sa.Column("os_version", sa.String(128), nullable=True),
        sa.Column("mgmt_ip", sa.String(64), nullable=True),
        sa.Column("metadata_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
    )

    op.create_table(
        "audit_findings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "asset_id",
            sa.String(36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            sa.String(36),
            sa.ForeignKey("audit_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("rule_id", sa.String(64), nullable=False),
        sa.Column("category", sa.String(64), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("evidence_level", sa.String(16), nullable=False, server_default="observed"),
        sa.Column("evidence_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "detected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_audit_findings_severity",
        ),
        sa.CheckConstraint(
            "evidence_level IN ('observed', 'inferred', 'unknown')",
            name="ck_audit_findings_evidence_level",
        ),
    )

    op.create_table(
        "crypto_findings",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "asset_id",
            sa.String(36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "run_id",
            sa.String(36),
            sa.ForeignKey("audit_runs.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("protocol", sa.String(64), nullable=False),
        sa.Column("algorithm", sa.String(128), nullable=False),
        sa.Column("key_size_bits", sa.Integer(), nullable=True),
        sa.Column("pqc_status", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("evidence_level", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("pqc_deprecated_after", sa.Date(), nullable=True),
        sa.Column("pqc_disallowed_after", sa.Date(), nullable=True),
        sa.Column("pqc_reference", sa.String(128), nullable=True),
        sa.Column("raw_evidence_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.Column(
            "detected_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "pqc_status IN ('quantum_vulnerable', 'hybrid_transition', 'pqc_ready', 'unknown')",
            name="ck_crypto_findings_pqc_status",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_crypto_findings_severity",
        ),
        sa.CheckConstraint(
            "evidence_level IN ('observed', 'inferred', 'unknown')",
            name="ck_crypto_findings_evidence_level",
        ),
    )

    op.create_table(
        "audit_log",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column(
            "event_time",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("actor_identity", sa.String(255), nullable=False),
        sa.Column("policy_ref", sa.String(128), nullable=False),
        sa.Column("action_type", sa.String(64), nullable=False),
        sa.Column("target_ref", sa.String(255), nullable=True),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("evidence_hash", sa.String(80), nullable=False),
        sa.Column("prev_hash", sa.String(80), nullable=True),
        sa.Column("entry_hash", sa.String(80), nullable=False),
        sa.Column("sig_alg", sa.String(64), nullable=False, server_default="sha256-chain-v1"),
        sa.Column("schema_version", sa.String(16), nullable=False, server_default="1.0"),
        sa.Column("details_json", sa.JSON(), nullable=False, server_default="{}"),
        sa.CheckConstraint(
            "outcome IN ('allowed', 'denied', 'dry_run_ok', 'failed')",
            name="ck_audit_log_outcome",
        ),
    )

    op.create_index("idx_audit_findings_asset", "audit_findings", ["asset_id"])
    op.create_index("idx_audit_findings_sev", "audit_findings", ["severity"])
    op.create_index("idx_crypto_findings_asset", "crypto_findings", ["asset_id"])
    op.create_index("idx_crypto_findings_disallowed", "crypto_findings", ["pqc_disallowed_after"])
    op.create_index("idx_audit_log_time", "audit_log", ["event_time"])


def downgrade() -> None:
    op.drop_index("idx_audit_log_time", table_name="audit_log")
    op.drop_index("idx_crypto_findings_disallowed", table_name="crypto_findings")
    op.drop_index("idx_crypto_findings_asset", table_name="crypto_findings")
    op.drop_index("idx_audit_findings_sev", table_name="audit_findings")
    op.drop_index("idx_audit_findings_asset", table_name="audit_findings")
    op.drop_table("audit_log")
    op.drop_table("crypto_findings")
    op.drop_table("audit_findings")
    op.drop_table("assets")
    op.drop_table("audit_runs")
    op.drop_table("artifacts")
    op.drop_table("projects")
    op.drop_table("organizations")
