"""gate intake, approval, and export record tables

Revision ID: 0003_gate_tables
Revises: 0002_finding_category
Create Date: 2026-12-20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_gate_tables"
down_revision: str | None = "0002_finding_category"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "gate_intakes",
        sa.Column("gate_id", sa.String(length=128), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("artifact_id", sa.String(length=128), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("state", sa.String(length=24), nullable=False),
        sa.Column("policy_id", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("decision_id", sa.String(length=128), nullable=True),
        sa.Column("approval_id", sa.String(length=128), nullable=True),
        sa.Column("import_context_json", sa.JSON(), nullable=False),
        sa.Column("checks_completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("policy_evaluated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["artifacts.artifact_id"],
            name=op.f("fk_gate_intakes_artifact_id_artifacts"),
        ),
        sa.ForeignKeyConstraint(
            ["decision_id"],
            ["policy_decisions.decision_id"],
            name=op.f("fk_gate_intakes_decision_id_policy_decisions"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("gate_id", name=op.f("pk_gate_intakes")),
    )
    op.create_index(
        op.f("ix_gate_intakes_artifact_sha256"), "gate_intakes", ["artifact_sha256"], unique=False
    )
    op.create_index(op.f("ix_gate_intakes_state"), "gate_intakes", ["state"], unique=False)
    op.create_table(
        "gate_approvals",
        sa.Column("approval_id", sa.String(length=128), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("gate_id", sa.String(length=128), nullable=False),
        sa.Column("artifact_id", sa.String(length=128), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("decision_id", sa.String(length=128), nullable=False),
        sa.Column("policy_outcome", sa.String(length=24), nullable=False),
        sa.Column("evidence_digest", sa.String(length=64), nullable=False),
        sa.Column("evidence_refs_json", sa.JSON(), nullable=False),
        sa.Column("approver", sa.String(length=256), nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column("rationale", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("invalidated_reason", sa.Text(), nullable=True),
        sa.Column("invalidated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["artifacts.artifact_id"],
            name=op.f("fk_gate_approvals_artifact_id_artifacts"),
        ),
        sa.ForeignKeyConstraint(
            ["decision_id"],
            ["policy_decisions.decision_id"],
            name=op.f("fk_gate_approvals_decision_id_policy_decisions"),
        ),
        sa.ForeignKeyConstraint(
            ["gate_id"],
            ["gate_intakes.gate_id"],
            name=op.f("fk_gate_approvals_gate_id_gate_intakes"),
        ),
        sa.PrimaryKeyConstraint("approval_id", name=op.f("pk_gate_approvals")),
    )
    op.create_index(
        op.f("ix_gate_approvals_artifact_sha256"),
        "gate_approvals",
        ["artifact_sha256"],
        unique=False,
    )
    op.create_index(op.f("ix_gate_approvals_gate_id"), "gate_approvals", ["gate_id"], unique=False)
    op.create_table(
        "export_records",
        sa.Column("export_id", sa.String(length=128), nullable=False),
        sa.Column("schema_version", sa.String(length=16), nullable=False),
        sa.Column("gate_id", sa.String(length=128), nullable=False),
        sa.Column("artifact_id", sa.String(length=128), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("approval_id", sa.String(length=128), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column("signature_sha256", sa.String(length=64), nullable=False),
        sa.Column("in_toto_statement_sha256", sa.String(length=64), nullable=False),
        sa.Column("in_toto_signature_sha256", sa.String(length=64), nullable=False),
        sa.Column("signer_certificate_sha256", sa.String(length=64), nullable=False),
        sa.Column("signature_algorithm", sa.String(length=128), nullable=False),
        sa.Column("tool_name", sa.String(length=128), nullable=False),
        sa.Column("tool_version", sa.String(length=256), nullable=False),
        sa.Column("included_files_json", sa.JSON(), nullable=False),
        sa.Column("destination", sa.String(length=512), nullable=False),
        sa.Column("purpose", sa.String(length=512), nullable=False),
        sa.Column("export_context_json", sa.JSON(), nullable=False),
        sa.Column("exported_by", sa.String(length=128), nullable=False),
        sa.Column("exported_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("storage_key", sa.String(length=1024), nullable=False),
        sa.ForeignKeyConstraint(
            ["approval_id"],
            ["gate_approvals.approval_id"],
            name=op.f("fk_export_records_approval_id_gate_approvals"),
        ),
        sa.ForeignKeyConstraint(
            ["artifact_id"],
            ["artifacts.artifact_id"],
            name=op.f("fk_export_records_artifact_id_artifacts"),
        ),
        sa.ForeignKeyConstraint(
            ["gate_id"],
            ["gate_intakes.gate_id"],
            name=op.f("fk_export_records_gate_id_gate_intakes"),
        ),
        sa.PrimaryKeyConstraint("export_id", name=op.f("pk_export_records")),
    )
    op.create_index(
        op.f("ix_export_records_artifact_sha256"),
        "export_records",
        ["artifact_sha256"],
        unique=False,
    )
    op.create_index(op.f("ix_export_records_gate_id"), "export_records", ["gate_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_export_records_gate_id"), table_name="export_records")
    op.drop_index(op.f("ix_export_records_artifact_sha256"), table_name="export_records")
    op.drop_table("export_records")
    op.drop_index(op.f("ix_gate_approvals_gate_id"), table_name="gate_approvals")
    op.drop_index(op.f("ix_gate_approvals_artifact_sha256"), table_name="gate_approvals")
    op.drop_table("gate_approvals")
    op.drop_index(op.f("ix_gate_intakes_state"), table_name="gate_intakes")
    op.drop_index(op.f("ix_gate_intakes_artifact_sha256"), table_name="gate_intakes")
    op.drop_table("gate_intakes")
