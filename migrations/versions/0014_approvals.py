"""second-person checks on decisions

Revision ID: 0014_approvals
Revises: 0013_decision_review
Create Date: 2026-12-18 00:00:00

Brief item C6: a "not reportable" decision on an incident that meets part
of a criterion, and the other decisions that can hide an obligation, get a
second person's check, or are settled by one person on the emergency path.

Existing data: no decision made before this migration has a check, and
none is created for them: they stand as they were made. The table starts
empty.
"""

import sqlalchemy as sa
from alembic import op

revision = "0014_approvals"
down_revision = "0013_decision_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "approvals",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(length=40), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("incident_id", sa.String(length=36), sa.ForeignKey("incidents.id"), nullable=True),
        sa.Column("subject_id", sa.String(length=36), nullable=True),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("requested_by_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("emergency_by_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("emergency_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("emergency_reason", sa.Text(), nullable=True),
        sa.Column("decided_by_id", sa.String(length=36), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_note", sa.Text(), nullable=True),
    )
    op.create_index("ix_approvals_incident_id", "approvals", ["incident_id"])


def downgrade() -> None:
    op.drop_index("ix_approvals_incident_id", table_name="approvals")
    op.drop_table("approvals")
