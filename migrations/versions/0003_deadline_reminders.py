"""remember which deadline reminders were sent

Revision ID: 0003_deadline_reminders
Revises: 0002_draft_submitted_at
Create Date: 2026-12-16 00:00:00

"""

import sqlalchemy as sa
from alembic import op

revision = "0003_deadline_reminders"
down_revision = "0002_draft_submitted_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "deadline_reminders",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("incident_id", sa.String(length=36), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("framework", sa.String(length=20), nullable=False),
        sa.Column("milestone", sa.String(length=100), nullable=False),
        sa.Column("kind", sa.String(length=20), nullable=False),
        sa.Column("due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("channels", sa.JSON(), nullable=False),
        sa.UniqueConstraint("incident_id", "framework", "milestone", "kind", "due_at", name="uq_deadline_reminder"),
    )
    op.create_index("ix_deadline_reminders_incident_id", "deadline_reminders", ["incident_id"])


def downgrade() -> None:
    op.drop_index("ix_deadline_reminders_incident_id", table_name="deadline_reminders")
    op.drop_table("deadline_reminders")
