"""reliable reminders: per-channel deliveries, acknowledgement and job leases

Revision ID: 0017_reliable_reminders
Revises: 0016_signed_webhooks
Create Date: 2026-12-19 00:00:00

Brief item H3: a reminder becomes the intent to notify, with its message
(subject, body) and one notification_deliveries row per audience and
channel, each retried on its own; it stays open until a person acknowledges
it (acknowledged_at, acknowledged_by_id) or what it warned about is settled
(resolved_at). job_leases lets only one process run the reminder or the
checkpoint job at a time.

Existing data: nothing is rewritten. Reminders sent before this keep their
rows and the channels they were delivered by; with no subject they count
as delivered history, never as open, so they neither escalate nor ask to be
acknowledged. A deadline that got a "due_soon" reminder before the upgrade
can get the new stage's reminder once more after it.
"""

import sqlalchemy as sa
from alembic import op

revision = "0017_reliable_reminders"
down_revision = "0016_signed_webhooks"
branch_labels = None
depends_on = None

_REMINDER_COLUMNS = ("subject", "body", "acknowledged_at", "acknowledged_by_id", "resolved_at")


def upgrade() -> None:
    with op.batch_alter_table("deadline_reminders") as batch:
        batch.add_column(sa.Column("subject", sa.Text(), nullable=True))
        batch.add_column(sa.Column("body", sa.Text(), nullable=True))
        batch.add_column(sa.Column("acknowledged_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("acknowledged_by_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_foreign_key(
            "fk_deadline_reminders_acknowledged_by_id_users", "users", ["acknowledged_by_id"], ["id"]
        )

    op.create_table(
        "notification_deliveries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("reminder_id", sa.String(length=36), nullable=False),
        sa.Column("audience", sa.String(length=20), nullable=False),
        sa.Column("channel", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("claimed_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=False),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["reminder_id"], ["deadline_reminders.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("reminder_id", "audience", "channel", name="uq_notification_delivery"),
    )
    op.create_index("ix_notification_deliveries_reminder_id", "notification_deliveries", ["reminder_id"])
    op.create_index(
        "ix_notification_deliveries_status_next_attempt_at",
        "notification_deliveries",
        ["status", "next_attempt_at"],
    )

    op.create_table(
        "job_leases",
        sa.Column("name", sa.String(length=50), nullable=False),
        sa.Column("holder", sa.String(length=100), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("name"),
    )


def downgrade() -> None:
    op.drop_table("job_leases")
    op.drop_index("ix_notification_deliveries_status_next_attempt_at", table_name="notification_deliveries")
    op.drop_index("ix_notification_deliveries_reminder_id", table_name="notification_deliveries")
    op.drop_table("notification_deliveries")
    with op.batch_alter_table("deadline_reminders") as batch:
        batch.drop_constraint("fk_deadline_reminders_acknowledged_by_id_users", type_="foreignkey")
        for name in reversed(_REMINDER_COLUMNS):
            batch.drop_column(name)
