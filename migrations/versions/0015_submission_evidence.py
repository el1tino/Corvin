"""a recorded submission is evidence

Revision ID: 0015_submission_evidence
Revises: 0014_approvals
Create Date: 2026-12-18 00:00:00

Brief item H1: a draft is approved before it is sent; the record of the
sending keeps the time the authority shows, when it was recorded, the hash
of the file that was sent, the authority's reference or receipt, whether
that evidence is there, and the authority's answer. Per authority, the
settings say whether a reference is optional.

Existing data: nothing is rewritten. Drafts not yet sent stay as they are
and need an approval before they can be recorded as sent. Drafts already
recorded as sent keep their time and status; their evidence columns stay
empty, which reads as "recorded before evidence was kept". Every authority
starts with the reference required.
"""

import sqlalchemy as sa
from alembic import op

revision = "0015_submission_evidence"
down_revision = "0014_approvals"
branch_labels = None
depends_on = None

_AUTHORITY_FLAGS = ("dora_reference_optional", "nis2_reference_optional", "gdpr_reference_optional")


def upgrade() -> None:
    with op.batch_alter_table("drafts") as batch:
        batch.add_column(sa.Column("approved_by_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("submission_recorded_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("sent_file_sha256", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("sent_file_name", sa.String(length=200), nullable=True))
        batch.add_column(sa.Column("authority_reference", sa.String(length=200), nullable=True))
        batch.add_column(sa.Column("receipt_sha256", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("submission_verified", sa.Boolean(), nullable=True))
        batch.add_column(sa.Column("authority_answered_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("authority_note", sa.Text(), nullable=True))
        batch.create_foreign_key("fk_drafts_approved_by_id_users", "users", ["approved_by_id"], ["id"])
    with op.batch_alter_table("customer_config") as batch:
        for name in _AUTHORITY_FLAGS:
            batch.add_column(sa.Column(name, sa.Boolean(), server_default=sa.false(), nullable=False))


def downgrade() -> None:
    # The older code knows no approved, accepted or rejected status: an
    # approved draft goes back to edited, an answered one to submitted.
    drafts = sa.table("drafts", sa.column("status", sa.String))
    op.execute(drafts.update().where(drafts.c.status == "approved").values(status="edited"))
    op.execute(drafts.update().where(drafts.c.status.in_(("accepted", "rejected"))).values(status="submitted"))
    with op.batch_alter_table("customer_config") as batch:
        for name in reversed(_AUTHORITY_FLAGS):
            batch.drop_column(name)
    with op.batch_alter_table("drafts") as batch:
        batch.drop_constraint("fk_drafts_approved_by_id_users", type_="foreignkey")
        for name in (
            "authority_note",
            "authority_answered_at",
            "submission_verified",
            "receipt_sha256",
            "authority_reference",
            "sent_file_name",
            "sent_file_sha256",
            "submission_recorded_at",
            "approved_at",
            "approved_by_id",
        ):
            batch.drop_column(name)
