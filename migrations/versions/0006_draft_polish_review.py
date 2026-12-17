"""require a named person to accept AI-polished draft text before export

Revision ID: 0006_draft_polish_review
Revises: 0005_user_must_change_password
Create Date: 2026-12-17 00:00:00

"""

import sqlalchemy as sa
from alembic import op

revision = "0006_draft_polish_review"
down_revision = "0005_user_must_change_password"
branch_labels = None
depends_on = None

DETERMINISTIC_MODEL_LABEL = "deterministic-template"


def upgrade() -> None:
    with op.batch_alter_table("drafts") as batch:
        batch.add_column(sa.Column("deterministic_content", sa.Text(), nullable=True))
        batch.add_column(sa.Column("polish_review", sa.String(length=20), nullable=True))
        batch.add_column(sa.Column("polish_accepted_by_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("polish_accepted_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_foreign_key(
            "fk_drafts_polish_accepted_by_id_users", "users", ["polish_accepted_by_id"], ["id"]
        )

    # Existing data: a model-polished draft that has not been submitted
    # predates the polish checks, so nobody has accepted it. It waits for a
    # person like a new one does (there is no stored template text to diff
    # against). Template-only drafts and drafts already submitted need nothing.
    drafts = sa.table(
        "drafts",
        sa.column("model_used", sa.String),
        sa.column("submitted_at", sa.DateTime(timezone=True)),
        sa.column("polish_review", sa.String),
    )
    op.execute(
        drafts.update()
        .where(drafts.c.model_used != DETERMINISTIC_MODEL_LABEL)
        .where(drafts.c.model_used != "")
        .where(drafts.c.submitted_at.is_(None))
        .values(polish_review="pending")
    )


def downgrade() -> None:
    with op.batch_alter_table("drafts") as batch:
        batch.drop_constraint("fk_drafts_polish_accepted_by_id_users", type_="foreignkey")
        batch.drop_column("polish_accepted_at")
        batch.drop_column("polish_accepted_by_id")
        batch.drop_column("polish_review")
        batch.drop_column("deterministic_content")
