"""record which regimes apply to the entity, and on each run which ones it evaluated

Revision ID: 0007_applicability
Revises: 0006_draft_polish_review
Create Date: 2026-12-17 00:00:00

"""

import sqlalchemy as sa
from alembic import op

revision = "0007_applicability"
down_revision = "0006_draft_polish_review"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing data: an existing configuration gets an empty entity type and
    # no regimes, which means "not set": every framework is still evaluated,
    # as before, with a warning. Existing runs keep a NULL applicability.
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("entity_type", sa.String(length=40), server_default="", nullable=False))
        batch.add_column(sa.Column("regimes", sa.JSON(), server_default="[]", nullable=False))
        batch.add_column(sa.Column("nis2_override_reason", sa.String(length=500), server_default="", nullable=False))
    with op.batch_alter_table("classification_runs") as batch:
        batch.add_column(sa.Column("applicability", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("classification_runs") as batch:
        batch.drop_column("applicability")
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("nis2_override_reason")
        batch.drop_column("regimes")
        batch.drop_column("entity_type")
