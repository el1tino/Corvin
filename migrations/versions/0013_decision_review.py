"""a review of the confirmed decision after a material change to the facts

Revision ID: 0013_decision_review
Revises: 0012_regulatory_profile
Create Date: 2026-12-18 00:00:00

Brief item C3: a material change to the facts of a confirmed incident opens
a review with its own clock, and a repeat alert's facts wait as a proposal
for a person to accept or reject.

Existing data: no incident has an open review or a proposal, so every new
column starts NULL. Nothing is backfilled.
"""

import sqlalchemy as sa
from alembic import op

revision = "0013_decision_review"
down_revision = "0012_regulatory_profile"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("review_opened_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("review_due_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("review_reasons", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("fact_proposal", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("fact_proposal")
        batch.drop_column("review_reasons")
        batch.drop_column("review_due_at")
        batch.drop_column("review_opened_at")
