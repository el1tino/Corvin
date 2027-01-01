"""the review after a major incident

Revision ID: 0031_post_incident_review
Revises: 0030_uk_form
Create Date: 2027-01-01 06:00:00

What came out of the review that DORA Article 13(2) asks for, or where it is
kept. Empty until someone fills it in.
"""

import sqlalchemy as sa
from alembic import op

revision = "0031_post_incident_review"
down_revision = "0030_uk_form"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("post_incident_review", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("post_incident_review")
