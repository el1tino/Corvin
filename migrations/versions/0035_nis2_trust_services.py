"""whether the organisation provides trust services

Revision ID: 0035_nis2_trust_services
Revises: 0034_mas_form
Create Date: 2027-01-02 12:00:00

Such an organisation has 24 hours instead of 72 for the NIS2 incident
notification when those services are affected (Article 23(4), last
subparagraph). It starts as no, so nothing changes until someone ticks it.
"""

import sqlalchemy as sa
from alembic import op

revision = "0035_nis2_trust_services"
down_revision = "0034_mas_form"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(
            sa.Column("nis2_trust_services", sa.Boolean(), nullable=False, server_default=sa.false())
        )


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("nis2_trust_services")
