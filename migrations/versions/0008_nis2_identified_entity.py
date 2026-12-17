"""record whether the entity is identified under NIS2 Article 3 (no weekend relief, 2025/301 Article 5(5))

Revision ID: 0008_nis2_identified_entity
Revises: 0007_applicability
Create Date: 2026-12-17 00:00:00

"""

import sqlalchemy as sa
from alembic import op

revision = "0008_nis2_identified_entity"
down_revision = "0007_applicability"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing data: not identified. Whether DORA deadlines move at weekends
    # then follows the entity type; with no entity type set they never move.
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(
            sa.Column("nis2_identified_entity", sa.Boolean(), server_default=sa.false(), nullable=False)
        )


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("nis2_identified_entity")
