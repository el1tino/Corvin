"""drop customer_config.hosting_region

Revision ID: 0021_drop_hosting_region
Revises: 0020_erasable_content
Create Date: 2026-12-22 00:00:00

The Settings page showed this column as "Hosting region". Nothing ever set
it to anything but its default, "EU", whatever HOSTING_REGION said, so the
page made a claim nobody had checked. The setting and the column go; the
downgrade brings the column back with the same default.
"""

import sqlalchemy as sa
from alembic import op

revision = "0021_drop_hosting_region"
down_revision = "0020_erasable_content"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("hosting_region")


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("hosting_region", sa.String(length=50), nullable=False, server_default="EU"))
