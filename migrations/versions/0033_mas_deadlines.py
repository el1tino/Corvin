"""what MAS's deadlines run from

Revision ID: 0033_mas_deadlines
Revises: 0032_singapore_settings
Create Date: 2027-01-01 23:50:00

When the firm found out how serious an incident is, if later than detecting
it, and the later day that MAS allowed for the final report.
"""

import sqlalchemy as sa
from alembic import op

revision = "0033_mas_deadlines"
down_revision = "0032_singapore_settings"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("mas_discovered_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("mas_final_allowed_on", sa.Date(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("mas_final_allowed_on")
        batch.drop_column("mas_discovered_at")
