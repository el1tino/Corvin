"""drop customer_config.allow_non_eu_llm

Revision ID: 0022_drop_ai_consent
Revises: 0021_drop_hosting_region
Create Date: 2026-12-22 03:00:00

AI rewording of drafts is gone, and with it the admin's consent to send
incident data to an AI outside the EU. Who gave or withdrew that consent
stays in the audit trail. The drafts table keeps every column: they hold
what an AI once wrote and who accepted it. The downgrade brings the consent
back as not given.
"""

import sqlalchemy as sa
from alembic import op

revision = "0022_drop_ai_consent"
down_revision = "0021_drop_hosting_region"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("allow_non_eu_llm")


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("allow_non_eu_llm", sa.Boolean(), nullable=False, server_default=sa.false()))
