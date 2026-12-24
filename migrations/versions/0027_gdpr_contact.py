"""the data protection officer's contact in Settings

Revision ID: 0027_gdpr_contact
Revises: 0026_dora_form
Create Date: 2026-12-23 16:00:00

GDPR Article 33(3)(b) puts it on every breach notification and Article 34(2)
on every notice to the people affected. Starts empty.
"""

import sqlalchemy as sa
from alembic import op

revision = "0027_gdpr_contact"
down_revision = "0026_dora_form"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("gdpr_dpo_contact", sa.String(200), nullable=False, server_default=""))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("gdpr_dpo_contact")
