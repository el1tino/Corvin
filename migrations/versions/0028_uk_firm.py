"""what a UK firm says about itself in Settings

Revision ID: 0028_uk_firm
Revises: 0027_gdpr_contact
Create Date: 2027-01-01 01:00:00

Whether it provides payment services, and whether the PRA also asks it about
the stability of the UK financial system (app/laws.py). Both start as no and
mean nothing for an entity of any other type.
"""

import sqlalchemy as sa
from alembic import op

revision = "0028_uk_firm"
down_revision = "0027_gdpr_contact"
branch_labels = None
depends_on = None

_COLUMNS = ("uk_payment_services", "uk_financial_stability")


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        for name in _COLUMNS:
            batch.add_column(sa.Column(name, sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        for name in _COLUMNS:
            batch.drop_column(name)
