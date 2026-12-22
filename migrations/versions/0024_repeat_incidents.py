"""combined incidents from the repeat check, and who is exempt from it

Revision ID: 0024_repeat_incidents
Revises: 0023_root_cause
Create Date: 2026-12-22 06:30:00

`incidents.combines` lists the incidents a combined one counts together
(Delegated Regulation 2024/1772 Article 8(2)); it is empty on every incident
there is. `customer_config.repeats_exempt` starts as no: an admin says so if
the organisation is a microenterprise or under DORA Article 16(1).
"""

import sqlalchemy as sa
from alembic import op

revision = "0024_repeat_incidents"
down_revision = "0023_root_cause"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("combines", sa.JSON(), nullable=True))
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("repeats_exempt", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("repeats_exempt")
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("combines")
