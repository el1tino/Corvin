"""warnings about the rules, shown on every incident they affect

Revision ID: 0025_rule_warnings
Revises: 0024_repeat_incidents
Create Date: 2026-12-22 08:30:00

`customer_config.rule_warnings` holds at most one warning per regime, posted
by a person on the Rules page. It starts empty.
"""

import sqlalchemy as sa
from alembic import op

revision = "0025_rule_warnings"
down_revision = "0024_repeat_incidents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("rule_warnings", sa.JSON(), nullable=False, server_default="{}"))


def downgrade() -> None:
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("rule_warnings")
