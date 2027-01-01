"""a later day for the UK final report

Revision ID: 0029_uk_final_report
Revises: 0028_uk_firm
Create Date: 2027-01-01 03:00:00

The day a second person agreed to when the final report on an operational
incident can't be sent within 30 working days (FCA SUP 15.18.9R, PRA
Regulatory Reporting 25.4). Empty means it can.
"""

import sqlalchemy as sa
from alembic import op

revision = "0029_uk_final_report"
down_revision = "0028_uk_firm"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("uk_final_expected_on", sa.Date(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("uk_final_expected_on")
