"""MAS's Incident Reporting Template

Revision ID: 0034_mas_form
Revises: 0033_mas_deadlines
Create Date: 2027-01-02 00:30:00

What a person answers on MAS's form about an incident. Empty until someone
fills it in; the firm's own details are in Settings already.
"""

import sqlalchemy as sa
from alembic import op

revision = "0034_mas_form"
down_revision = "0033_mas_deadlines"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("mas_form", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("mas_form")
