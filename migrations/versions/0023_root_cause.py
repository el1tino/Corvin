"""record what caused an incident when it is closed

Revision ID: 0023_root_cause
Revises: 0022_drop_ai_consent
Create Date: 2026-12-22 05:30:00

Closing an incident now takes a root cause from a fixed list. Incidents
closed before this have none, and stay without one: nothing here guesses it.
"""

import sqlalchemy as sa
from alembic import op

revision = "0023_root_cause"
down_revision = "0022_drop_ai_consent"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("root_cause", sa.String(length=40), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("root_cause")
