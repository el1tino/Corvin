"""let logout and password resets end every session of a user

Revision ID: 0004_user_session_version
Revises: 0003_deadline_reminders
Create Date: 2026-12-16 00:00:00

"""

import sqlalchemy as sa
from alembic import op

revision = "0004_user_session_version"
down_revision = "0003_deadline_reminders"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing tokens carry no version and count as 0, so nobody is logged
    # out by the upgrade itself.
    op.add_column("users", sa.Column("session_version", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    op.drop_column("users", "session_version")
