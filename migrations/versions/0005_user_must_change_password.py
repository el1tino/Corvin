"""make passwords set by an admin one-time: the user picks their own at next sign-in

Revision ID: 0005_user_must_change_password
Revises: 0004_user_session_version
Create Date: 2026-12-17 00:00:00

"""

import sqlalchemy as sa
from alembic import op

revision = "0005_user_must_change_password"
down_revision = "0004_user_session_version"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Existing accounts keep the password they have.
    op.add_column(
        "users",
        sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default=sa.false()),
    )


def downgrade() -> None:
    op.drop_column("users", "must_change_password")
