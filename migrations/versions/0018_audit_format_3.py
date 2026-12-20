"""audit format 3: RFC 8785 and the hash algorithm named in every event

Revision ID: 0018_audit_format_3
Revises: 0017_reliable_reminders
Create Date: 2026-12-19 06:00:00

Brief item M1. New events are hashed in format 3 (RFC 8785 canonical
JSON, the format and algorithm inside what is hashed) and record their
algorithm in hash_alg.

Existing data: nothing is rewritten or re-hashed. Events written in formats
1 and 2 keep hash_alg NULL, which those formats define as SHA-256, and
still verify by their own formulas. Format 3 events chain onto them.
"""

import sqlalchemy as sa
from alembic import op

revision = "0018_audit_format_3"
down_revision = "0017_reliable_reminders"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("audit_events") as batch:
        batch.add_column(sa.Column("hash_alg", sa.String(length=20), nullable=True))


def downgrade() -> None:
    # Format 3 events written since the upgrade stay in the table but no
    # longer verify under the old code. Downgrade only to roll back a
    # failed deploy.
    with op.batch_alter_table("audit_events") as batch:
        batch.drop_column("hash_alg")
