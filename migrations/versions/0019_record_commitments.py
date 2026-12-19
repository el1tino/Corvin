"""record commitments: a hash key per incident

Revision ID: 0019_record_commitments
Revises: 0018_audit_format_3
Create Date: 2026-12-19 07:00:00

Brief item H4. Every insert or change of an incident, a classification
run, a draft or an incident's second-person check is committed to the
audit chain as keyed hashes per field (app/audit/records.py). This table
holds each incident's key, outside the append-only audit table.

Existing data: nothing is changed. Records written before this revision
have no commitment yet; the app commits all of them once, in one event, the
first time it starts on this schema (records.commit_existing).
"""

import sqlalchemy as sa
from alembic import op

revision = "0019_record_commitments"
down_revision = "0018_audit_format_3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incident_keys",
        sa.Column("incident_id", sa.String(length=36), sa.ForeignKey("incidents.id"), primary_key=True),
        sa.Column("hash_key", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    # The commitment events stay in the chain; without the keys they can no
    # longer be checked. Downgrade only to roll back a failed deploy.
    op.drop_table("incident_keys")
