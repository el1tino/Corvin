"""match repeat webhook deliveries of the same alert to the incident they created

Revision ID: 0009_incident_source_key
Revises: 0008_nis2_identified_entity
Create Date: 2026-12-17 00:00:00

"""

import hashlib
import json

import sqlalchemy as sa
from alembic import op

revision = "0009_incident_source_key"
down_revision = "0008_nis2_identified_entity"
branch_labels = None
depends_on = None


def _key(source_system: str, source_reference: str | None) -> str | None:
    # Same as app.services.incident_service.source_key, copied so this
    # migration keeps working if that function changes later.
    reference = (source_reference or "").strip()
    if not reference:
        return None
    return hashlib.sha256(json.dumps([(source_system or "").strip(), reference]).encode("utf-8")).hexdigest()


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("source_key", sa.String(length=64), nullable=True))

    # Existing data: incidents with a reference get its key, so a later
    # repeat delivery finds them. Where the same alert already made several
    # incidents, only the earliest gets the key; the others stay exactly as
    # they are (key NULL), so the unique index can be built and nothing is
    # merged or hidden.
    conn = op.get_bind()
    incidents = sa.table(
        "incidents",
        sa.column("id", sa.String),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("source_system", sa.String),
        sa.column("source_reference", sa.String),
        sa.column("source_key", sa.String),
    )
    rows = conn.execute(
        sa.select(incidents.c.id, incidents.c.source_system, incidents.c.source_reference)
        .where(incidents.c.source_reference.is_not(None))
        .order_by(incidents.c.created_at, incidents.c.id)
    ).all()
    seen = set()
    for incident_id, system, reference in rows:
        key = _key(system, reference)
        if key is None or key in seen:
            continue
        seen.add(key)
        conn.execute(incidents.update().where(incidents.c.id == incident_id).values(source_key=key))

    op.create_index("ix_incidents_source_key", "incidents", ["source_key"], unique=True)


def downgrade() -> None:
    op.drop_index("ix_incidents_source_key", table_name="incidents")
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("source_key")
