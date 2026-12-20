"""freeze the regulatory profile on confirmed incidents and on each run

Revision ID: 0012_regulatory_profile
Revises: 0011_incident_closure
Create Date: 2026-12-18 00:00:00

Brief item C2: deadlines must not move when Settings change. Each
classification run now records the profile it ran under, and an incident
keeps the profile frozen at its first confirmation.

Existing data: an incident already confirmed gets today's settings as its
profile, version 1, marked "backfilled", since what the settings were at
its confirmation was never recorded. Its deadlines therefore stay where
they are today. Old runs keep no profile (NULL).
"""

import json
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0012_regulatory_profile"
down_revision = "0011_incident_closure"
branch_labels = None
depends_on = None

REGIMES = ("dora", "nis2", "gdpr")


def upgrade() -> None:
    with op.batch_alter_table("classification_runs") as batch:
        batch.add_column(sa.Column("profile", sa.JSON(), nullable=True))
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("regulatory_profile", sa.JSON(), nullable=True))

    conn = op.get_bind()
    config = conn.execute(
        sa.text(
            "SELECT entity_type, member_state, nis2_identified_entity, regimes, nis2_override_reason"
            " FROM customer_config LIMIT 1"
        )
    ).first()
    regimes = config.regimes if config is not None else []
    if isinstance(regimes, str):  # SQLite returns JSON as text here
        regimes = json.loads(regimes or "[]")
    profile = {
        "entity_type": (config.entity_type if config is not None else "") or "",
        "member_state": ((config.member_state if config is not None else "") or "").upper(),
        "nis2_identified_entity": bool(config.nis2_identified_entity) if config is not None else False,
        "regimes": [r for r in REGIMES if r in (regimes or [])],
        "nis2_override_reason": (config.nis2_override_reason if config is not None else "") or "",
        "version": 1,
        "source": "backfilled",
        "set_at": datetime.now(UTC).isoformat(),
        "set_by": "migration 0012",
        "reason": "Settings at the time of the upgrade; the settings at confirmation were not recorded.",
    }
    incidents = sa.table("incidents", sa.column("classification_confirmed_at"), sa.column("regulatory_profile", sa.JSON))
    conn.execute(
        incidents.update()
        .where(incidents.c.classification_confirmed_at.is_not(None))
        .values(regulatory_profile=profile)
    )


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("regulatory_profile")
    with op.batch_alter_table("classification_runs") as batch:
        batch.drop_column("profile")
