"""signed webhooks: the delivery log, claimed times and awareness confirmation

Revision ID: 0016_signed_webhooks
Revises: 0015_submission_evidence
Create Date: 2026-12-18 00:00:00

Brief item H2: every webhook call is logged (webhook_deliveries), and an
incident keeps what the sender claimed apart from what Corvin knows: when
the alert arrived, the sender's claimed detection and awareness times, and
who confirmed the awareness time and when.

Existing data: no time an incident runs on changes, so no deadline moves.
A webhook incident gets received_at = its creation time and its claims from
the payload it arrived with. The awareness time counts as confirmed by the
last person the audit trail shows setting it; failing that, a manual
incident's creator, who entered it. A webhook incident whose awareness time
no person ever set stays unconfirmed, so the page asks someone to confirm
it. The audit trail is read, never written.
"""

from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0016_signed_webhooks"
down_revision = "0015_submission_evidence"
branch_labels = None
depends_on = None

_INCIDENT_COLUMNS = (
    "received_at",
    "claimed_detected_at",
    "claimed_awareness_at",
    "awareness_confirmed_by_id",
    "awareness_confirmed_at",
)


def _claim(payload: dict | None, name: str) -> datetime | None:
    value = (payload or {}).get(name)
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _backfill() -> None:
    conn = op.get_bind()
    incidents = sa.table(
        "incidents",
        sa.column("id", sa.String),
        sa.column("source", sa.String),
        sa.column("raw_payload", sa.JSON),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("created_by_id", sa.String),
        sa.column("awareness_at", sa.DateTime(timezone=True)),
        sa.column("received_at", sa.DateTime(timezone=True)),
        sa.column("claimed_detected_at", sa.DateTime(timezone=True)),
        sa.column("claimed_awareness_at", sa.DateTime(timezone=True)),
        sa.column("awareness_confirmed_by_id", sa.String),
        sa.column("awareness_confirmed_at", sa.DateTime(timezone=True)),
    )
    events = sa.table(
        "audit_events",
        sa.column("seq", sa.Integer),
        sa.column("incident_id", sa.String),
        sa.column("actor_id", sa.String),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("event_type", sa.String),
        sa.column("payload", sa.JSON),
    )
    last_set: dict[str, tuple[str | None, datetime]] = {}
    for event in conn.execute(
        sa.select(events.c.incident_id, events.c.actor_id, events.c.created_at, events.c.payload)
        .where(events.c.event_type == "incident.timestamps_changed")
        .order_by(events.c.seq)
    ):
        if event.actor_id and isinstance(event.payload, dict) and "awareness_at" in event.payload:
            last_set[event.incident_id] = (event.actor_id, event.created_at)

    for row in conn.execute(sa.select(incidents)).all():
        values: dict = {}
        if row.source == "webhook":
            values["received_at"] = row.created_at
            values["claimed_detected_at"] = _claim(row.raw_payload, "detected_at")
            values["claimed_awareness_at"] = _claim(row.raw_payload, "awareness_at")
        if row.awareness_at is not None:
            if row.id in last_set:
                values["awareness_confirmed_by_id"], values["awareness_confirmed_at"] = last_set[row.id]
            elif row.source == "manual" and row.created_by_id:
                values["awareness_confirmed_by_id"] = row.created_by_id
                values["awareness_confirmed_at"] = row.created_at
        if values:
            conn.execute(incidents.update().where(incidents.c.id == row.id).values(**values))


def upgrade() -> None:
    op.create_table(
        "webhook_deliveries",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("outcome", sa.String(length=20), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=100), nullable=True),
        sa.Column("message_id", sa.String(length=200), nullable=True),
        sa.Column("accepted_key", sa.String(length=64), nullable=True),
        sa.Column("body_sha256", sa.String(length=64), nullable=True),
        sa.Column("body_bytes", sa.Integer(), nullable=True),
        sa.Column("detail", sa.Text(), nullable=False),
        sa.Column("incident_id", sa.String(length=36), nullable=True),
        sa.Column("quarantined_body", sa.Text(), nullable=True),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("accepted_key"),
    )
    op.create_index("ix_webhook_deliveries_received_at", "webhook_deliveries", ["received_at"])
    op.create_index("ix_webhook_deliveries_outcome", "webhook_deliveries", ["outcome"])
    op.create_index("ix_webhook_deliveries_incident_id", "webhook_deliveries", ["incident_id"])
    op.create_index(
        "ix_webhook_deliveries_source_received_at", "webhook_deliveries", ["source", "received_at"]
    )
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("received_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("claimed_detected_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("claimed_awareness_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("awareness_confirmed_by_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("awareness_confirmed_at", sa.DateTime(timezone=True), nullable=True))
        batch.create_foreign_key(
            "fk_incidents_awareness_confirmed_by_id_users", "users", ["awareness_confirmed_by_id"], ["id"]
        )
    _backfill()


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_constraint("fk_incidents_awareness_confirmed_by_id_users", type_="foreignkey")
        for name in reversed(_INCIDENT_COLUMNS):
            batch.drop_column(name)
    op.drop_index("ix_webhook_deliveries_source_received_at", table_name="webhook_deliveries")
    op.drop_index("ix_webhook_deliveries_incident_id", table_name="webhook_deliveries")
    op.drop_index("ix_webhook_deliveries_outcome", table_name="webhook_deliveries")
    op.drop_index("ix_webhook_deliveries_received_at", table_name="webhook_deliveries")
    op.drop_table("webhook_deliveries")
