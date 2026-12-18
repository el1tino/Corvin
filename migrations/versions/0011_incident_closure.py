"""record who closed an incident, and closures made with an exception

Revision ID: 0011_incident_closure
Revises: 0010_audit_v2
Create Date: 2026-12-18 00:00:00

An incident with open statutory deadlines can no longer be closed, except
by a compliance user with a reason from a fixed list and a written
justification (brief item C4). The new columns hold that exception, and
when and by whom the incident was closed.

Existing data: incidents closed before this revision get closed_at and
closed_by_id from their first `incident.closed` audit event (read only; the
trail is not touched). They carry no exception: they were closed before the
check existed and are not re-examined here.
"""

import sqlalchemy as sa
from alembic import op

revision = "0011_incident_closure"
down_revision = "0010_audit_v2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("closed_by_id", sa.String(length=36), nullable=True))
        batch.add_column(sa.Column("closure_exception", sa.String(length=40), nullable=True))
        batch.add_column(sa.Column("closure_justification", sa.Text(), nullable=True))
        batch.create_foreign_key("fk_incidents_closed_by_id_users", "users", ["closed_by_id"], ["id"])
        batch.create_index("ix_incidents_closure_exception", ["closure_exception"])

    first_close = (
        "SELECT {column} FROM audit_events e WHERE e.incident_id = incidents.id"
        " AND e.event_type = 'incident.closed' ORDER BY e.seq LIMIT 1"
    )
    op.execute(
        f"UPDATE incidents SET closed_at = ({first_close.format(column='e.created_at')}),"
        f" closed_by_id = ({first_close.format(column='e.actor_id')})"
        " WHERE status = 'closed'"
    )


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_index("ix_incidents_closure_exception")
        batch.drop_constraint("fk_incidents_closed_by_id_users", type_="foreignkey")
        batch.drop_column("closure_justification")
        batch.drop_column("closure_exception")
        batch.drop_column("closed_by_id")
        batch.drop_column("closed_at")
