"""erasable content: audit format 4, incident erasure, retention periods

Revision ID: 0020_erasable_content
Revises: 0019_record_commitments
Create Date: 2026-12-19 12:00:00

Brief item H5. From audit format 4 on, an event about an incident keeps its
summary and payload out of the append-only table: they are encrypted in
audit_content under the incident's new content key, and the event stores
their keyed hash in content_mac (app/audit/content.py). Erasing an incident
sets incidents.erased_at and destroys its keys. customer_config gets a
retention period per record type. On Postgres, a trigger refuses UPDATE and
TRUNCATE of audit_content: its rows are only ever inserted, and deleted
when their incident is erased (verification names any other change).

Existing data: nothing is rewritten. Events written before this revision
keep their formats and their content (brief rule 5); the first event the
app appends afterwards is a transition record that names the last of them.
Existing incident keys get a content key when their incident's first
format 4 event is written. No retention period is set.
"""

import sqlalchemy as sa
from alembic import op

revision = "0020_erasable_content"
down_revision = "0019_record_commitments"
branch_labels = None
depends_on = None

CONTENT_FUNCTION = """
CREATE FUNCTION audit_content_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_content cannot be changed: % is not allowed (its rows go only when their incident is erased)',
        TG_OP;
END;
$$
"""
CONTENT_TRIGGERS = (
    ("audit_content_no_update", "BEFORE UPDATE", "ROW"),
    ("audit_content_no_truncate", "BEFORE TRUNCATE", "STATEMENT"),
)


def upgrade() -> None:
    # Postgres would allow a plain ADD COLUMN on audit_events; batch mode is
    # for SQLite. The table's triggers (0010) refuse UPDATE and DELETE, not
    # a new nullable column.
    with op.batch_alter_table("audit_events") as batch:
        batch.add_column(sa.Column("content_mac", sa.String(length=64), nullable=True))
    op.create_table(
        "audit_content",
        sa.Column(
            "seq", sa.Integer(), sa.ForeignKey("audit_events.seq"), primary_key=True, autoincrement=False
        ),
        sa.Column("incident_id", sa.String(length=36), sa.ForeignKey("incidents.id"), nullable=False),
        sa.Column("nonce", sa.String(length=24), nullable=False),
        sa.Column("ciphertext", sa.Text(), nullable=False),
    )
    op.create_index("ix_audit_content_incident_id", "audit_content", ["incident_id"])
    with op.batch_alter_table("incident_keys") as batch:
        batch.add_column(sa.Column("content_key", sa.String(length=64), nullable=True))
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("erased_at", sa.DateTime(timezone=True), nullable=True))
    with op.batch_alter_table("customer_config") as batch:
        batch.add_column(sa.Column("retention_days", sa.JSON(), nullable=False, server_default="{}"))
    if op.get_bind().dialect.name == "postgresql":
        op.execute(CONTENT_FUNCTION)
        for name, when, level in CONTENT_TRIGGERS:
            op.execute(
                f"CREATE TRIGGER {name} {when} ON audit_content "
                f"FOR EACH {level} EXECUTE FUNCTION audit_content_refuse_change()"
            )


def downgrade() -> None:
    # Only to roll back a failed deploy before any format 4 event exists:
    # the content of format 4 events lives in audit_content, and their
    # keyed hashes cannot be checked without it.
    if op.get_bind().dialect.name == "postgresql":
        for name, *_ in CONTENT_TRIGGERS:
            op.execute(f"DROP TRIGGER IF EXISTS {name} ON audit_content")
        op.execute("DROP FUNCTION IF EXISTS audit_content_refuse_change()")
    with op.batch_alter_table("customer_config") as batch:
        batch.drop_column("retention_days")
    with op.batch_alter_table("incidents") as batch:
        batch.drop_column("erased_at")
    with op.batch_alter_table("incident_keys") as batch:
        batch.drop_column("content_key")
    op.drop_index("ix_audit_content_incident_id", table_name="audit_content")
    op.drop_table("audit_content")
    with op.batch_alter_table("audit_events") as batch:
        batch.drop_column("content_mac")
