"""audit trail v2: hash format 2, the chain head, and raising Postgres triggers

Revision ID: 0010_audit_v2
Revises: 0009_incident_source_key
Create Date: 2026-12-17 00:00:00

Existing events keep their format 1 hashes (hash_version 1, no salt or body
hash) and still verify; new events are written in format 2. The chain head
starts at the newest existing event.

On Postgres, the DO INSTEAD NOTHING rules from 0001 are replaced by
triggers that raise. The rules ignored UPDATE and DELETE silently and never
saw TRUNCATE at all, which emptied the table.
"""

import sqlalchemy as sa
from alembic import op

revision = "0010_audit_v2"
down_revision = "0009_incident_source_key"
branch_labels = None
depends_on = None

GENESIS_HASH = "0" * 64

REFUSE_FUNCTION = """
CREATE FUNCTION audit_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only: % is not allowed', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$
"""

HEAD_FORWARD_FUNCTION = """
CREATE FUNCTION audit_chain_head_forward_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.seq < OLD.seq THEN
        RAISE EXCEPTION 'audit_chain_head is append-only: it cannot move back from event % to %',
            OLD.seq, NEW.seq
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    RETURN NEW;
END;
$$
"""

TRIGGERS = (
    ("audit_events_no_update", "audit_events", "BEFORE UPDATE", "STATEMENT", "audit_refuse_change"),
    ("audit_events_no_delete", "audit_events", "BEFORE DELETE", "STATEMENT", "audit_refuse_change"),
    ("audit_events_no_truncate", "audit_events", "BEFORE TRUNCATE", "STATEMENT", "audit_refuse_change"),
    ("audit_chain_head_no_delete", "audit_chain_head", "BEFORE DELETE", "STATEMENT", "audit_refuse_change"),
    ("audit_chain_head_no_truncate", "audit_chain_head", "BEFORE TRUNCATE", "STATEMENT", "audit_refuse_change"),
    ("audit_chain_head_forward", "audit_chain_head", "BEFORE UPDATE", "ROW", "audit_chain_head_forward_only"),
)


def upgrade() -> None:
    with op.batch_alter_table("audit_events") as batch:
        batch.add_column(sa.Column("hash_version", sa.Integer(), nullable=False, server_default="1"))
        batch.add_column(sa.Column("salt", sa.String(length=32), nullable=True))
        batch.add_column(sa.Column("body_hash", sa.String(length=64), nullable=True))

    op.create_table(
        "audit_chain_head",
        sa.Column("id", sa.Integer(), autoincrement=False, nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("hash", sa.String(length=64), nullable=False),
        sa.CheckConstraint("id = 1", name="ck_audit_chain_head_single_row"),
        sa.PrimaryKeyConstraint("id"),
    )
    conn = op.get_bind()
    last = conn.execute(sa.text("SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1")).first()
    conn.execute(
        sa.text("INSERT INTO audit_chain_head (id, seq, hash) VALUES (1, :seq, :hash)"),
        {"seq": last.seq if last else 0, "hash": last.hash if last else GENESIS_HASH},
    )

    if conn.dialect.name == "postgresql":
        op.execute("DROP RULE IF EXISTS audit_events_no_update ON audit_events")
        op.execute("DROP RULE IF EXISTS audit_events_no_delete ON audit_events")
        op.execute(REFUSE_FUNCTION)
        op.execute(HEAD_FORWARD_FUNCTION)
        for name, table, when, level, function in TRIGGERS:
            op.execute(f"CREATE TRIGGER {name} {when} ON {table} FOR EACH {level} EXECUTE FUNCTION {function}()")


def downgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name == "postgresql":
        for name, table, *_ in TRIGGERS:
            op.execute(f"DROP TRIGGER IF EXISTS {name} ON {table}")
        op.execute("DROP FUNCTION IF EXISTS audit_chain_head_forward_only()")
        op.execute("DROP FUNCTION IF EXISTS audit_refuse_change()")

    op.drop_table("audit_chain_head")
    # Format 2 events written since the upgrade stay in the table; only
    # their salt and body hash columns go, so they no longer verify under
    # the old code. Downgrade only to roll back a failed deploy.
    with op.batch_alter_table("audit_events") as batch:
        batch.drop_column("body_hash")
        batch.drop_column("salt")
        batch.drop_column("hash_version")

    if conn.dialect.name == "postgresql":
        op.execute("CREATE RULE audit_events_no_update AS ON UPDATE TO audit_events DO INSTEAD NOTHING")
        op.execute("CREATE RULE audit_events_no_delete AS ON DELETE TO audit_events DO INSTEAD NOTHING")
