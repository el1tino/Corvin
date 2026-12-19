from __future__ import annotations

from sqlalchemy import DDL, JSON, CheckConstraint, ForeignKey, Integer, String, Text, event
from sqlalchemy.orm import Mapped, mapped_column

from ..audit.hashing import GENESIS_HASH
from ..database import Base
from .base import Timestamped, UUIDPk

CHAIN_HEAD_ID = 1


class AuditEvent(Base, UUIDPk, Timestamped):
    """One append-only, hash-chained entry in the tamper-evident audit trail.

    Rows here must never be updated or deleted; on Postgres, triggers from
    migration 0010 raise an error on UPDATE, DELETE and TRUNCATE, so this
    holds at the database level, not just by application convention. Use
    app.audit.service to append events; do not construct/insert this model
    directly from route handlers.
    """

    __tablename__ = "audit_events"

    # Assigned in Python by app.audit.service.append_event from the chain
    # head (AuditChainHead), whose row every append locks first. Deliberately
    # not a DB-native autoincrement/sequence, so the same code path works
    # identically on Postgres in production and SQLite in tests.
    seq: Mapped[int] = mapped_column(Integer, unique=True, index=True, nullable=False)

    incident_id: Mapped[str | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    actor_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    actor_label: Mapped[str] = mapped_column(String(200), default="system")

    event_type: Mapped[str] = mapped_column(String(100), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)

    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)

    # Hash format (app/audit/hashing.py). 1: written before format 2, with no
    # salt or body hash. 2: sorted-key JSON. 3: RFC 8785, every new event.
    hash_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    salt: Mapped[str | None] = mapped_column(String(32), nullable=True)
    body_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The hash algorithm, named in every format 3 event (brief item M1). Events
    # written in formats 1 and 2 keep NULL: those formats are SHA-256 by definition.
    hash_alg: Mapped[str | None] = mapped_column(String(20), nullable=True)


class AuditChainHead(Base):
    """The newest event of the chain, in a single row.

    Every append updates this row first, which locks it until the
    transaction ends, so concurrent appends queue for the next sequence
    number instead of colliding on it. It also lets verification notice
    that the newest events were deleted, which a shorter but otherwise
    valid chain would not show.
    """

    __tablename__ = "audit_chain_head"
    __table_args__ = (CheckConstraint(f"id = {CHAIN_HEAD_ID}", name="ck_audit_chain_head_single_row"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    seq: Mapped[int] = mapped_column(Integer, nullable=False)
    hash: Mapped[str] = mapped_column(String(64), nullable=False)


# A schema made with create_all (tests, local SQLite) starts with an empty
# chain; the migration fills the row in from existing events instead.
event.listen(
    AuditChainHead.__table__,
    "after_create",
    DDL(f"INSERT INTO audit_chain_head (id, seq, hash) VALUES ({CHAIN_HEAD_ID}, 0, '{GENESIS_HASH}')"),
)
