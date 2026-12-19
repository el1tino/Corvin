from __future__ import annotations

from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .base import utcnow
from .types import UTCDateTime


class IncidentKey(Base):
    """An incident's own secrets for the audit trail.

    hash_key keys every keyed hash about the incident: the records behind
    its decisions, committed field by field (brief item H4,
    app/audit/records.py), and the content of its audit events (brief item
    H5, app/audit/content.py). The trail holds no value of theirs, and a
    low-entropy value (a yes/no fact, a count) cannot be confirmed by
    guessing without the key.

    content_key encrypts the content of the incident's audit events in
    audit_content (AES-256-GCM). It never leaves the database: exports
    carry the content itself and the hash key to check it.

    Both live here, outside the append-only audit table, so erasing the
    incident can destroy them by deleting this row.
    """

    __tablename__ = "incident_keys"

    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    hash_key: Mapped[str] = mapped_column(String(64), nullable=False)  # 32 random bytes, hex
    # 32 random bytes, hex. NULL on rows made before migration 0020: filled in
    # when the incident's first format 4 event is written.
    content_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
