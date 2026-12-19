from __future__ import annotations

from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .base import utcnow
from .types import UTCDateTime


class IncidentKey(Base):
    """An incident's own secret for the keyed hashes in the audit trail.

    The records behind an incident's decisions are committed to the chain
    as HMAC-SHA-256 of each field under this key (brief item H4,
    app/audit/records.py), so the trail holds no value of theirs, and a
    low-entropy value (a yes/no fact, a count) cannot be confirmed by
    guessing without the key. The key lives here, outside the append-only
    audit table, so it can be destroyed (brief item H5).
    """

    __tablename__ = "incident_keys"

    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), primary_key=True)
    hash_key: Mapped[str] = mapped_column(String(64), nullable=False)  # 32 random bytes, hex
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False)
