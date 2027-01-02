"""Every call to the webhook, kept whatever its outcome (brief item H2).

The log is the evidence of what each sending system sent and when, and the
per-source rate limit counts in it, so the limit holds across a restart and
across workers. A payload from a known source that failed validation is
kept here (quarantined) for a person to look at; nothing from a caller
that could not prove who it is is kept beyond the hash of its body.
"""

from __future__ import annotations

import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Enum, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .base import UUIDPk, utcnow
from .types import UTCDateTime

if TYPE_CHECKING:
    from .incident import Incident


class DeliveryOutcome(enum.StrEnum):
    ACCEPTED = "accepted"  # processed: a new incident, or a repeat of an alert already received
    DUPLICATE = "duplicate"  # the same signed message again; nothing processed
    UNAUTHORIZED = "unauthorized"  # no valid signature or key of a known source, or a stale timestamp
    INVALID = "invalid"  # a known source sent a payload that failed validation (quarantined)
    TOO_LARGE = "too_large"  # over WEBHOOK_MAX_BODY_BYTES; not read
    TEST = "test"  # a correct call that only tried the connection; no incident
    RATE_LIMITED = "rate_limited"  # over the source's calls a minute


class WebhookDelivery(Base, UUIDPk):
    __tablename__ = "webhook_deliveries"
    __table_args__ = (Index("ix_webhook_deliveries_source_received_at", "source", "received_at"),)

    received_at: Mapped[datetime] = mapped_column(UTCDateTime, default=utcnow, nullable=False, index=True)
    outcome: Mapped[DeliveryOutcome] = mapped_column(
        Enum(DeliveryOutcome, native_enum=False, length=20), nullable=False, index=True
    )
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    # The source whose secret or key it was; NULL when none was.
    source: Mapped[str | None] = mapped_column(String(100), nullable=True)
    message_id: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # sha256 of [source, message_id], set only on an accepted delivery and
    # unique: a replay finds the first delivery, and two concurrent copies
    # of one message cannot both be processed.
    accepted_key: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True)
    body_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    body_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    incident_id: Mapped[str | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    quarantined_body: Mapped[str | None] = mapped_column(Text, nullable=True)

    incident: Mapped[Incident | None] = relationship()

    @property
    def signed(self) -> bool | None:
        """None when the call proved no source."""
        return None if self.source is None else self.message_id is not None
