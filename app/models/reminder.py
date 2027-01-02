from __future__ import annotations

import enum
from datetime import datetime

from sqlalchemy import JSON, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .base import Timestamped, UUIDPk
from .types import UTCDateTime


class DeadlineReminder(Base, UUIDPk, Timestamped):
    """A reminder that is due about one deadline or decision: the intent to
    notify (brief item H3).

    One row per (incident, milestone, kind, due date): the unique constraint
    is what makes reminders fire once. The due date is part of the key, so a
    deadline that moves (DORA's intermediate report re-anchoring on the real
    submission time) can be reminded about again. created_at is when it was
    raised.

    The message is composed once, when the row is written, and delivered
    per channel by NotificationDelivery rows, each with its own retries.
    The reminder stays open until a person acknowledges it on the incident
    page or what it warned about is settled (resolved_at); while it is
    open and unacknowledged it escalates to the deputy and management
    contacts.

    Rows written before delivery tracking (migration 0017) have no subject
    or deliveries; `channels` lists where they were delivered.
    """

    __tablename__ = "deadline_reminders"
    __table_args__ = (
        UniqueConstraint(
            "incident_id", "framework", "milestone", "kind", "due_at", name="uq_deadline_reminder"
        ),
    )

    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    framework: Mapped[str] = mapped_column(String(20), nullable=False)
    milestone: Mapped[str] = mapped_column(String(100), nullable=False)
    # For a statutory deadline, the stage reached: "due_half", "due_2h",
    # "due_30m"... (REMINDER_STAGES) or "overdue"; before 0017, "due_soon".
    # Before sign-off, "signoff_halfway", "signoff_due_soon" or
    # "signoff_passed" (framework "signoff"), and "no_awareness" (framework
    # "incident") for an incident with no awareness time. For a law with no
    # deadline before the decision, "decision_waiting" when a day has passed
    # without one, and "decision_by" before the day a guideline wants it by.
    # See app/services/reminder_service.py.
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    due_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    channels: Mapped[list] = mapped_column(JSON, default=list)
    subject: Mapped[str | None] = mapped_column(Text)
    body: Mapped[str | None] = mapped_column(Text)
    acknowledged_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    acknowledged_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"))
    # What it warned about was settled (the milestone met, the check
    # decided...) before anyone acknowledged it.
    resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    incident = relationship("Incident")
    acknowledged_by = relationship("User")
    deliveries: Mapped[list[NotificationDelivery]] = relationship(
        back_populates="reminder", order_by="NotificationDelivery.created_at", cascade="all, delete-orphan"
    )

    @property
    def tracked(self) -> bool:
        """Written since delivery tracking (migration 0017)."""
        return self.subject is not None

    @property
    def is_open(self) -> bool:
        return self.tracked and self.acknowledged_at is None and self.resolved_at is None


class DeliveryStatus(enum.StrEnum):
    PENDING = "pending"  # waiting for its first try or its next retry
    SENDING = "sending"  # claimed by a worker until claimed_until
    SENT = "sent"
    DEAD = "dead"  # every try failed; the other channels were told
    CANCELLED = "cancelled"  # acknowledged or settled before it went out


class NotificationDelivery(Base, UUIDPk, Timestamped):
    """One reminder to one audience by one channel. A failed channel is not
    "sent": it is retried with backoff until it works or counts as failed
    for good (brief item H3)."""

    __tablename__ = "notification_deliveries"
    __table_args__ = (
        UniqueConstraint("reminder_id", "audience", "channel", name="uq_notification_delivery"),
        Index("ix_notification_deliveries_status_next_attempt_at", "status", "next_attempt_at"),
    )

    reminder_id: Mapped[str] = mapped_column(ForeignKey("deadline_reminders.id"), nullable=False, index=True)
    # "team" (REMINDER_WEBHOOK_URL, REMINDER_EMAIL_TO), "deputy" or "management".
    audience: Mapped[str] = mapped_column(String(20), nullable=False)
    channel: Mapped[str] = mapped_column(String(20), nullable=False)  # "webhook" or "email"
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=DeliveryStatus.PENDING.value)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    claimed_until: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sent_at: Mapped[datetime | None] = mapped_column(UTCDateTime)

    reminder: Mapped[DeadlineReminder] = relationship(back_populates="deliveries")
