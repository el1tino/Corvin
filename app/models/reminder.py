from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from ..database import Base
from .base import Timestamped, UUIDPk
from .types import UTCDateTime


class DeadlineReminder(Base, UUIDPk, Timestamped):
    """A reminder that was delivered about one statutory deadline.

    One row per (incident, milestone, kind, due date): the unique constraint
    is what makes reminders fire once. The due date is part of the key, so a
    deadline that moves (DORA's intermediate report re-anchoring on the real
    submission time) can be reminded about again. created_at is when it was
    sent.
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
    # "due_soon" or "overdue" for a statutory deadline; before sign-off,
    # "signoff_due_soon" or "signoff_passed" (framework "signoff"), and
    # "no_awareness" (framework "incident") for an incident with no
    # awareness time. See app/services/reminder_service.py.
    kind: Mapped[str] = mapped_column(String(20), nullable=False)
    due_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    channels: Mapped[list] = mapped_column(JSON, default=list)
