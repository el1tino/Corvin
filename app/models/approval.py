from __future__ import annotations

import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .base import Timestamped, UUIDPk
from .types import UTCDateTime

if TYPE_CHECKING:
    from .incident import Incident
    from .user import User


class ApprovalStatus(enum.StrEnum):
    # Waiting for a second person. With `emergency_at` set, one person has
    # already settled it alone and it waits for review afterwards.
    PENDING = "pending"
    APPROVED = "approved"
    # The second person disagreed; `decision_note` says why.
    REJECTED = "rejected"
    # A newer decision replaced the one this check was about.
    LAPSED = "lapsed"


class Approval(Base, UUIDPk, Timestamped):
    """A second person's check on a decision (brief item C6).

    One row per decision that needs a second pair of eyes: who asked and
    why, who decided and what they said, and whether one person settled it
    alone on the emergency path. See app/services/approval_service.py.
    """

    __tablename__ = "approvals"

    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=ApprovalStatus.PENDING.value)
    incident_id: Mapped[str | None] = mapped_column(ForeignKey("incidents.id"), nullable=True, index=True)
    # What the check is about: the classification run, the draft, ...
    subject_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    requested_by_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    requested_at: Mapped[datetime] = mapped_column(UTCDateTime, nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")

    emergency_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    emergency_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    emergency_reason: Mapped[str | None] = mapped_column(Text, nullable=True)

    decided_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    decision_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    incident: Mapped[Incident | None] = relationship(back_populates="approvals")
    requested_by: Mapped[User] = relationship(foreign_keys=[requested_by_id])
    emergency_by: Mapped[User | None] = relationship(foreign_keys=[emergency_by_id])
    decided_by: Mapped[User | None] = relationship(foreign_keys=[decided_by_id])

    def about(self) -> Incident:
        """The incident, for the kinds of check that always have one."""
        if self.incident is None:
            raise ValueError(f"check {self.id} ({self.kind}) is about no incident")
        return self.incident

    @property
    def is_open(self) -> bool:
        """Waiting for a second person, whether or not settled for now."""
        return self.status == ApprovalStatus.PENDING

    @property
    def is_settled(self) -> bool:
        """Approved, or settled alone on the emergency path for now."""
        return self.status == ApprovalStatus.APPROVED or (self.is_open and self.emergency_at is not None)
