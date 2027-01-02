from __future__ import annotations

import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Boolean, Enum, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .base import Timestamped, UUIDPk
from .types import UTCDateTime

if TYPE_CHECKING:
    from .incident import Incident
    from .user import User


class DraftStage(enum.StrEnum):
    DORA_INITIAL = "dora_initial"
    DORA_INTERMEDIATE = "dora_intermediate"
    DORA_FINAL = "dora_final"
    NIS2_EARLY_WARNING = "nis2_early_warning"
    NIS2_NOTIFICATION = "nis2_notification"
    NIS2_FINAL = "nis2_final"
    GDPR_ARTICLE_33 = "gdpr_article_33"
    UK_INITIAL = "uk_initial"
    UK_INTERMEDIATE = "uk_intermediate"
    UK_FINAL = "uk_final"
    MAS_CALL = "mas_call"  # a record of a phone call, not a text that was sent
    MAS_INITIAL = "mas_initial"
    MAS_FINAL = "mas_final"
    PDPA_COMMISSION = "pdpa_commission"
    # No clock milestone (services/duty_service.py).
    DORA_CLIENTS = "dora_clients"
    DORA_WITHDRAWAL = "dora_withdrawal"
    DORA_DELAY = "dora_delay"
    GDPR_INDIVIDUALS = "gdpr_individuals"
    PDPA_INDIVIDUALS = "pdpa_individuals"


# The texts that do not go to an authority.
_RECEIVERS = {
    DraftStage.DORA_CLIENTS: "the clients",
    DraftStage.GDPR_INDIVIDUALS: "the people affected",
    DraftStage.PDPA_INDIVIDUALS: "the people affected",
}


class DraftStatus(enum.StrEnum):
    """Drafted (generated, edited, exported), approved, sent ("submitted"),
    then accepted or rejected by the authority (brief item H1)."""

    GENERATED = "generated"
    EDITED = "edited"
    EXPORTED = "exported"
    APPROVED = "approved"  # a named person approved the final text; editing withdraws it
    SUBMITTED = "submitted"  # a human sent it to the authority and recorded when
    ACCEPTED = "accepted"  # the authority accepted it
    REJECTED = "rejected"  # the authority rejected it; a correction is a new version


DRAFTED = (DraftStatus.GENERATED, DraftStatus.EDITED, DraftStatus.EXPORTED)


class Draft(Base, UUIDPk, Timestamped):
    """One versioned draft notification document tied to an incident.

    Every regeneration creates a new row with an incremented `version`
    rather than mutating a previous draft, so the audit trail can point at
    exactly which text was exported and when.
    """

    __tablename__ = "drafts"

    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id"), nullable=False, index=True)
    framework: Mapped[str] = mapped_column(String(20), nullable=False)
    stage: Mapped[DraftStage] = mapped_column(Enum(DraftStage, native_enum=False, length=30), nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    content: Mapped[str] = mapped_column(Text, nullable=False)
    placeholders: Mapped[list] = mapped_column(JSON, default=list)

    prompt: Mapped[str] = mapped_column(Text, default="")
    model_used: Mapped[str] = mapped_column(String(100), default="")

    status: Mapped[DraftStatus] = mapped_column(
        Enum(DraftStatus, native_enum=False, length=20), default=DraftStatus.GENERATED, nullable=False
    )

    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    exported_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    exported_format: Mapped[str | None] = mapped_column(String(10), nullable=True)
    # Corvin never submits anything itself; a human records that they did.
    # DORA's intermediate/final clocks run from this moment, not from awareness.
    # The time the authority shows for the submission, entered by the person
    # who records it (brief item H1); not the time of the click.
    submitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # Approval of the final text by one person allowed to record submissions.
    approved_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # The evidence kept with a submission. All empty on a submission recorded
    # before migration 0015. `submission_verified` is False when a reference
    # or receipt is missing where the authority gives one, or the time was
    # entered as more than a few minutes before it was recorded without one.
    submission_recorded_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    sent_file_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    # The Corvin export or uploaded file that hash belongs to, when known.
    sent_file_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    authority_reference: Mapped[str | None] = mapped_column(String(200), nullable=True)
    receipt_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    submission_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # When the authority's acceptance or rejection was recorded, and what it said.
    authority_answered_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    authority_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Kept from when an AI could reword drafts (removed 22 December 2026) and
    # empty on every draft since: the template text it started from, and
    # "accepted" with who accepted it, or "pending" when nobody did. Pending
    # text is never approved or exported.
    deterministic_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    polish_review: Mapped[str | None] = mapped_column(String(20), nullable=True)
    polish_accepted_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    polish_accepted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    incident: Mapped[Incident] = relationship(back_populates="drafts")
    created_by: Mapped[User | None] = relationship(foreign_keys=[created_by_id])
    polish_accepted_by: Mapped[User | None] = relationship(foreign_keys=[polish_accepted_by_id])
    approved_by: Mapped[User | None] = relationship(foreign_keys=[approved_by_id])

    @property
    def to_authority(self) -> bool:
        """An authority gets it and may answer; the two notices below go to
        people who don't."""
        return self.stage not in _RECEIVERS

    @property
    def is_call(self) -> bool:
        """The record of a phone call (services/mas_call_service.py). It is
        made once the call is over, so nobody drafts, approves or exports it."""
        return self.stage is DraftStage.MAS_CALL

    @property
    def receiver(self) -> str:
        """Who it goes to, for sentences."""
        return _RECEIVERS.get(self.stage, "the authority")

    @property
    def lifecycle(self) -> str:
        """drafted, approved, sent, accepted or rejected (brief item H1)."""
        if self.status in DRAFTED:
            return "drafted"
        return {DraftStatus.SUBMITTED: "sent"}.get(self.status, self.status.value)
