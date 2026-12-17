from __future__ import annotations

import enum
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Enum, ForeignKey, Integer, String, Text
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


class DraftStatus(enum.StrEnum):
    GENERATED = "generated"
    EDITED = "edited"
    EXPORTED = "exported"
    SUBMITTED = "submitted"  # a human sent it to the authority and recorded when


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
    submitted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # AI polish review. `deterministic_content` is the template text the
    # model started from, kept for the diff. `polish_review` is "pending"
    # until a named person accepts the polished text ("accepted"); it is
    # None when there is nothing to review (template text only). Export is
    # refused while it is "pending".
    deterministic_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    polish_review: Mapped[str | None] = mapped_column(String(20), nullable=True)
    polish_accepted_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    polish_accepted_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    incident: Mapped[Incident] = relationship(back_populates="drafts")
    created_by: Mapped[User | None] = relationship(foreign_keys=[created_by_id])
    polish_accepted_by: Mapped[User | None] = relationship(foreign_keys=[polish_accepted_by_id])
