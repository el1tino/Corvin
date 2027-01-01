from __future__ import annotations

import enum
from datetime import date, datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Date, Enum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from ..database import Base
from .base import Timestamped, UUIDPk
from .types import UTCDateTime

if TYPE_CHECKING:
    from .approval import Approval
    from .classification import ClassificationRun
    from .draft import Draft
    from .user import User


class IncidentSource(enum.StrEnum):
    MANUAL = "manual"
    WEBHOOK = "webhook"
    REPEAT_CHECK = "repeat_check"  # a combined incident Corvin proposed (repeat_service)


class IncidentStatus(enum.StrEnum):
    NEW = "new"  # just landed, not yet classified
    PENDING_CONFIRMATION = "pending_confirmation"  # engine has run, awaiting human sign-off
    CONFIRMED = "confirmed"  # a named human confirmed the classification
    CLOSED = "closed"


class Incident(Base, UUIDPk, Timestamped):
    __tablename__ = "incidents"

    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")

    source: Mapped[IncidentSource] = mapped_column(
        Enum(IncidentSource, native_enum=False, length=20), nullable=False
    )
    source_system: Mapped[str] = mapped_column(String(100), default="")
    source_reference: Mapped[str | None] = mapped_column(String(200), nullable=True)
    # sha256 of (source_system, source_reference) for webhook incidents that
    # carry a reference; unique, so a repeat delivery of the same alert
    # finds the incident it already created, even under concurrent requests.
    # NULL without a reference (nothing to match on), on duplicates that
    # existed before this column (see migration 0009), and on a closed
    # incident whose alert came back: the new one it opened has the key.
    source_key: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True, index=True)
    raw_payload: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # The classification-engine input. See app.rules_engine.IncidentFacts for
    # the conventional field names; kept as a flexible JSON blob because rule
    # authors add fields over time without a schema migration.
    facts: Mapped[dict] = mapped_column(JSON, default=dict)

    status: Mapped[IncidentStatus] = mapped_column(
        Enum(IncidentStatus, native_enum=False, length=30), default=IncidentStatus.NEW, nullable=False
    )

    # Three distinct timestamps, deliberately not collapsed into one: DORA,
    # NIS2 and GDPR disagree on which one starts their clocks.
    detected_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    awareness_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # A sending system only claims times (brief item H2). Corvin keeps its
    # claims, the moment the alert arrived, and who confirmed the awareness
    # time: it starts at receipt and only a named person confirms or moves
    # it. The detection time is the sender's claim, never after receipt.
    received_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    claimed_detected_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    claimed_awareness_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    awareness_confirmed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    awareness_confirmed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    # The first time any classification was confirmed. DORA's clock does not
    # run from this: it runs from the first confirmation that found DORA
    # major (clock_service.dora_classified_as_major_at).
    classification_confirmed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    # The regulatory profile frozen at the first confirmation (brief item
    # C2): entity type, member state, regimes, NIS2 identification and
    # override, plus "version", "source", "set_at", "set_by" and "reason".
    # Settings edits apply to incidents not yet confirmed; changing a frozen
    # profile is a correction by compliance with a reason, which bumps the
    # version. NULL until the first confirmation.
    regulatory_profile: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # A review of the confirmed decision, open after a material change to
    # the facts (brief item C3; app/services/review_service.py). The
    # confirmed decision keeps governing the deadlines until a named person
    # confirms a run again. review_reasons is a list of plain sentences.
    review_opened_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    review_due_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    review_reasons: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Facts a repeat alert sent that would change the decision, waiting for
    # a person to accept or reject them: {"facts": {...}, "source": ...,
    # "received_at": ...}. Only the facts that differ are kept.
    fact_proposal: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    created_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    confirmed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)

    # Set when the incident is closed. An incident with open statutory
    # deadlines can only be closed by compliance with an exception: one of
    # the fixed reasons in incident_service.CLOSURE_EXCEPTIONS plus a written
    # justification. Those incidents form the "closed with exceptions"
    # register and keep their deadline reminders.
    closed_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    closed_by_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    closure_exception: Mapped[str | None] = mapped_column(String(40), nullable=True, index=True)
    closure_justification: Mapped[str | None] = mapped_column(Text, nullable=True)
    # One of incident_service.ROOT_CAUSES, given at closure. None: not closed
    # yet, or closed before Corvin asked for one.
    root_cause: Mapped[str | None] = mapped_column(String(40), nullable=True)
    # On a combined incident only: the ids of the incidents it counts together
    # (app/services/repeat_service.py), oldest first.
    combines: Mapped[list | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # What a person answered on the official DORA form, by field number
    # (app/services/dora_form_service.py): {"2.7": "staff", "2.9": true, ...}.
    dora_form: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # The same for the form of the FCA and the PRA, by the keys of app/drafting/uk_form.py.
    uk_form: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # And for MAS's, by the keys of app/drafting/mas_form.py.
    mas_form: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # The review after a major incident (app/services/post_incident_service.py):
    # {"disrupted": "yes", "reviewed_on": "2026-03-20", "changes": "...", ...}.
    post_incident_review: Mapped[dict | None] = mapped_column(JSON(none_as_null=True), nullable=True)
    # The later day a second person agreed to for the UK final report (clocks/uk.py).
    uk_final_expected_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    # MAS (clocks/mas.py): when the firm found out how serious the incident is,
    # if that was later than detecting it, and the later day that MAS allowed for
    # the final report. Each counts once a second person agreed to it.
    mas_discovered_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)
    mas_final_allowed_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    # Set when the incident was erased (brief item H5, app/services/erasure_service.py):
    # its personal text cleared and its audit keys destroyed. Nothing changes it after.
    erased_at: Mapped[datetime | None] = mapped_column(UTCDateTime, nullable=True)

    created_by: Mapped[User | None] = relationship(foreign_keys=[created_by_id])
    confirmed_by: Mapped[User | None] = relationship(foreign_keys=[confirmed_by_id])
    closed_by: Mapped[User | None] = relationship(foreign_keys=[closed_by_id])
    awareness_confirmed_by: Mapped[User | None] = relationship(foreign_keys=[awareness_confirmed_by_id])

    classification_runs: Mapped[list[ClassificationRun]] = relationship(
        back_populates="incident", order_by="ClassificationRun.created_at", cascade="all, delete-orphan"
    )
    drafts: Mapped[list[Draft]] = relationship(
        back_populates="incident", order_by="Draft.created_at", cascade="all, delete-orphan"
    )
    # Second-person checks on its decisions (brief item C6), oldest first.
    approvals: Mapped[list[Approval]] = relationship(
        back_populates="incident", order_by="Approval.requested_at", cascade="all, delete-orphan"
    )
