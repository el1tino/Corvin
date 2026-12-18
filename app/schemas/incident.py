from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field

from .facts import IncidentFacts


class IncidentCreateManual(BaseModel):
    title: str
    description: str = ""
    detected_at: datetime | None = None
    awareness_at: datetime | None = None
    facts: IncidentFacts = IncidentFacts()


class IncidentFactsUpdate(BaseModel):
    facts: IncidentFacts
    awareness_at: datetime | None = None
    detected_at: datetime | None = None
    # Needed when a new time would move a deadline later on a confirmed
    # incident: the change then waits for a second person (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)


class ClassificationConfirmIn(BaseModel):
    classification_run_id: str
    # Needed when the decision settles a regime as not reportable while one
    # of its criteria is met, or drops one found reportable (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)


class ApprovalNoteIn(BaseModel):
    """A second person's answer to a check: why they agree (optional) or
    disagree (at least 20 characters)."""

    note: str | None = Field(default=None, max_length=5000)


class ApprovalEmergencyIn(BaseModel):
    """Settle a check alone: why nobody else can check it now."""

    reason: str | None = Field(default=None, max_length=5000)


class DraftGenerateIn(BaseModel):
    framework: str
    stage: str


class DraftUpdateIn(BaseModel):
    content: str


class ProfileCorrectionIn(BaseModel):
    """Correct the regulatory profile frozen on a confirmed incident. Fields
    left out keep their value; `reason` is required."""

    entity_type: str | None = None
    member_state: str | None = None
    nis2_identified_entity: bool | None = None
    regimes: list[str] | None = None
    nis2_override_reason: str | None = None
    reason: str


class ProposalRejectIn(BaseModel):
    """Reject the facts a repeat alert proposed; `reason` says why."""

    reason: str


class IncidentCloseIn(BaseModel):
    """Optional body for closing. Needed only when statutory deadlines are
    still open: then a compliance user gives one of the fixed reasons in
    incident_service.CLOSURE_EXCEPTIONS and a written justification."""

    exception: str | None = None
    justification: str = ""
