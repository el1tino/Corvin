from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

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


class ClassificationConfirmIn(BaseModel):
    classification_run_id: str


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
