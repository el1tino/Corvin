from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field

from .facts import IncidentFacts

# A time without an offset is read as UTC, as in the webhook's.
Time = Annotated[datetime, AfterValidator(lambda t: t if t.tzinfo else t.replace(tzinfo=UTC))]


class IncidentCreateManual(BaseModel):
    title: str
    description: str = ""
    detected_at: Time | None = None
    awareness_at: Time | None = None
    facts: IncidentFacts = IncidentFacts()


class IncidentFactsUpdate(BaseModel):
    facts: IncidentFacts
    awareness_at: Time | None = None
    detected_at: Time | None = None
    # Needed when a new time would move a deadline later on a confirmed
    # incident: the change then waits for a second person (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)


class AwarenessIn(BaseModel):
    # Omitted: confirm the awareness time as it stands (brief item H2).
    awareness_at: Time | None = None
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


_SHA256 = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class SubmissionIn(BaseModel):
    """Record an approved draft as sent (brief item H1). Every field is
    optional: the time defaults to now and the file to the latest export of
    the approved text."""

    # The submission time the authority shows.
    submitted_at: Time | None = None
    # SHA-256 of the exact file that was sent, lower-case hex.
    sent_file_sha256: str | None = _SHA256
    authority_reference: str | None = Field(default=None, max_length=200)
    # SHA-256 of the authority's receipt.
    receipt_sha256: str | None = _SHA256


class AuthorityAnswerIn(BaseModel):
    """What the authority answered: "accepted", "rejected" (say why in
    `note`) or only a "receipt" or reference that came later."""

    outcome: Literal["accepted", "rejected", "receipt"]
    authority_reference: str | None = Field(default=None, max_length=200)
    receipt_sha256: str | None = _SHA256
    note: str = Field(default="", max_length=5000)


class ProfileCorrectionIn(BaseModel):
    """Correct the regulatory profile frozen on a confirmed incident. Fields
    left out keep their value; `reason` is required."""

    entity_type: str | None = None
    member_state: str | None = None
    nis2_identified_entity: bool | None = None
    regimes: list[str] | None = None
    nis2_override_reason: str | None = None
    reason: str


class ErasureIn(BaseModel):
    """Ask for an incident to be erased (brief item H5): one of
    erasure_service.BASES and a note of why, which stays in the audit trail."""

    basis: str = Field(max_length=40)
    note: str = Field(default="", max_length=5000)


class PayloadErasureIn(BaseModel):
    """Ask for the quarantined webhook payloads past their retention period
    to be erased; `note` says why and stays in the audit trail."""

    note: str = Field(default="", max_length=5000)


class ProposalRejectIn(BaseModel):
    """Reject the facts a repeat alert proposed; `reason` says why."""

    reason: str


class IncidentReopenIn(BaseModel):
    """Reopen a closed incident; `reason` says why and goes in the audit
    trail."""

    reason: str = Field(default="", max_length=5000)


class IncidentCloseIn(BaseModel):
    """`root_cause` is one of incident_service.ROOT_CAUSES. The rest is needed
    only when statutory deadlines are still open: then a compliance user gives
    one of incident_service.CLOSURE_EXCEPTIONS and a written justification."""

    root_cause: str | None = None
    exception: str | None = None
    justification: str = ""
