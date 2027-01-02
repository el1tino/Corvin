from __future__ import annotations

from datetime import date
from typing import Any, Literal

from pydantic import ConfigDict, Field

from .base import RequestBody, Time
from .facts import IncidentFacts


class IncidentCreateManual(RequestBody):
    title: str
    description: str = ""
    detected_at: Time | None = None
    awareness_at: Time | None = None
    facts: IncidentFacts = IncidentFacts()


class IncidentFactsUpdate(RequestBody):
    facts: IncidentFacts
    awareness_at: Time | None = None
    detected_at: Time | None = None
    # Needed when a new time would move a deadline later on a confirmed
    # incident: the change then waits for a second person (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)
    # `facts_version` of the incident as it was read. The facts replace all
    # the stored ones, so with it a change by someone else since then answers
    # 409 instead of being undone.
    seen: str | None = Field(default=None, max_length=64)


class ReportFormIn(RequestBody):
    """Answers on an official report form, by field number for DORA's, e.g.
    {"2.7": "staff"}, and by key for the UK's, e.g. {"severity": "High"}.
    null takes an answer away; a field left out keeps its own."""

    answers: dict[str, Any]


class PostIncidentReviewIn(RequestBody):
    """The review after a major incident (DORA Article 13(2)), in full: what
    is left out is taken away. `disrupted` says whether core activities were
    disrupted: "yes", "no", or "exempt" for an entity under DORA Article
    16(1). With "yes", give the day and either `kept_at`, where the review is
    kept, or the answers; `forensics` only if there was an analysis."""

    model_config = ConfigDict(extra="forbid")

    disrupted: Literal["yes", "no", "exempt"] | None = None
    reviewed_on: date | None = None
    kept_at: str | None = None
    alerts: str | None = None
    forensics: str | None = None
    escalation: str | None = None
    communication: str | None = None
    changes: str | None = None


class AwarenessIn(RequestBody):
    # Omitted: confirm the awareness time as it stands (brief item H2).
    awareness_at: Time | None = None
    reason: str | None = Field(default=None, max_length=5000)


class LaterFinalReportIn(RequestBody):
    expected_on: date
    reason: str = Field(max_length=5000)


class LaterDiscoveryIn(RequestBody):
    """When the firm found out how serious the incident is, for MAS's deadlines."""

    discovered_at: Time
    reason: str | None = Field(default=None, max_length=5000)


class MasCallIn(RequestBody):
    """A phone call to MAS that was made."""

    called_at: Time
    caller: str = Field(max_length=200)
    answered_by: str = Field(max_length=200)
    note: str = Field(default="", max_length=5000)


class ClassificationConfirmIn(RequestBody):
    classification_run_id: str
    # Needed when the decision settles a regime as not reportable while one
    # of its criteria is met, or drops one found reportable (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)


class ApprovalNoteIn(RequestBody):
    """A second person's answer to a check: why they agree (optional) or
    disagree (at least 20 characters)."""

    note: str | None = Field(default=None, max_length=5000)


class ApprovalEmergencyIn(RequestBody):
    """Settle a check alone: why nobody else can check it now."""

    reason: str | None = Field(default=None, max_length=5000)


class DraftGenerateIn(RequestBody):
    """`rest_to_follow`, for the GDPR notification only: say of what is not
    known yet that it will follow (GDPR Article 33(4))."""

    framework: str
    stage: str
    rest_to_follow: bool = False


class IndividualsExemptionIn(RequestBody):
    """Why the people affected by a breach need not be told one by one: one
    of individuals_service.conditions, and a reason. A second person must
    agree."""

    condition: str = Field(max_length=40)
    reason: str = Field(default="", max_length=5000)


class DraftUpdateIn(RequestBody):
    content: str
    # `content_version` of the draft as it was read: 409 if it changed since.
    seen: str | None = Field(default=None, max_length=64)


class DraftApproveIn(RequestBody):
    """Optional: `seen` is the `content_version` that was read. With it, a
    text that changed since is not approved (409)."""

    seen: str | None = Field(default=None, max_length=64)


_SHA256 = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class SubmissionIn(RequestBody):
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


class AuthorityAnswerIn(RequestBody):
    """What the authority answered: "accepted", "rejected" (say why in
    `note`) or only a "receipt" or reference that came later."""

    outcome: Literal["accepted", "rejected", "receipt"]
    authority_reference: str | None = Field(default=None, max_length=200)
    receipt_sha256: str | None = _SHA256
    note: str = Field(default="", max_length=5000)


class ProfileCorrectionIn(RequestBody):
    """Correct the regulatory profile frozen on a confirmed incident. Fields
    left out keep their value; `reason` is required."""

    entity_type: str | None = None
    member_state: str | None = None
    nis2_identified_entity: bool | None = None
    nis2_trust_services: bool | None = None
    regimes: list[str] | None = None
    nis2_override_reason: str | None = None
    uk_payment_services: bool | None = None
    uk_financial_stability: bool | None = None
    reason: str


class ErasureIn(RequestBody):
    """Ask for an incident to be erased (brief item H5): one of
    erasure_service.bases and a note of why, which stays in the audit trail."""

    basis: str = Field(max_length=40)
    note: str = Field(default="", max_length=5000)


class PayloadErasureIn(RequestBody):
    """Ask for the quarantined webhook payloads past their retention period
    to be erased; `note` says why and stays in the audit trail."""

    note: str = Field(default="", max_length=5000)


class ProposalRejectIn(RequestBody):
    """Reject the facts a repeat alert proposed; `reason` says why."""

    reason: str


class IncidentReopenIn(RequestBody):
    """Reopen a closed incident; `reason` says why and goes in the audit
    trail."""

    reason: str = Field(default="", max_length=5000)


class IncidentCloseIn(RequestBody):
    """`root_cause` is one of incident_service.ROOT_CAUSES. The rest is needed
    only when statutory deadlines are still open: then a compliance user gives
    one of incident_service.CLOSURE_EXCEPTIONS and a written justification."""

    root_cause: str | None = None
    exception: str | None = None
    justification: str = ""
