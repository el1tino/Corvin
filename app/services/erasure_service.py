"""Erasing an incident, and quarantined webhook payloads past their retention
period (brief item H5; owner answers 15 to 18 in docs/decisions.md).

A compliance user asks, naming one of three legal bases and writing a note.
Nothing is erased until a different person with the same right agrees
(approval_service, ERASURE_KINDS); there is no emergency path. Other checks
still open on the incident come first: an erased incident takes no more
decisions, so they could never be answered. Then, in one transaction:

1. An `incident.erased` event is appended, readable in the chain: the basis,
   its article, the note, who asked and who agreed. Staff names stay (owner
   answer 18), so the note must not name anyone else.
2. The personal text of the incident's records is cleared: title,
   description, raw alert and its reference, written facts and facts outside
   the schema, draft texts and prompts, check reasons and notes, the reason
   of a profile correction, reminder messages, alert deliveries. Its
   reminders end, and the same alert opens a new incident from then on.
3. The incident's audit keys are destroyed and the encrypted content of its
   audit events deleted (app/audit/content.py). The chain still verifies;
   the keyed hashes left in it can no longer confirm a guess.

What stays: the times, statuses, counts and decisions that show the
obligations were met, the authority's reference as proof of a report (the
owner's decision, docs/decisions.md), every hash in the chain, and the content of events
written before audit format 4 (brief rule 5: never rewrite an event). The
erasure record counts those. The owner confirmed (Q3) that no real data was
written before format 4.

Erasure is never automatic: retention_service lists what is past its period.
The legal bases are the owner's reading (answer 17), to be checked by them:
storage limitation (GDPR Article 5(1)(e)), an upheld erasure request
(Article 17(1)), personal data entered by mistake (data minimisation,
Article 5(1)(c)). A firm in Singapore has one: documents with personal data
are kept no longer than a purpose, a law or the business needs them (PDPA
section 25, in the plan the owner approved). That act gives nobody a right to
have data erased.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from ..audit.content import ERASED_EVENT
from ..audit.service import append_event
from ..database import rows_changed
from ..laws import PDPA, laws_of
from ..models import (
    Approval,
    AuditContent,
    AuditEvent,
    CustomerConfig,
    DeadlineReminder,
    DeliveryStatus,
    Incident,
    IncidentKey,
    IncidentStatus,
    NotificationDelivery,
    User,
    WebhookDelivery,
)
from ..schemas.facts import IncidentFacts, deciding_facts
from . import approval_service, incident_lock, permissions, profile_service, retention_service
from .permissions import Action


@dataclass(frozen=True)
class Basis:
    label: str
    legal_basis: str


# Owner answer 17. Effective dates: GDPR (Regulation (EU) 2016/679) applies
# from 25 May 2018 (Article 99(2)), PDPA section 25 from 2 July 2014.
_GDPR_BASES: dict[str, Basis] = {
    "retention_ended": Basis(
        "The retention period ended", "GDPR Art. 5(1)(e), storage limitation: kept no longer than necessary"
    ),
    "erasure_request": Basis(
        "An erasure request was upheld", "GDPR Art. 17(1): the data subject's right to erasure"
    ),
    "entered_by_mistake": Basis(
        "Personal data was entered by mistake",
        "GDPR Art. 5(1)(c), data minimisation: adequate, relevant and limited to what is necessary",
    ),
}
_PDPA_BASES: dict[str, Basis] = {
    "retention_ended": Basis(
        "The retention period ended",
        "PDPA section 25: kept no longer than its purpose, the law or the business needs it",
    ),
    "entered_by_mistake": Basis(
        "Personal data was entered by mistake", "PDPA section 25: no purpose is served by keeping it"
    ),
}
ERASED_TITLE = "Erased incident"
PAYLOAD_ERASED_DETAIL = "(payload erased after its retention period)"


class ErasureError(Exception):
    """This cannot be erased now (409): the incident is open or already
    erased, or there is no period or nothing past it."""


class ErasureInputError(ValueError):
    """An unknown basis or a missing note (422)."""


def _now() -> datetime:
    return datetime.now(UTC)


def bases(profile: dict) -> dict[str, Basis]:
    """What can justify an erasure under the law the firm is under."""
    return _PDPA_BASES if PDPA in (laws_of(profile.get("entity_type")) or ()) else _GDPR_BASES


def _basis(basis: str, profile: dict) -> Basis:
    choices = bases(profile)
    if basis not in choices:
        raise ErasureInputError(f"Unknown legal basis {basis!r}; choose one of {', '.join(choices)}")
    return choices[basis]


def _note(note: str | None) -> str:
    note = (note or "").strip()
    if len(note) < approval_service.MIN_REASON_LENGTH:
        raise ErasureInputError(
            f"Write a note of at least {approval_service.MIN_REASON_LENGTH} characters on why this is "
            "erased. It stays in the audit trail, so do not name the people involved."
        )
    return note


# --- one incident ------------------------------------------------------------------------


def _unanswered(incident: Incident) -> str | None:
    """Why the incident cannot be erased yet, naming its open checks."""
    names = sorted(
        {
            approval_service.label(check)
            for check in incident.approvals
            if check.is_open and check.kind != approval_service.KIND_ERASURE
        }
    )
    if not names:
        return None
    return (
        f"A second person must first answer what still waits for a check on this incident: "
        f"{', '.join(names)}. Nobody could answer it after the erasure"
    )


def request_incident_erasure(
    db: Session, incident: Incident, *, actor: User, basis: str, note: str
) -> Approval:
    """Ask a second person to agree to erasing a closed incident. Commits."""
    permissions.require(actor, Action.ERASE_PERSONAL_DATA)
    chosen, note = _basis(basis, profile_service.governing(db, incident)), _note(note)
    incident_lock.hold(db, incident.id)
    if incident.erased_at is not None:
        raise ErasureError("This incident was already erased")
    if incident.status is not IncidentStatus.CLOSED:
        raise ErasureError("Only a closed incident can be erased: close it first")
    if unanswered := _unanswered(incident):
        raise ErasureError(unanswered)
    check = approval_service.request_erasure(
        db,
        incident,
        kind=approval_service.KIND_ERASURE,
        subject_id=incident.id,
        summary=f"Erase this incident: {chosen.label.lower()}",
        payload={"basis": basis, "legal_basis": chosen.legal_basis},
        actor=actor,
        reason=note,
        now=_now(),
        event_summary=(
            f"{actor.display_label()} asked a second person to agree to erasing this incident: "
            f"{chosen.label.lower()} ({chosen.legal_basis}). Note: {note}"
        ),
    )
    db.commit()
    return check


def _schema_facts(facts: dict | None) -> dict:
    """Only the numbers, yes/no answers and choices the schema defines.
    Anything else a sender or a person added could be text."""
    return {k: v for k, v in deciding_facts(facts or {}).items() if k in IncidentFacts.model_fields}


def erase_incident(db: Session, check: Approval, actor: User) -> None:
    """Carry out an agreed erasure (approval_service.ERASERS). Does not commit."""
    incident = check.about()
    if unanswered := _unanswered(incident):  # asked for since the erasure was
        raise approval_service.ApprovalClosedError(unanswered)
    now = _now()
    # As it was asked for and agreed to.
    label, legal_basis = _GDPR_BASES[check.payload["basis"]].label, check.payload["legal_basis"]
    older = db.scalar(
        select(func.count())
        .select_from(AuditEvent)
        .where(AuditEvent.incident_id == incident.id, AuditEvent.hash_version < 4)
    )
    content_rows = db.scalar(
        select(func.count()).select_from(AuditContent).where(AuditContent.incident_id == incident.id)
    )
    asked_by = check.requested_by.display_label() if check.requested_by else "someone"
    kept = f" {older} event(s) written before audit format 4 keep their content." if older else ""
    append_event(
        db,
        event_type=ERASED_EVENT,
        summary=(
            f"Incident erased: {label.lower()} ({legal_basis}). Asked by {asked_by}, agreed by "
            f"{actor.display_label()}. Note: {check.reason}.{kept}"
        ),
        payload={
            "basis": check.payload["basis"],
            "legal_basis": legal_basis,
            "note": check.reason,
            "approval_id": check.id,
            "requested_by": asked_by,
            "requested_at": check.requested_at.isoformat(),
            "approved_by": actor.display_label(),
            "content_rows_deleted": content_rows,
            "events_before_format_4": older,
        },
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )

    incident.title = ERASED_TITLE
    incident.description = ""
    incident.raw_payload = None
    incident.source_reference = None
    incident.source_key = None
    incident.facts = _schema_facts(incident.facts)
    incident.fact_proposal = None
    incident.dora_form = None
    incident.uk_form = None
    incident.mas_form = None
    incident.post_incident_review = None
    incident.review_reasons = None
    incident.closure_justification = None
    if incident.regulatory_profile:
        incident.regulatory_profile = {**incident.regulatory_profile, "reason": ""}
    for run in incident.classification_runs:
        run.facts_snapshot = _schema_facts(run.facts_snapshot)
    for draft in incident.drafts:
        draft.content = ""
        draft.placeholders = []
        draft.prompt = ""
        draft.deterministic_content = None
        draft.authority_note = None
        draft.sent_file_name = None
    for other in incident.approvals:
        other.reason = ""
        other.decision_note = None
        other.emergency_reason = None
    reminders = select(DeadlineReminder.id).where(DeadlineReminder.incident_id == incident.id)
    db.execute(
        update(DeadlineReminder)
        .where(DeadlineReminder.incident_id == incident.id)
        .values(subject="", body="", resolved_at=func.coalesce(DeadlineReminder.resolved_at, now))
    )
    db.execute(
        update(NotificationDelivery)
        .where(
            NotificationDelivery.reminder_id.in_(reminders),
            NotificationDelivery.status.in_([DeliveryStatus.PENDING.value, DeliveryStatus.SENDING.value]),
        )
        .values(status=DeliveryStatus.CANCELLED.value, claimed_until=None)
    )
    db.execute(
        update(WebhookDelivery)
        .where(WebhookDelivery.incident_id == incident.id)
        .values(quarantined_body=None, detail="")
    )
    incident.erased_at = now
    db.flush()
    # Last: once the keys are gone, nothing more can be written about it.
    db.execute(delete(AuditContent).where(AuditContent.incident_id == incident.id))
    db.execute(delete(IncidentKey).where(IncidentKey.incident_id == incident.id))
    db.flush()


# --- quarantined webhook payloads --------------------------------------------------------


def request_payload_erasure(db: Session, config: CustomerConfig, *, actor: User, note: str) -> Approval:
    """Ask a second person to agree to erasing the quarantined webhook
    payloads past their retention period. Commits."""
    permissions.require(actor, Action.ERASE_PERSONAL_DATA)
    note = _note(note)
    incident_lock.hold_settings(db)
    cutoff = retention_service.cutoff(config, "webhook_payloads")
    if cutoff is None:
        raise ErasureError("No retention period is set for quarantined webhook payloads: set one in Settings")
    count = retention_service.payloads_before(db, cutoff)
    if not count:
        raise ErasureError("Nothing to erase: no quarantined webhook payload is past its retention period")
    basis = bases(profile_service.from_config(config))["retention_ended"]
    before_date = cutoff.date().isoformat()
    check = approval_service.request_erasure(
        db,
        None,
        kind=approval_service.KIND_PAYLOAD_ERASURE,
        subject_id=before_date,
        summary=(
            f"Erase {count} quarantined webhook payload(s) received before {before_date}: "
            "the retention period ended"
        ),
        payload={
            "basis": "retention_ended",
            "legal_basis": basis.legal_basis,
            "before": cutoff.isoformat(),
            "before_date": before_date,
            "count": count,
        },
        actor=actor,
        reason=note,
        now=_now(),
        event_summary=(
            f"{actor.display_label()} asked a second person to agree to erasing {count} quarantined webhook "
            f"payload(s) received before {before_date}. Note: {note}"
        ),
    )
    db.commit()
    return check


def erase_payloads(db: Session, check: Approval, actor: User) -> None:
    """Carry out an agreed payload erasure (approval_service.ERASERS): the
    payloads received before the cutoff the check named. The delivery rows
    stay, with their time, source, outcome and body hash. Does not commit."""
    cutoff = datetime.fromisoformat(check.payload["before"])
    erased = rows_changed(
        db.execute(
            update(WebhookDelivery)
            .where(WebhookDelivery.received_at < cutoff, WebhookDelivery.quarantined_body.is_not(None))
            .values(quarantined_body=None, detail=PAYLOAD_ERASED_DETAIL)
        )
    )
    asked_by = check.requested_by.display_label() if check.requested_by else "someone"
    append_event(
        db,
        event_type="retention.webhook_payloads_erased",
        summary=(
            f"{erased} quarantined webhook payload(s) received before {check.payload['before_date']} erased: "
            f"the retention period ended ({check.payload['legal_basis']}). Asked by {asked_by}, agreed by "
            f"{actor.display_label()}. Note: {check.reason}"
        ),
        payload={
            "basis": check.payload["basis"],
            "legal_basis": check.payload["legal_basis"],
            "note": check.reason,
            "approval_id": check.id,
            "before": check.payload["before"],
            "count": erased,
            "requested_by": asked_by,
            "approved_by": actor.display_label(),
        },
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )


approval_service.register_eraser(approval_service.KIND_ERASURE, erase_incident)
approval_service.register_eraser(approval_service.KIND_PAYLOAD_ERASURE, erase_payloads)
