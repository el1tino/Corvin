"""A second person's check on the decisions that can hide an obligation
(brief item C6).

Two kinds of decision are checked so far.

A confirmed "not reportable" decision on an incident that meets part of a
criterion (a rule fired but the regime's test as a whole was not met), or
that drops a regime the confirmed decision found reportable, needs a written
reason and a check by a second person. The decision takes effect at once:
approval must never be what causes a late filing. Until the check is done
the regime in question keeps its provisional deadlines
(clock_service.provisional_deadlines), so nobody loses sight of the
deadline the decision would remove.

The checker must be allowed to take the decision themselves and must not
be the person who asked for the check, nor the incident's creator. If they
disagree, they say why and the decision is reopened as a review (brief item
C3). When nobody else is available, one person can settle the check alone
with a reason (the owner's emergency path): the check stays flagged until
someone else reviews it, but it no longer blocks closing the incident.

A newer confirmation replaces the decision a check was about, so the check
lapses. Every step is in the audit trail.

A recorded submission (KIND_SUBMISSION) works the same way: it applies at
once, so the clocks that run from it start, but the milestone it meets stays
open (reminders, dashboard, closing) until a second person checks that the
notification reached the authority. If they disagree, the submission stops
counting and a correction can be recorded. For every kind but the "not
reportable" decision, the person who confirmed the classification cannot
check it either (the brief: not the creator or the classifier).

This module never imports incident_service or clock_service.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..models import Approval, ApprovalStatus, ClassificationRun, Incident, IncidentStatus, User
from . import permissions, review_service
from .permissions import Action

KIND_NOT_REPORTABLE = "not_reportable"
KIND_SUBMISSION = "submission"
# The permission the checker needs: the one the decision itself needs.
KIND_ACTIONS: dict[str, Action] = {
    KIND_NOT_REPORTABLE: Action.CONFIRM_CLASSIFICATION,
    KIND_SUBMISSION: Action.RECORD_SUBMISSION,
}
KIND_LABELS = {KIND_NOT_REPORTABLE: '"Not reportable" decision', KIND_SUBMISSION: "Recorded submission"}
MIN_REASON_LENGTH = 20


class ApprovalReasonError(Exception):
    """A reason or a note is missing or too short."""


class ApprovalNotAllowed(Exception):
    """This person may not decide this check."""


class ApprovalClosedError(Exception):
    """The check was already decided, or replaced by a newer decision."""


class ApprovalPendingError(Exception):
    """A check waits for a second person, so the incident can't be closed."""


def _now() -> datetime:
    return datetime.now(UTC)


def _governing_run(incident: Incident) -> ClassificationRun | None:
    confirmed = [r for r in incident.classification_runs if r.is_confirmed]
    return confirmed[-1] if confirmed else None


def _names(frameworks: list[str]) -> str:
    return " and ".join(f.upper() for f in frameworks)


def what(check: Approval) -> str:
    """What the check is about, for sentences: 'the decision that DORA is
    not reportable', 'the recorded submission of DORA initial notification v1'."""
    if check.kind == KIND_SUBMISSION:
        return f"the recorded submission of {check.payload.get('milestone', 'a notification')}"
    return f"the decision that {_names(check.payload.get('frameworks', []))} is not reportable"


def contested_frameworks(results: dict, previous: dict | None) -> dict[str, str]:
    """The regimes a confirmation of `results` would settle as not
    reportable in a way that needs a second person, each with why: a rule
    fired but the regime was found not reportable, or the confirmed decision
    (`previous`) found it reportable and this one does not."""
    contested: dict[str, str] = {}
    for framework, result in results.items():
        name = framework.upper()
        before = (previous or {}).get(framework, {}).get("result")
        if result["result"] == "not_reportable" and result.get("fired_rules"):
            contested[framework] = f"{name} is found not reportable although one of its criteria is met"
        elif before == "reportable" and result["result"] in ("not_reportable", "not_applicable"):
            now = result["result"].replace("_", " ")
            contested[framework] = f"{name} was reportable on the confirmed decision and is now {now}"
    return contested


def checks_on(incident: Incident, run: ClassificationRun) -> list[Approval]:
    return [a for a in incident.approvals if a.kind == KIND_NOT_REPORTABLE and a.subject_id == run.id]


def needs_new_check(incident: Incident, run: ClassificationRun) -> bool:
    """False when a check on this run is already waiting or was approved:
    confirming the same run again doesn't ask twice. After a disagreement
    it asks again."""
    return not any(a.is_open or a.status == ApprovalStatus.APPROVED for a in checks_on(incident, run))


def required_reason(contested: dict[str, str], reason: str | None) -> str:
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise ApprovalReasonError(
            f"{'; '.join(contested.values())}. Give a reason of at least {MIN_REASON_LENGTH} characters: "
            "a second person will check the decision."
        )
    return reason


def contested_regimes(incident: Incident) -> list[str]:
    """The regimes the governing decision found not reportable whose check
    is not settled: still waiting for a second person, or rejected. They
    keep their provisional deadlines."""
    run = _governing_run(incident)
    if run is None:
        return []
    found: list[str] = []
    for check in checks_on(incident, run):
        if check.status == ApprovalStatus.REJECTED or (check.is_open and check.emergency_at is None):
            found += [f for f in check.payload.get("frameworks", []) if f not in found]
    return found


def blocking(incident: Incident) -> list[Approval]:
    """Checks that keep the incident open: waiting for a second person and
    not settled on the emergency path."""
    return [a for a in incident.approvals if a.is_open and a.emergency_at is None]


def _create(
    db: Session,
    incident: Incident,
    *,
    kind: str,
    subject_id: str,
    summary: str,
    payload: dict,
    actor: User,
    reason: str,
    now: datetime,
    event_summary: str,
) -> Approval:
    check = Approval(
        kind=kind,
        status=ApprovalStatus.PENDING.value,
        # Through the relationship, so incident.approvals includes it before
        # the commit (the deadline history is recorded in the same step).
        incident=incident,
        subject_id=subject_id,
        summary=summary,
        payload=payload,
        requested_by_id=actor.id,
        requested_at=now,
        reason=reason,
    )
    db.add(check)
    db.flush()
    append_event(
        db,
        event_type="approval.requested",
        summary=event_summary,
        payload={"approval_id": check.id, "kind": kind, "reason": reason, **payload},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    return check


def request_check(
    db: Session,
    incident: Incident,
    run: ClassificationRun,
    contested: dict[str, str],
    *,
    actor: User,
    reason: str,
    now: datetime,
) -> Approval:
    frameworks = list(contested)
    return _create(
        db,
        incident,
        kind=KIND_NOT_REPORTABLE,
        subject_id=run.id,
        summary="; ".join(contested.values()),
        payload={"frameworks": frameworks, "classification_run_id": run.id, "why": contested},
        actor=actor,
        reason=reason,
        now=now,
        event_summary=(
            f"{actor.display_label()} asked a second person to check the decision that "
            f"{_names(frameworks)} is not reportable: {reason}"
        ),
    )


def request_submission_check(
    db: Session, incident: Incident, draft, *, milestone: str, actor: User, now: datetime
) -> Approval:
    """A second person must check that `draft`, recorded as submitted,
    reached the authority. `milestone` names it: 'DORA initial notification v1'."""
    submitted = draft.submitted_at.strftime("%Y-%m-%d %H:%M")
    return _create(
        db,
        incident,
        kind=KIND_SUBMISSION,
        subject_id=draft.id,
        summary=f"{milestone} recorded as submitted at {submitted} UTC",
        payload={
            "frameworks": [draft.framework],
            "draft_id": draft.id,
            "stage": draft.stage.value,
            "milestone": milestone,
            "submitted_at": draft.submitted_at.isoformat(),
        },
        actor=actor,
        reason="",
        now=now,
        event_summary=(
            f"{actor.display_label()} asked a second person to check that {milestone} reached the authority"
        ),
    )


def submission_state(incident: Incident, draft) -> str | None:
    """'unchecked', 'settled' or 'rejected' for a recorded submission by its
    latest check; None when it has none (recorded before checks existed)."""
    checks = [a for a in incident.approvals if a.kind == KIND_SUBMISSION and a.subject_id == draft.id]
    if not checks:
        return None
    latest = checks[-1]
    if latest.status == ApprovalStatus.REJECTED:
        return "rejected"
    return "settled" if latest.is_settled else "unchecked"


def lapse_replaced(
    db: Session, incident: Incident, run: ClassificationRun, *, actor: User, now: datetime
) -> None:
    """A confirmation of `run` replaces the decision of every check still
    open on another run."""
    for check in incident.approvals:
        if check.kind != KIND_NOT_REPORTABLE or not check.is_open or check.subject_id == run.id:
            continue
        check.status = ApprovalStatus.LAPSED.value
        check.decided_at = now
        append_event(
            db,
            event_type="approval.lapsed",
            summary=(
                f"The check on {_names(check.payload.get('frameworks', []))} lapsed: "
                "a newer decision replaced it"
            ),
            payload={"approval_id": check.id, "classification_run_id": run.id},
            incident_id=incident.id,
            actor_id=actor.id,
            actor_label=actor.display_label(),
        )


def why_not(user: User, check: Approval) -> str | None:
    """Why this person may not decide the check; None if they may."""
    action = KIND_ACTIONS[check.kind]
    if not permissions.allowed(user, action):
        return permissions.denial_message(action)
    if user.id in (check.requested_by_id, check.emergency_by_id):
        return "You made or settled this decision, so another person must check it"
    incident = check.incident
    if incident is not None and incident.created_by_id == user.id:
        return "You created the incident, so another person must check this decision"
    if check.kind != KIND_NOT_REPORTABLE and incident is not None:
        governing = _governing_run(incident)
        if governing is not None and governing.confirmed_by_id == user.id:
            return "You confirmed the classification, so another person must check this"
    return None


def may_settle_alone(user: User, check: Approval) -> bool:
    """Whether to offer this person the emergency path: someone who could
    take the decision but may not check it, such as the person who made it."""
    return (
        check.is_open
        and check.emergency_at is None
        and permissions.allowed(user, KIND_ACTIONS[check.kind])
        and why_not(user, check) is not None
    )


def confirm_needs_check(incident: Incident, run: ClassificationRun) -> dict[str, str]:
    """What confirming `run` now would need a second person's check for,
    with why; empty when nothing would."""
    if not needs_new_check(incident, run):
        return {}
    previous = _governing_run(incident)
    contested = contested_frameworks(
        run.results, previous.results if previous is not None and previous.id != run.id else None
    )
    # Confirming a run again after a disagreement asks again for what was
    # disagreed with, even when the run is now compared with itself.
    for check in checks_on(incident, run):
        if check.status == ApprovalStatus.REJECTED:
            for framework in check.payload.get("frameworks", []):
                if run.results.get(framework, {}).get("result") in ("not_reportable", "not_applicable"):
                    contested.setdefault(framework, f"{framework.upper()}: a second person disagreed before")
    return contested


def disagreed(incident: Incident) -> bool:
    """A second person disagreed with the governing decision."""
    run = _governing_run(incident)
    return run is not None and any(c.status == ApprovalStatus.REJECTED for c in checks_on(incident, run))


STATUS_TEXT = {
    "waiting": "waiting for a second person",
    "alone": "settled alone, review pending",
    ApprovalStatus.APPROVED.value: "checked",
    ApprovalStatus.REJECTED.value: "disagreed",
    ApprovalStatus.LAPSED.value: "replaced by a newer decision",
}


def status_key(check: Approval) -> str:
    if check.is_open:
        return "alone" if check.emergency_at is not None else "waiting"
    return check.status


def _open(check: Approval) -> None:
    if not check.is_open:
        raise ApprovalClosedError(f"This check is already {check.status}")


def _allowed(user: User, check: Approval) -> None:
    refusal = why_not(user, check)
    if refusal:
        raise ApprovalNotAllowed(refusal)


def approve(db: Session, check: Approval, *, actor: User, note: str = "") -> Approval:
    _open(check)
    _allowed(actor, check)
    now = _now()
    note = (note or "").strip()
    was_emergency = check.emergency_at is not None
    check.status = ApprovalStatus.APPROVED.value
    check.decided_by_id = actor.id
    check.decided_at = now
    check.decision_note = note or None
    verb = "reviewed and agreed with" if was_emergency else "checked and agreed with"
    append_event(
        db,
        event_type="approval.approved",
        summary=f"{actor.display_label()} {verb} {what(check)}" + (f": {note}" if note else ""),
        payload={"approval_id": check.id, "note": note, "after_emergency": was_emergency},
        incident_id=check.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(check)
    return check


def reject(db: Session, check: Approval, *, actor: User, note: str) -> Approval:
    """The second person disagrees. A "not reportable" decision is reopened
    as a review, and the regime keeps its provisional deadlines until someone
    confirms a decision again; a recorded submission stops counting. A
    closed incident is reopened."""
    _open(check)
    _allowed(actor, check)
    note = (note or "").strip()
    if len(note) < MIN_REASON_LENGTH:
        raise ApprovalReasonError(f"Say why you disagree, in at least {MIN_REASON_LENGTH} characters")
    now = _now()
    frameworks = check.payload.get("frameworks", [])
    check.status = ApprovalStatus.REJECTED.value
    check.decided_by_id = actor.id
    check.decided_at = now
    check.decision_note = note
    append_event(
        db,
        event_type="approval.rejected",
        summary=f"{actor.display_label()} disagreed with {what(check)}: {note}",
        payload={"approval_id": check.id, "note": note},
        incident_id=check.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    incident = check.incident
    if incident.status is IncidentStatus.CLOSED:
        _reopen(db, incident, actor=actor)
    run = next((r for r in incident.classification_runs if r.id == check.subject_id), None)
    if check.kind == KIND_NOT_REPORTABLE and run is not None:
        reasons = [
            f"{f.upper()}: a second person disagreed that it is not reportable: {note}" for f in frameworks
        ]
        review_service.open_or_update(
            db,
            incident,
            reasons=(incident.review_reasons or []) + reasons if incident.review_opened_at else reasons,
            governing=run,
            trigger="a second person's check",
            actor_id=actor.id,
            actor_label=actor.display_label(),
            now=now,
        )
    db.commit()
    db.refresh(check)
    return check


def _reopen(db: Session, incident: Incident, *, actor: User) -> None:
    """Undo a closing that a disagreement makes premature. The closing
    stays in the audit trail."""
    before = {
        "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
        "closed_by_id": incident.closed_by_id,
        "closure_exception": incident.closure_exception,
    }
    incident.status = (
        IncidentStatus.CONFIRMED
        if incident.classification_confirmed_at
        else IncidentStatus.PENDING_CONFIRMATION
    )
    incident.closed_at = None
    incident.closed_by_id = None
    incident.closure_exception = None
    incident.closure_justification = None
    append_event(
        db,
        event_type="incident.reopened",
        summary=f"Incident reopened: {actor.display_label()} disagreed with a decision it was closed on",
        payload={"before": before},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )


def settle_alone(db: Session, check: Approval, *, actor: User, reason: str) -> Approval:
    """The emergency path: one person settles the check with a reason. It
    stays flagged, waiting for someone else's review afterwards."""
    _open(check)
    if check.emergency_at is not None:
        raise ApprovalClosedError("This check was already settled on the emergency path")
    permissions.require(actor, KIND_ACTIONS[check.kind])
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise ApprovalReasonError(
            f"Say why nobody else can check this now, in at least {MIN_REASON_LENGTH} characters"
        )
    check.emergency_by_id = actor.id
    check.emergency_at = _now()
    check.emergency_reason = reason
    append_event(
        db,
        event_type="approval.emergency",
        summary=(
            f"{actor.display_label()} settled the check on {what(check)} alone, on the emergency path: "
            f"{reason}. Someone else must review it afterwards."
        ),
        payload={"approval_id": check.id, "reason": reason},
        incident_id=check.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(check)
    return check
