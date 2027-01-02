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

Clock overrides and applicability exclusions (HELD_KINDS) work the other
way round: the change is held and applies only once a second person checks
it, because holding it keeps the earlier deadlines running. Only changes
that would make a deadline still to meet fall later or disappear, or stop a
regime applying, are held; those are a profile correction, a change on a
confirmed incident to what its deadlines run from (HELD_VALUES), and a
Settings change that stops a regime applying. The emergency path applies the change at once,
flagged; a disagreement after that undoes it, which only brings deadlines
back, so it needs no check of its own. A held change whose starting values
changed meanwhile lapses instead of applying.

Erasures (ERASURE_KINDS, brief item H5) are held too: a compliance user
asks, with a legal basis and a note, and nothing is erased until a
different person with the same right agrees. There is no emergency path
(owner answer 16), and a disagreement changes nothing, so it reopens
nothing. erasure_service registers what each erasure does in ERASERS.

A claim that the people affected need not be told of a breach, or not one by
one (KIND_NOT_TOLD, individuals_service) counts for nothing until a second
person agrees: they stay owed the message, which keeps the incident open. A
newer confirmation lapses it, since it was made on the older decision's facts.

This module never imports incident_service, clock_service, profile_service,
config_service or erasure_service: they register how to read and set their
values in HOLDERS, and erasures in ERASERS.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..laws import law_name
from ..models import Approval, ApprovalStatus, ClassificationRun, Incident, IncidentStatus, User
from ..plain_text import sentence_case
from . import incident_lock, permissions, review_service
from .permissions import Action

KIND_NOT_REPORTABLE = "not_reportable"
KIND_SUBMISSION = "submission"
KIND_PROFILE = "profile_correction"
KIND_TIMESTAMPS = "timestamps"
KIND_SETTINGS = "settings_exclusion"
KIND_ERASURE = "incident_erasure"
KIND_PAYLOAD_ERASURE = "webhook_payload_erasure"
KIND_NOT_TOLD = "individuals_not_told"
# Changes that wait for the check before they apply.
HELD_KINDS = (KIND_PROFILE, KIND_TIMESTAMPS, KIND_SETTINGS)
# Erasures: carried out once a second person agrees; no emergency path.
ERASURE_KINDS = (KIND_ERASURE, KIND_PAYLOAD_ERASURE)
# The permission the checker needs: the one the decision itself needs.
KIND_ACTIONS: dict[str, Action] = {
    KIND_NOT_REPORTABLE: Action.CONFIRM_CLASSIFICATION,
    KIND_SUBMISSION: Action.RECORD_SUBMISSION,
    KIND_PROFILE: Action.CORRECT_PROFILE,
    KIND_TIMESTAMPS: Action.EDIT_FACTS,
    KIND_SETTINGS: Action.CHANGE_SETTINGS,
    KIND_ERASURE: Action.ERASE_PERSONAL_DATA,
    KIND_PAYLOAD_ERASURE: Action.ERASE_PERSONAL_DATA,
    KIND_NOT_TOLD: Action.EXEMPT_NOTICE,
}
KIND_LABELS = {
    KIND_NOT_REPORTABLE: '"Not reportable" decision',
    KIND_SUBMISSION: "Recorded submission",
    KIND_PROFILE: "Profile correction",
    KIND_TIMESTAMPS: "Detection or awareness time",
    KIND_SETTINGS: "Regime exclusion in Settings",
    KIND_ERASURE: "Erasure of this incident",
    KIND_PAYLOAD_ERASURE: "Erasure of quarantined webhook payloads",
    KIND_NOT_TOLD: "Not telling the people affected",
}
# What deadlines run from that a person enters (clock_service.runs_from).
HELD_VALUES = {
    "detected_at": "detection time",
    "awareness_at": "awareness time",
    "uk_final_expected_on": "expected day of the final report",
    "uk_resolved_at": "time it was resolved",
    "uk_payments_affected": "answer on payment services",
    "nis2_trust_services_affected": "answer on trust services",
    "mas_discovered_at": "time of discovery",
    "mas_final_allowed_on": "later day that MAS allowed for the final report",
}
MIN_REASON_LENGTH = 20


@dataclass(frozen=True)
class Holder:
    """How to read and set the values a held change is about.

    current(db, check) returns them as they are now, in the form of the
    check's payload["from"]; apply(db, check, values, actor, how) sets them,
    audits it with `how` ('asked by X and checked by Y') and records any new
    deadline version, without committing."""

    current: Callable[[Session, Approval], dict]
    apply: Callable[[Session, Approval, dict, User, str], None]


HOLDERS: dict[str, Holder] = {}
# What each erasure does once agreed: erase(db, check, actor), without committing.
ERASERS: dict[str, Callable[[Session, Approval, User], None]] = {}


def register(kind: str, *, current: Callable, apply: Callable) -> None:
    HOLDERS[kind] = Holder(current, apply)


def register_eraser(kind: str, erase: Callable[[Session, Approval, User], None]) -> None:
    ERASERS[kind] = erase


class ApprovalReasonError(Exception):
    """A reason or a note is missing or too short."""


class ApprovalNotAllowed(Exception):
    """This person may not decide this check."""


class ApprovalClosedError(Exception):
    """The check was already decided, or replaced by a newer decision."""


class ApprovalStaleError(ApprovalClosedError):
    """The values a held change started from changed since it was asked
    for, so it lapsed instead of applying."""


class ApprovalPendingError(Exception):
    """A check waits for a second person, so the incident can't be closed."""


def _now() -> datetime:
    return datetime.now(UTC)


def _governing_run(incident: Incident) -> ClassificationRun | None:
    confirmed = [r for r in incident.classification_runs if r.is_confirmed]
    return confirmed[-1] if confirmed else None


def _names(frameworks: list[str]) -> str:
    return " and ".join(law_name(f) for f in frameworks)


def value_names(names: Iterable[str]) -> str:
    """'detection or awareness time', 'answer on payment services'."""
    times = {"detected_at", "awareness_at"}
    listed = ["detection or awareness time"] if times & set(names) else []
    return " and the ".join(listed + [HELD_VALUES[name] for name in names if name not in times])


def changed_values(check: Approval) -> str | None:
    """Which of HELD_VALUES a check is about, for one that is about them."""
    return value_names(check.payload["from"]) if check.kind == KIND_TIMESTAMPS else None


def label(check: Approval) -> str:
    """What the check is called in a heading or a list."""
    values = changed_values(check)
    if check.kind == KIND_NOT_TOLD:
        return KIND_LABELS[KIND_NOT_TOLD] + _one_by_one(check)
    return sentence_case(values) if values else KIND_LABELS.get(check.kind, check.kind)


def _one_by_one(check: Approval) -> str:
    """Under the GDPR a public notice may tell them instead."""
    return " one by one" if "gdpr" in check.payload.get("frameworks", []) else ""


def what(check: Approval) -> str:
    """What the check is about, for sentences: 'the decision that DORA is
    not reportable', 'the recorded submission of DORA initial notification v1'."""
    if check.kind == KIND_SUBMISSION:
        return f"the recorded submission of {check.payload.get('milestone', 'a notification')}"
    if check.kind == KIND_PROFILE:
        return "the correction of the regulatory profile"
    if values := changed_values(check):
        return f"the change to the {values}"
    if check.kind == KIND_SETTINGS:
        return f"the change to Settings that stops {_names(check.payload.get('frameworks', []))} applying"
    if check.kind == KIND_ERASURE:
        return "the erasure of this incident"
    if check.kind == KIND_NOT_TOLD:
        return f"the decision not to tell the people affected{_one_by_one(check)}"
    if check.kind == KIND_PAYLOAD_ERASURE:
        return (
            f"the erasure of quarantined webhook payloads received before {check.payload.get('before_date')}"
        )
    return f"the decision that {_names(check.payload.get('frameworks', []))} is not reportable"


def contested_frameworks(results: dict, previous: dict | None) -> dict[str, str]:
    """The regimes a confirmation of `results` would settle as not
    reportable in a way that needs a second person, each with why: a rule
    fired but the regime was found not reportable, or the confirmed decision
    (`previous`) found it reportable and this one does not."""
    contested: dict[str, str] = {}
    for framework, result in results.items():
        name = law_name(framework)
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


def required_reason(contested: dict[str, str], reason: str | None, *, held: bool = False) -> str:
    """The reason, or ApprovalReasonError saying why one is needed."""
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON_LENGTH:
        then = (
            "a second person must check the change before it applies"
            if held
            else "a second person will check the decision"
        )
        why = "; ".join(contested.values())
        raise ApprovalReasonError(f"{why}. Give a reason of at least {MIN_REASON_LENGTH} characters: {then}.")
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


def undecided_regimes(incident: Incident) -> list[str]:
    """The regimes the governing decision left undecided, because a fact it
    needed was unknown. Nobody has settled that they are not reportable, so
    they keep their provisional deadlines too."""
    run = _governing_run(incident)
    if run is None:
        return []
    return [f for f, result in run.results.items() if result["result"] == "needs_human_input"]


def blocking(incident: Incident) -> list[Approval]:
    """Checks that keep the incident open: waiting for a second person and
    not settled on the emergency path."""
    return [a for a in incident.approvals if a.is_open and a.emergency_at is None]


def _create(
    db: Session,
    incident: Incident | None,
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
        incident_id=incident.id if incident is not None else None,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    return check


def _lapse(
    db: Session, check: Approval, *, actor: User, now: datetime, why: str, payload: dict | None = None
) -> None:
    check.status = ApprovalStatus.LAPSED.value
    check.decided_at = now
    append_event(
        db,
        event_type="approval.lapsed",
        summary=f"The check on {what(check)} lapsed: {why}",
        payload={"approval_id": check.id, **(payload or {})},
        incident_id=check.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )


def _same_values(one: dict, other: dict) -> bool:
    """Detection and awareness are entered together, so they count as one."""
    both = {"detected_at": "times", "awareness_at": "times"}
    return bool({both.get(n, n) for n in one} & {both.get(n, n) for n in other})


def request_change(
    db: Session,
    incident: Incident | None,
    *,
    kind: str,
    subject_id: str,
    summary: str,
    before: dict,
    after: dict,
    effects: list[str],
    frameworks: list[str],
    actor: User,
    reason: str,
    now: datetime,
) -> Approval:
    """Hold a change until a second person checks it. A newer request for
    the same thing replaces one still waiting; one for another value of the
    same incident leaves it."""
    open_ = (
        incident.approvals
        if incident is not None
        else db.execute(
            select(Approval).where(Approval.kind == kind, Approval.status == ApprovalStatus.PENDING.value)
        ).scalars()
    )
    for older in list(open_):
        if (
            older.kind == kind
            and older.subject_id == subject_id
            and older.is_open
            and older.emergency_at is None
            and (kind != KIND_TIMESTAMPS or _same_values(older.payload["from"], before))
        ):
            _lapse(db, older, actor=actor, now=now, why="a newer request replaced it")
    check = _create(
        db,
        incident,
        kind=kind,
        subject_id=subject_id,
        summary=summary,
        payload={"frameworks": frameworks, "from": before, "to": after, "effects": effects},
        actor=actor,
        reason=reason,
        now=now,
        event_summary=(
            f"{actor.display_label()} asked a second person to check {summary[0].lower()}{summary[1:]}: "
            f"{reason}. It is held until then: " + "; ".join(effects)
        ),
    )
    return check


def request_erasure(
    db: Session,
    incident: Incident | None,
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
    """Hold an erasure until a second person agrees. A newer request for the
    same thing replaces one still waiting."""
    open_ = (
        incident.approvals
        if incident is not None
        else db.execute(
            select(Approval).where(Approval.kind == kind, Approval.status == ApprovalStatus.PENDING.value)
        ).scalars()
    )
    for older in list(open_):
        if older.kind == kind and older.subject_id == subject_id and older.is_open:
            _lapse(db, older, actor=actor, now=now, why="a newer request replaced it")
    return _create(
        db,
        incident,
        kind=kind,
        subject_id=subject_id,
        summary=summary,
        payload={"frameworks": [], **payload},
        actor=actor,
        reason=reason,
        now=now,
        event_summary=event_summary,
    )


def _apply(db: Session, check: Approval, values: dict, *, actor: User, how: str) -> None:
    HOLDERS[check.kind].apply(db, check, values, actor, how)


def _still(db: Session, check: Approval, values: dict) -> bool:
    return HOLDERS[check.kind].current(db, check) == values


def _apply_held(db: Session, check: Approval, *, actor: User, how: str) -> None:
    """Apply a held change, or lapse it (and raise) when what it starts from
    changed since it was asked for. Not on a closed incident: one held there
    before closing locked an incident waits for it to be reopened."""
    if check.incident is not None:
        incident_lock.hold_open(db, check.incident)
    if not _still(db, check, check.payload["from"]):
        _lapse(db, check, actor=actor, now=_now(), why="the values it starts from changed since")
        db.commit()
        raise ApprovalStaleError(
            "The values this change starts from changed since it was asked for, so it was not applied. "
            "Ask again if it is still needed."
        )
    _apply(db, check, check.payload["to"], actor=actor, how=how)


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


def request_not_told(
    db: Session,
    incident: Incident,
    run: ClassificationRun,
    *,
    regime: str,
    condition: str,
    in_words: str,
    law: str,
    actor: User,
    reason: str,
    now: datetime,
) -> Approval:
    """A second person must agree that a condition is met under which the
    people affected need not be told (individuals_service.claim)."""
    return _create(
        db,
        incident,
        kind=KIND_NOT_TOLD,
        subject_id=run.id,
        summary=f"{in_words} ({law})",
        payload={
            "frameworks": [regime],
            "classification_run_id": run.id,
            "condition": condition,
            "law": law,
        },
        actor=actor,
        reason=reason,
        now=now,
        event_summary=(
            f"{actor.display_label()} asked a second person to agree that the people affected need not be "
            f"told{' one by one' if regime == 'gdpr' else ''} ({law}): {reason}"
        ),
    )


def request_submission_check(
    db: Session, incident: Incident, draft, *, milestone: str, actor: User, now: datetime
) -> Approval:
    """A second person must check that `draft`, recorded as submitted,
    reached the authority. `milestone` names it: 'DORA initial notification v1'."""
    submitted = draft.submitted_at.strftime("%Y-%m-%d %H:%M")
    # What the second person checks against (brief item H1).
    evidence = f", authority reference {draft.authority_reference}" if draft.authority_reference else ""
    if draft.submission_verified is False:
        evidence += " (unverified: no reference or receipt for this time)"
    # Who answered a call is not named here: a check outlives the incident's
    # erasure, and the name of someone outside the firm should not.
    done, arrived = ("made", "was made") if draft.is_call else ("submitted", "reached the authority")
    return _create(
        db,
        incident,
        kind=KIND_SUBMISSION,
        subject_id=draft.id,
        summary=f"{milestone} recorded as {done} at {submitted} UTC{evidence}",
        payload={
            "frameworks": [draft.framework],
            "draft_id": draft.id,
            "stage": draft.stage.value,
            "milestone": milestone,
            "submitted_at": draft.submitted_at.isoformat(),
            "authority_reference": draft.authority_reference,
            "verified": draft.submission_verified,
        },
        actor=actor,
        reason="",
        now=now,
        event_summary=(f"{actor.display_label()} asked a second person to check that {milestone} {arrived}"),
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
        if (
            check.kind not in (KIND_NOT_REPORTABLE, KIND_NOT_TOLD)
            or not check.is_open
            or check.subject_id == run.id
        ):
            continue
        _lapse(
            db,
            check,
            actor=actor,
            now=now,
            why="a newer decision replaced it",
            payload={"classification_run_id": run.id},
        )


def why_not(user: User, check: Approval) -> str | None:
    """Why this person may not decide the check; None if they may."""
    action = KIND_ACTIONS[check.kind]
    if not permissions.allowed(user, action):
        return permissions.denial_message(action)
    if check.kind in ERASURE_KINDS:
        # Owner answer 16: a different person from the one who asked.
        return (
            "You asked for this erasure, so another person must check it"
            if user.id == check.requested_by_id
            else None
        )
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
        check.kind not in ERASURE_KINDS
        and check.is_open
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
                    contested.setdefault(
                        framework, f"{law_name(framework)}: a second person disagreed before"
                    )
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


def _hold(db: Session, check: Approval) -> None:
    """Two people deciding at once: the second one finds it decided."""
    if check.incident_id is not None:
        incident_lock.hold(db, check.incident_id)
    else:
        incident_lock.hold_settings(db)


def _open(check: Approval) -> None:
    if not check.is_open:
        raise ApprovalClosedError(f"This check is already {check.status}")


def _allowed(user: User, check: Approval) -> None:
    refusal = why_not(user, check)
    if refusal:
        raise ApprovalNotAllowed(refusal)


def _asked(check: Approval) -> str:
    who = check.requested_by.display_label() if check.requested_by else "someone"
    return f"asked by {who} ({check.reason})"


def approve(db: Session, check: Approval, *, actor: User, note: str = "") -> Approval:
    """Agree. A held change applies now, unless it was already applied on
    the emergency path."""
    _hold(db, check)
    _open(check)
    _allowed(actor, check)
    note = (note or "").strip()
    was_emergency = check.emergency_at is not None
    if check.kind in HELD_KINDS and not was_emergency:
        _apply_held(db, check, actor=actor, how=f"{_asked(check)} and checked by {actor.display_label()}")
    now = _now()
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
    if check.kind in ERASURE_KINDS:
        ERASERS[check.kind](db, check, actor)
    db.commit()
    db.refresh(check)
    return check


def reject(db: Session, check: Approval, *, actor: User, note: str) -> Approval:
    """The second person disagrees. A "not reportable" decision is reopened
    as a review, and the regime keeps its provisional deadlines until someone
    confirms a decision again; a recorded submission stops counting; people
    who would not have been told are owed the message again; a held
    change is not applied, or undone if it was applied alone. A closed
    incident is reopened, unless nothing changed."""
    _hold(db, check)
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
    if check.kind in HELD_KINDS:
        _undo(db, check, actor=actor, note=note)
    incident = check.incident
    if incident is None:
        db.commit()
        db.refresh(check)
        return check
    # A held change never applied changes nothing, so it reopens nothing;
    # nor does an erasure, which is never carried out alone.
    changed_nothing = (check.kind in HELD_KINDS and check.emergency_at is None) or check.kind in ERASURE_KINDS
    if incident.status is IncidentStatus.CLOSED and not changed_nothing:
        reopen(
            db,
            incident,
            actor=actor,
            summary=f"Incident reopened: {actor.display_label()} disagreed with a decision it was closed on",
        )
    run = next((r for r in incident.classification_runs if r.id == check.subject_id), None)
    if check.kind == KIND_NOT_REPORTABLE and run is not None:
        reasons = [
            f"{law_name(f)}: a second person disagreed that it is not reportable: {note}" for f in frameworks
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


def _undo(db: Session, check: Approval, *, actor: User, note: str) -> None:
    """A disagreement with a held change: one never applied is simply not
    applied; one applied on the emergency path is undone, if nothing
    changed it since."""
    if check.emergency_at is None:
        return
    if not _still(db, check, check.payload["to"]):
        append_event(
            db,
            event_type="approval.not_undone",
            summary=(
                f"{sentence_case(what(check))} was not undone: the values changed again since. "
                "Check them by hand"
            ),
            payload={"approval_id": check.id},
            incident_id=check.incident_id,
            actor_id=actor.id,
            actor_label=actor.display_label(),
        )
        return
    _apply(
        db,
        check,
        check.payload["from"],
        actor=actor,
        how=f"undoing a change a second person disagreed with ({note})",
    )


def reopen(
    db: Session, incident: Incident, *, actor: User, summary: str, payload: dict | None = None
) -> None:
    """Undo a closing, back to the status the incident had. The closing stays
    in the audit trail. An erasure still waiting lapses: only a closed
    incident can be erased. Does not commit."""
    before = {
        "closed_at": incident.closed_at.isoformat() if incident.closed_at else None,
        "closed_by_id": incident.closed_by_id,
        "closure_exception": incident.closure_exception,
        "root_cause": incident.root_cause,
    }
    runs = incident.classification_runs
    if not runs:
        incident.status = IncidentStatus.NEW
    elif runs[-1].is_confirmed:
        incident.status = IncidentStatus.CONFIRMED
    else:
        incident.status = IncidentStatus.PENDING_CONFIRMATION
    incident.closed_at = None
    incident.closed_by_id = None
    incident.closure_exception = None
    incident.closure_justification = None
    append_event(
        db,
        event_type="incident.reopened",
        summary=summary,
        payload={**(payload or {}), "before": before},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    for check in incident.approvals:
        if check.kind == KIND_ERASURE and check.is_open:
            _lapse(db, check, actor=actor, now=_now(), why="the incident was reopened")


def settle_alone(db: Session, check: Approval, *, actor: User, reason: str) -> Approval:
    """The emergency path: one person settles the check with a reason. It
    stays flagged, waiting for someone else's review afterwards."""
    _hold(db, check)
    _open(check)
    if check.kind in ERASURE_KINDS:
        raise ApprovalNotAllowed("An erasure has no emergency path: another person must check it")
    if check.emergency_at is not None:
        raise ApprovalClosedError("This check was already settled on the emergency path")
    permissions.require(actor, KIND_ACTIONS[check.kind])
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise ApprovalReasonError(
            f"Say why nobody else can check this now, in at least {MIN_REASON_LENGTH} characters"
        )
    if check.kind in HELD_KINDS:
        _apply_held(db, check, actor=actor, how=f"{_asked(check)} and applied alone on the emergency path")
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
