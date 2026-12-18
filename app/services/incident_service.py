"""Orchestrates incident intake and classification: wires the pure
rules_engine to the database and the audit trail. Route handlers (both the
JSON API and the dashboard's form posts) call into this module rather than
touching models or the rules engine directly, so webhook intake and manual
intake stay behavior-identical.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..models import (
    Approval,
    ClassificationRun,
    CustomerConfig,
    Incident,
    IncidentSource,
    IncidentStatus,
    User,
)
from ..models.customer_config import SINGLETON_ID
from ..rules_engine import evaluate_all, load_all_rulesets
from . import approval_service, clock_service, deadline_service, permissions, profile_service, review_service
from .approval_service import ApprovalPendingError
from .clock_service import OpenDeadline
from .permissions import Action
from .review_service import ProposalPendingError, ReviewOpenError

_RULESETS = load_all_rulesets()


def create_incident(
    db: Session,
    *,
    title: str,
    description: str = "",
    source: IncidentSource,
    source_system: str = "",
    source_reference: str | None = None,
    raw_payload: dict | None = None,
    facts: dict[str, Any] | None = None,
    detected_at: datetime | None = None,
    awareness_at: datetime | None = None,
    created_by: User | None = None,
    source_key: str | None = None,
) -> Incident:
    if created_by is not None:
        permissions.require(created_by, Action.CREATE_INCIDENT)
    incident = Incident(
        title=title,
        description=description,
        source=source,
        source_system=source_system,
        source_reference=source_reference,
        source_key=source_key,
        raw_payload=raw_payload,
        facts=facts or {},
        detected_at=detected_at,
        awareness_at=awareness_at,
        created_by_id=created_by.id if created_by else None,
    )
    db.add(incident)
    db.flush()

    append_event(
        db,
        event_type="incident.created",
        summary=f"Incident '{title}' created via {source.value}"
        + (f" ({source_system})" if source_system else ""),
        payload={
            "source": source.value,
            "source_system": source_system,
            "source_reference": source_reference,
        },
        incident_id=incident.id,
        actor_id=created_by.id if created_by else None,
        actor_label=created_by.display_label() if created_by else f"webhook:{source_system or 'unknown'}",
    )
    db.commit()
    db.refresh(incident)
    return incident


def source_key(source_system: str, source_reference: str | None) -> str | None:
    """What identifies one alert from one sending system, or None when the
    alert has no reference and so cannot be matched."""
    if not source_reference:
        return None
    return hashlib.sha256(json.dumps([source_system, source_reference]).encode("utf-8")).hexdigest()


def _find_by_source_key(db: Session, key: str) -> Incident | None:
    return db.execute(select(Incident).where(Incident.source_key == key)).scalar_one_or_none()


# How often a webhook delivery that lost a race to another delivery of the
# same alert looks again before giving up. Audit writes no longer race for
# sequence numbers: they queue on the chain head (app/audit/service.py).
_DELIVERY_ATTEMPTS = 5


def _propose_from_repeat(
    db: Session, incident: Incident, facts: dict
) -> tuple[dict, _Evaluation | None, list[str]]:
    """What a repeat alert would change on a confirmed incident: (the facts
    it proposes, merged with any proposal already waiting; the rules run on
    them; why that is a material change). Nothing is written."""
    governing = latest_confirmed_run(incident)
    if governing is None or incident.status is IncidentStatus.CLOSED:
        return {}, None, []
    waiting = (incident.fact_proposal or {}).get("facts", {})
    proposed = {k: v for k, v in {**waiting, **facts}.items() if incident.facts.get(k) != v}
    snapshot = {**incident.facts, **proposed}
    evaluation = _evaluate(db, incident, snapshot)
    return proposed, evaluation, review_service.material_changes(governing, evaluation.results, snapshot)


def _record_repeat_delivery(
    db: Session, incident: Incident, *, facts: dict, raw_payload: dict | None
) -> bool:
    """Log a repeat delivery on the incident it repeats. The incident's facts
    never change; the log says which facts the repeat disagrees on (names
    only) and a hash of what was sent, so a person can look.

    On a confirmed incident, a repeat whose facts would materially change
    the decision (brief item C3) leaves them as a proposal for a person to
    accept or reject, re-runs the rules on them and opens a review.

    False if the write hit a constraint anyway (a safety net: concurrent
    audit appends queue rather than collide); the caller tries again."""
    differing = sorted(k for k, v in facts.items() if incident.facts.get(k) != v)
    payload_hash = hashlib.sha256(
        json.dumps(raw_payload or {}, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    actor_label = f"webhook:{incident.source_system or 'unknown'}"
    proposed, evaluation, reasons = _propose_from_repeat(db, incident, facts)
    summary = f"Repeat delivery of {incident.source_system} alert {incident.source_reference}; "
    if reasons:
        summary += "its facts would change the classification and wait to be accepted or rejected"
    else:
        summary += "facts were not changed"
    if differing:
        summary += f" (the repeat differs on: {', '.join(differing)})"
    try:
        append_event(
            db,
            event_type="incident.repeat_delivery",
            summary=summary,
            payload={
                "source_system": incident.source_system,
                "source_reference": incident.source_reference,
                "differing_facts": differing,
                "payload_sha256": payload_hash,
                "proposed": bool(reasons),
            },
            incident_id=incident.id,
            actor_label=actor_label,
        )
        if reasons:
            now = datetime.now(UTC)
            incident.fact_proposal = {
                "facts": proposed,
                "source": actor_label,
                "received_at": now.isoformat(),
            }
            snapshot = {**incident.facts, **proposed}
            _store_run(
                db,
                incident,
                evaluation,
                snapshot,
                actor_id=None,
                actor_label=actor_label,
                summary="Classification re-run on the facts a repeat alert sent",
            )
            review_service.open_or_update(
                db,
                incident,
                reasons=reasons,
                governing=latest_confirmed_run(incident),
                trigger="a repeat alert",
                actor_id=None,
                actor_label=actor_label,
                now=now,
            )
        db.commit()
    except IntegrityError:
        db.rollback()
        return False
    return True


def receive_webhook_incident(
    db: Session,
    *,
    title: str,
    source_system: str,
    source_reference: str | None,
    raw_payload: dict | None,
    facts: dict[str, Any],
    description: str = "",
    detected_at: datetime | None = None,
    awareness_at: datetime | None = None,
) -> tuple[Incident, bool]:
    """An alert from a webhook: (incident, created).

    The same source_system and source_reference returns the incident that
    alert already created, logs the repeat and changes nothing on it. Two
    concurrent deliveries cannot both create one: the unique source_key
    makes the second insert fail, and that delivery then looks again and
    finds the first one's incident. Without a reference every alert is a
    new incident.
    """
    key = source_key(source_system, source_reference)
    for _attempt in range(_DELIVERY_ATTEMPTS):
        if key is not None:
            existing = _find_by_source_key(db, key)
            if existing is not None:
                if _record_repeat_delivery(db, existing, facts=facts, raw_payload=raw_payload):
                    return existing, False
                continue
        try:
            incident = create_incident(
                db,
                title=title,
                description=description,
                source=IncidentSource.WEBHOOK,
                source_system=source_system,
                source_reference=source_reference,
                source_key=key,
                raw_payload=raw_payload,
                facts=facts,
                detected_at=detected_at,
                awareness_at=awareness_at,
            )
        except IntegrityError:
            db.rollback()  # lost a race; look again
            continue
        return incident, True
    raise RuntimeError(f"webhook delivery from {source_system!r} kept colliding; gave up after retries")


_TIME_NAMES = {"detected_at": "detection time", "awareness_at": "awareness time"}


def _utc_iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value else None


def _shown(iso: str | None) -> str:
    return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M UTC") if iso else "unset"


def update_facts(
    db: Session,
    incident: Incident,
    *,
    facts: dict[str, Any],
    detected_at: datetime | None = None,
    awareness_at: datetime | None = None,
    actor: User,
    reason: str | None = None,
) -> Approval | None:
    """Store new facts and any new detection or awareness time.

    On a confirmed incident, a time change that would make a deadline still
    to meet fall later or disappear is held for a second person's check
    (brief item C6) and returned; it needs a reason, without which nothing
    is saved. The facts themselves apply at once.
    """
    permissions.require(actor, Action.EDIT_FACTS)
    changed_times = {
        name: new_value
        for name, new_value in (("detected_at", detected_at), ("awareness_at", awareness_at))
        if new_value is not None and getattr(incident, name) != new_value
    }
    moves = []
    if changed_times and (run := latest_confirmed_run(incident)) is not None:
        moves = clock_service.deadline_changes(incident, run, times=changed_times)
    looser = [m for m in moves if m.looser]
    if looser:
        reason = approval_service.required_reason(
            {"times": f"This would move a deadline later: {looser[0].text}"}, reason, held=True
        )

    before = dict(incident.facts)
    incident.facts = facts
    append_event(
        db,
        event_type="incident.facts_updated",
        summary=f"{actor.display_label()} updated incident facts",
        payload={"before": before, "after": facts},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    # A repeat alert's proposed facts that the edit now matches are settled.
    if incident.fact_proposal:
        remaining = {k: v for k, v in incident.fact_proposal["facts"].items() if facts.get(k) != v}
        incident.fact_proposal = {**incident.fact_proposal, "facts": remaining} if remaining else None
    _recheck(
        db, incident, trigger="an edit to the facts", actor_id=actor.id, actor_label=actor.display_label()
    )
    check = None
    if looser:
        before_times = {name: _utc_iso(getattr(incident, name)) for name in changed_times}
        after_times = {name: _utc_iso(value) for name, value in changed_times.items()}
        check = approval_service.request_change(
            db,
            incident,
            kind=approval_service.KIND_TIMESTAMPS,
            subject_id=incident.id,
            summary="; ".join(
                f"{_TIME_NAMES[name].capitalize()} {_shown(before_times[name])} to {_shown(iso)}"
                for name, iso in after_times.items()
            ),
            before=before_times,
            after=after_times,
            effects=[m.text for m in moves],
            frameworks=list(dict.fromkeys(m.framework for m in looser)),
            actor=actor,
            reason=reason,
            now=datetime.now(UTC),
        )
    elif changed_times:
        _set_times(db, incident, changed_times, actor=actor)
    db.commit()
    db.refresh(incident)
    return check


def _set_times(
    db: Session, incident: Incident, values: dict[str, datetime | None], *, actor: User, how: str = ""
) -> None:
    """Detection and awareness times anchor the statutory clocks, so a change
    to either is audited with both values, separately from the facts, and
    records a new deadline version."""
    timestamp_changes: dict[str, dict[str, str | None]] = {}
    for name, new_value in values.items():
        old_value = getattr(incident, name)
        if old_value != new_value:
            timestamp_changes[name] = {
                "from": old_value.isoformat() if old_value else None,
                # None only when undoing a held change that set an unset time.
                "to": new_value.isoformat() if new_value else None,
            }
            setattr(incident, name, new_value)
    if not timestamp_changes:
        return
    described = "; ".join(
        f"{name.replace('_at', '').replace('detected', 'detection')} time "
        f"{change['from'] or 'unset'} -> {change['to'] or 'unset'}"
        for name, change in timestamp_changes.items()
    )
    append_event(
        db,
        event_type="incident.timestamps_changed",
        summary=(
            f"{actor.display_label()} changed {described} (deadlines move with these)"
            + (f", {how}" if how else "")
        ),
        payload=timestamp_changes,
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    deadline_service.record(db, incident, trigger="a change to the detection or awareness time", actor=actor)


def _held_times(db: Session, check: Approval) -> dict[str, str | None]:
    return {name: _utc_iso(getattr(check.incident, name)) for name in check.payload["from"]}


def _apply_held_times(db: Session, check: Approval, values: dict, actor: User, how: str) -> None:
    times = {name: datetime.fromisoformat(iso) if iso else None for name, iso in values.items()}
    _set_times(db, check.incident, times, actor=actor, how=how)


approval_service.register(approval_service.KIND_TIMESTAMPS, current=_held_times, apply=_apply_held_times)


@dataclass(frozen=True)
class _Evaluation:
    """The rules run on one set of facts, under the governing profile."""

    results: dict
    ruleset_versions: dict
    applicability: dict
    profile: dict


def _evaluate(db: Session, incident: Incident, facts: dict) -> _Evaluation:
    # Only the regimes that apply to this entity are evaluated; the others are
    # recorded as not applicable with the reason, and get no clocks or drafts.
    # Before the first confirmation that follows Settings; after it, the
    # profile frozen on the incident (brief item C2).
    profile = profile_service.governing(db, incident)
    applicability = profile_service.applicability(profile)
    applicable = {fw: rs for fw, rs in _RULESETS.items() if applicability.applies(fw)}
    evaluations = evaluate_all(facts, applicable)

    results = {}
    for fw in _RULESETS:
        if fw not in evaluations:
            outcome = applicability.frameworks[fw]
            results[fw] = {
                "result": "not_applicable",
                "label": outcome.label,
                "fired_rules": [],
                "not_fired_rules": [],
                "indeterminate_rules": [],
                "missing_fields": [],
                "explanations": [outcome.reason],
            }
            continue
        ev = evaluations[fw]
        results[fw] = {
            "result": ev.result.value,
            "label": ev.label,
            "fired_rules": ev.fired_rules,
            "not_fired_rules": ev.not_fired_rules,
            "indeterminate_rules": ev.indeterminate_rules,
            "missing_fields": ev.missing_fields,
            "explanations": ev.explanations,
        }
    return _Evaluation(
        results=results,
        ruleset_versions={fw: rs.version for fw, rs in applicable.items()},
        applicability=applicability.to_dict(),
        profile={**profile_service.fields(profile), "version": profile.get("version")},
    )


def _store_run(
    db: Session,
    incident: Incident,
    evaluation: _Evaluation,
    facts: dict,
    *,
    actor_id: str | None,
    actor_label: str,
    summary: str,
) -> ClassificationRun:
    run = ClassificationRun(
        ruleset_versions=evaluation.ruleset_versions,
        results=evaluation.results,
        facts_snapshot=dict(facts),
        applicability=evaluation.applicability,
        profile=evaluation.profile,
    )
    incident.classification_runs.append(run)
    incident.status = IncidentStatus.PENDING_CONFIRMATION
    db.flush()

    summary_bits = [f"{fw}={r['result']}" for fw, r in evaluation.results.items()]
    append_event(
        db,
        event_type="classification.run",
        summary=f"{summary}: " + ", ".join(summary_bits),
        payload={
            "ruleset_versions": evaluation.ruleset_versions,
            "results": evaluation.results,
            "applicability": evaluation.applicability,
        },
        incident_id=incident.id,
        actor_id=actor_id,
        actor_label=actor_label,
    )
    return run


def run_classification(db: Session, incident: Incident, actor: User) -> ClassificationRun:
    permissions.require(actor, Action.CLASSIFY)
    run = _store_run(
        db,
        incident,
        _evaluate(db, incident, incident.facts),
        incident.facts,
        actor_id=actor.id,
        actor_label=actor.display_label(),
        summary=f"{actor.display_label()} ran classification",
    )
    db.commit()
    db.refresh(run)
    return run


def _recheck(
    db: Session, incident: Incident, *, trigger: str, actor_id: str | None, actor_label: str
) -> list[str]:
    """Brief item C3: after the facts change, compare them with the
    confirmed decision. A material change re-runs the rules and opens (or
    updates) a review. While a review is open the newest run is kept on the
    current facts, so the person resolving it can confirm straight away."""
    governing = latest_confirmed_run(incident)
    if governing is None or incident.status is IncidentStatus.CLOSED:
        return []
    evaluation = _evaluate(db, incident, incident.facts)
    reasons = review_service.material_changes(governing, evaluation.results, incident.facts)
    if not reasons and incident.review_opened_at is None:
        return []
    latest = latest_classification_run(incident)
    if latest is None or latest.facts_snapshot != incident.facts:
        _store_run(
            db,
            incident,
            evaluation,
            incident.facts,
            actor_id=actor_id,
            actor_label=actor_label,
            summary=f"Classification re-run after {trigger}",
        )
    if reasons:
        review_service.open_or_update(
            db,
            incident,
            reasons=reasons,
            governing=governing,
            trigger=trigger,
            actor_id=actor_id,
            actor_label=actor_label,
            now=datetime.now(UTC),
        )
    return reasons


class NoProposalError(Exception):
    """There are no facts from a repeat alert waiting on this incident."""


class ProposalReasonError(ValueError):
    """Rejecting a repeat alert's facts needs a written reason."""


MIN_REJECTION_REASON_LENGTH = 20


def _proposal_described(proposal: dict) -> str:
    return f"{proposal['source']} ({', '.join(sorted(proposal['facts']))})"


def accept_fact_proposal(db: Session, incident: Incident, actor: User) -> Incident:
    """Make the facts a repeat alert sent a new version of the incident's
    facts. The review stays open until someone confirms a run."""
    permissions.require(actor, Action.EDIT_FACTS)
    proposal = incident.fact_proposal
    if not proposal:
        raise NoProposalError("No facts from a repeat alert are waiting on this incident")
    before = dict(incident.facts)
    after = {**before, **proposal["facts"]}
    incident.facts = after
    incident.fact_proposal = None
    append_event(
        db,
        event_type="incident.fact_proposal_accepted",
        summary=f"{actor.display_label()} accepted the facts from {_proposal_described(proposal)}",
        payload={"before": before, "after": after, "proposal": proposal},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    _recheck(
        db,
        incident,
        trigger="accepting facts from a repeat alert",
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(incident)
    return incident


def reject_fact_proposal(db: Session, incident: Incident, actor: User, *, reason: str) -> Incident:
    """Keep the incident's facts and drop what a repeat alert sent. The
    rules are re-run on the facts as they are, ready to be re-confirmed."""
    permissions.require(actor, Action.CONFIRM_CLASSIFICATION)
    proposal = incident.fact_proposal
    if not proposal:
        raise NoProposalError("No facts from a repeat alert are waiting on this incident")
    reason = (reason or "").strip()
    if len(reason) < MIN_REJECTION_REASON_LENGTH:
        raise ProposalReasonError(
            f"Say why the alert's facts are wrong, in at least {MIN_REJECTION_REASON_LENGTH} characters"
        )
    incident.fact_proposal = None
    append_event(
        db,
        event_type="incident.fact_proposal_rejected",
        summary=f"{actor.display_label()} rejected the facts from {_proposal_described(proposal)}: {reason}",
        payload={"proposal": proposal, "reason": reason},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    _recheck(
        db,
        incident,
        trigger="rejecting facts from a repeat alert",
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(incident)
    return incident


class StaleClassificationError(Exception):
    """Raised when confirming a run whose facts snapshot no longer matches
    the incident's current facts. The facts were edited after this run,
    so it must be re-run before it can be treated as authoritative."""


def confirm_classification(
    db: Session, incident: Incident, run_id: str, actor: User, *, reason: str | None = None
) -> ClassificationRun:
    """Make `run` the incident's decision. A decision that settles a regime
    as not reportable while one of its criteria is met, or drops a regime
    the confirmed decision found reportable, needs a reason and opens a
    second person's check (brief item C6). It takes effect at once all the
    same, so no clock waits for the check."""
    permissions.require(actor, Action.CONFIRM_CLASSIFICATION)
    run = db.execute(
        select(ClassificationRun).where(
            ClassificationRun.id == run_id, ClassificationRun.incident_id == incident.id
        )
    ).scalar_one_or_none()
    if run is None:
        raise ValueError("Classification run not found for this incident")
    if incident.fact_proposal:
        raise ProposalPendingError(
            "Facts from a repeat alert are waiting: accept or reject them before confirming"
        )
    if run.facts_snapshot != incident.facts:
        raise StaleClassificationError(
            "Incident facts have changed since this classification run; re-run classification first"
        )

    now = datetime.now(UTC)
    previous = latest_confirmed_run(incident)
    contested = approval_service.confirm_needs_check(incident, run)
    if contested:
        reason = approval_service.required_reason(contested, reason)
    run.is_confirmed = True
    # Confirming the same run again keeps when and by whom it was first
    # confirmed: DORA's clock runs from that moment (brief item C1).
    if run.confirmed_at is None:
        run.confirmed_by_id = actor.id
        run.confirmed_at = now
    incident.status = IncidentStatus.CONFIRMED
    incident.confirmed_by_id = actor.id
    if incident.classification_confirmed_at is None:
        incident.classification_confirmed_at = now
    # Runs made before migration 0012 carry no profile: they followed the
    # settings, so those are what gets frozen.
    run_profile = run.profile or profile_service.from_config(db.get(CustomerConfig, SINGLETON_ID))
    profile_service.freeze(incident, run_profile, actor, now)
    db.flush()

    append_event(
        db,
        event_type="classification.confirmed",
        summary=f"{actor.display_label()} confirmed the classification for this incident",
        payload={"classification_run_id": run.id, "results": run.results},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    if incident.review_opened_at is not None:
        review_service.close(
            db, incident, run=run, previous=previous, actor_id=actor.id, actor_label=actor.display_label()
        )
    approval_service.lapse_replaced(db, incident, run, actor=actor, now=now)
    if contested:
        approval_service.request_check(db, incident, run, contested, actor=actor, reason=reason, now=now)
    deadline_service.record(db, incident, trigger="classification confirmed", actor=actor)
    db.commit()
    db.refresh(run)
    return run


# Fixed reasons a compliance user may give for closing an incident while
# statutory deadlines are still open (brief item C4). The deadlines stay
# live: the incident goes on the "closed with exceptions" register and its
# reminders keep running.
CLOSURE_EXCEPTIONS: dict[str, str] = {
    "reported_outside_corvin": "Reported to the authority outside Corvin",
    "tracked_on_another_incident": "Reported under another incident",
    "authority_confirmed_not_required": "The authority confirmed no report is needed",
    "legal_advice_not_applicable": "Legal advice: the obligation does not apply",
}
MIN_JUSTIFICATION_LENGTH = 20


def describe_deadline(open_deadline: OpenDeadline) -> str:
    """'DORA initial notification, due 2026-03-10 12:15 UTC'."""
    d = open_deadline.deadline
    return f"{open_deadline.framework.upper()} {d.label.lower()}, due {d.due_at:%Y-%m-%d %H:%M} UTC"


class ClosureBlockedError(Exception):
    """Closing would drop statutory deadlines that are still open."""

    def __init__(self, open_deadlines: list[OpenDeadline]):
        self.open_deadlines = open_deadlines
        listed = "; ".join(describe_deadline(o) for o in open_deadlines)
        super().__init__(
            f"This incident has open statutory deadlines: {listed}. Record the submissions first, "
            "or ask a compliance user to close it with an exception."
        )


class ClosureExceptionError(ValueError):
    """The exception reason or justification is missing or not allowed."""


def open_obligations(incident: Incident) -> list[OpenDeadline]:
    """Statutory deadlines of the confirmed classification not yet met,
    soonest first. Closing the incident would drop these."""
    clocks = clock_service.compute_incident_clocks(incident, latest_confirmed_run(incident))
    return clock_service.outstanding_deadlines(incident, clocks)


def _validated_exception(exception: str | None, justification: str) -> tuple[str, str]:
    if exception not in CLOSURE_EXCEPTIONS:
        raise ClosureExceptionError(
            "Choose one of the listed reasons to close an incident with open deadlines"
        )
    justification = justification.strip()
    if len(justification) < MIN_JUSTIFICATION_LENGTH:
        raise ClosureExceptionError(
            f"Write a justification of at least {MIN_JUSTIFICATION_LENGTH} characters"
        )
    return exception, justification


def close_incident(
    db: Session,
    incident: Incident,
    *,
    actor: User,
    reason: str = "",
    exception: str | None = None,
    justification: str = "",
) -> Incident:
    """Close the incident, unless that would drop an open statutory deadline.

    With deadlines open, only a compliance user can close it, with one of
    CLOSURE_EXCEPTIONS and a written justification; the deadlines stay
    live. Without open deadlines an exception has nothing to cover and is
    not recorded.
    """
    permissions.require(actor, Action.CLOSE_INCIDENT)
    if incident.status is IncidentStatus.CLOSED:
        return incident
    if incident.review_opened_at is not None:
        raise ReviewOpenError(
            "The classification is under review after a material change to the facts. "
            "Re-confirm or replace it before closing the incident."
        )
    if approval_service.blocking(incident):
        raise ApprovalPendingError(
            "A decision or change on this incident waits for a second person's check. Ask someone else to "
            "check it, or settle it alone on the emergency path with a reason."
        )

    still_open = open_obligations(incident)
    if still_open and not exception:
        raise ClosureBlockedError(still_open)
    if still_open:
        permissions.require(actor, Action.CLOSE_WITH_EXCEPTION)
        exception, justification = _validated_exception(exception, justification)
    else:
        exception, justification = None, ""

    now = datetime.now(UTC)
    incident.status = IncidentStatus.CLOSED
    incident.closed_at = now
    incident.closed_by_id = actor.id
    incident.closure_exception = exception
    incident.closure_justification = justification or None
    db.flush()

    payload: dict[str, Any] = {"reason": reason}
    summary = f"{actor.display_label()} closed the incident"
    if exception:
        summary += f" with an exception ({CLOSURE_EXCEPTIONS[exception]})"
    if reason:
        summary += f": {reason}"
    if exception:
        summary += ". Deadlines still open: " + "; ".join(describe_deadline(o) for o in still_open)
        # The justification itself is kept on the incident; the trail holds
        # its hash, so the stored text can be checked against it.
        payload |= {
            "exception": exception,
            "justification_sha256": hashlib.sha256(justification.encode("utf-8")).hexdigest(),
            "open_deadlines": [
                {
                    "framework": o.framework,
                    "milestone": o.deadline.label,
                    "due_at": o.deadline.due_at.isoformat(),
                }
                for o in still_open
            ],
        }
    append_event(
        db,
        event_type="incident.closed",
        summary=summary,
        payload=payload,
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(incident)
    return incident


def latest_classification_run(incident: Incident) -> ClassificationRun | None:
    if not incident.classification_runs:
        return None
    return incident.classification_runs[-1]


def latest_confirmed_run(incident: Incident) -> ClassificationRun | None:
    confirmed = [r for r in incident.classification_runs if r.is_confirmed]
    return confirmed[-1] if confirmed else None


def missing_facts(run: ClassificationRun | None) -> dict[str, list[str]]:
    """Per regime whose outcome is still open on this run, the facts that
    could decide it (brief item C8). A regime already found reportable or
    not reportable is left out: its outcome does not depend on them."""
    if run is None:
        return {}
    return {
        framework: result["missing_fields"]
        for framework, result in run.results.items()
        if result["result"] == "needs_human_input" and result.get("missing_fields")
    }
