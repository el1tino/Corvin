"""Orchestrates incident intake and classification: wires the pure
rules_engine to the database and the audit trail. Route handlers (both the
JSON API and the dashboard's form posts) call into this module rather than
touching models or the rules engine directly, so webhook intake and manual
intake stay behavior-identical.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..audit.content import IncidentErased
from ..audit.service import append_event
from ..clocks import FrameworkClock, MasClock, UkClock
from ..clocks.uk import in_words
from ..clocks.utils import ensure_utc
from ..laws import MAS_INCIDENT, UK_INCIDENT, WITHOUT_AWARENESS, asks_awareness, law_name, mas_notice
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
from ..plain_text import one_line, readable, sentence_case
from ..rules_engine import evaluate_all
from ..schemas.base import CLOCK_SKEW
from ..schemas.facts import DEADLINE_FACTS, PAYMENTS_AFFECTED, TRUST_SERVICES_AFFECTED, deciding_facts
from . import (
    approval_service,
    clock_service,
    deadline_service,
    duty_service,
    incident_lock,
    permissions,
    profile_service,
    review_service,
    rules_service,
)
from .approval_service import HELD_VALUES, ApprovalPendingError
from .clock_service import (
    DAY_COLUMNS,
    DISCOVERED,
    FINAL_ALLOWED,
    FINAL_EXPECTED,
    DeadlineChange,
    OpenDeadline,
)
from .duty_service import Duty
from .permissions import Action
from .review_service import ProposalPendingError, ReviewOpenError


class IncidentInputError(ValueError):
    """Something a person entered can't be right (the message says why)."""


MAX_TITLE_LENGTH = Incident.title.type.length
# An alert is never turned away for having no title anyone can read.
UNTITLED = "Untitled alert"


def _now() -> datetime:
    return datetime.now(UTC)


def _refuse_future(**times: datetime | None) -> None:
    """The clocks run from these times, so one still to come would show
    deadlines later than they are."""
    for name, value in times.items():
        if value is not None and value > _now() + CLOCK_SKEW:
            raise IncidentInputError(f"The {HELD_VALUES[name]} is in the future")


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
    received_at: datetime | None = None,
    claimed_detected_at: datetime | None = None,
    claimed_awareness_at: datetime | None = None,
    earlier: Incident | None = None,
) -> Incident:
    """`earlier`: the closed incident the same alert opened before, which
    the caller holds. Each of the two names the other in its audit trail."""
    title, description = one_line(title), readable(description)
    if created_by is not None:
        permissions.require(created_by, Action.CREATE_INCIDENT)
        _refuse_future(detected_at=detected_at, awareness_at=awareness_at)
        if not title:
            raise IncidentInputError("The title is empty")
        if len(title) > MAX_TITLE_LENGTH:
            raise IncidentInputError(f"The title is longer than {MAX_TITLE_LENGTH} characters")
    # A person who enters an awareness time has confirmed it, by name.
    confirmed = created_by is not None and awareness_at is not None
    incident = Incident(
        title=title or UNTITLED,
        description=description,
        source=source,
        source_system=source_system,
        source_reference=source_reference,
        source_key=source_key,
        raw_payload=raw_payload,
        facts=facts or {},
        detected_at=detected_at,
        awareness_at=awareness_at,
        received_at=received_at,
        claimed_detected_at=claimed_detected_at,
        claimed_awareness_at=claimed_awareness_at,
        awareness_confirmed_by_id=created_by.id if confirmed and created_by else None,
        awareness_confirmed_at=datetime.now(UTC) if confirmed else None,
        created_by_id=created_by.id if created_by else None,
    )
    db.add(incident)
    db.flush()

    if earlier is not None and earlier.erased_at is None:
        append_event(
            db,
            event_type="incident.repeat_delivery",
            summary=f"{source_system} alert {source_reference} arrived again after this incident was closed; "
            f"incident #{incident.id[:8]} was opened for it",
            payload={
                "source_system": source_system,
                "source_reference": source_reference,
                "payload_sha256": _payload_hash(raw_payload),
                "new_incident_id": incident.id,
            },
            incident_id=earlier.id,
            actor_label=f"webhook:{source_system or 'unknown'}",
        )
    append_event(
        db,
        event_type="incident.created",
        summary=f"Incident '{incident.title}' created via {source.value}"
        + (f" ({source_system})" if source_system else "")
        + (f"; the same alert opened incident #{earlier.id[:8]}, which is closed" if earlier else ""),
        payload={
            "source": source.value,
            "source_system": source_system,
            "source_reference": source_reference,
            **({"earlier_incident_id": earlier.id} if earlier else {}),
            **(
                {
                    "received_at": _utc_iso(received_at),
                    "claimed_detected_at": _utc_iso(claimed_detected_at),
                    "claimed_awareness_at": _utc_iso(claimed_awareness_at),
                    "awareness_at": _utc_iso(awareness_at),
                }
                if received_at
                else {}
            ),
        },
        incident_id=incident.id,
        actor_id=created_by.id if created_by else None,
        actor_label=created_by.display_label() if created_by else f"webhook:{source_system or 'unknown'}",
    )
    db.commit()
    db.refresh(incident)
    return incident


def create_combined(
    db: Session,
    members: list[Incident],
    *,
    root_cause: str,
    facts: dict[str, Any],
    now: datetime,
    actor: User | None = None,
) -> Incident:
    """The combined incident the repeat check proposes (repeat_service), its
    DORA rules run on the combined facts and waiting to be confirmed. Its
    profile leaves only DORA, which is what counts repeats together. It
    copies no text from the incidents, so erasing one leaves nothing here.
    Does not commit."""
    label = actor.display_label() if actor else "system"
    cause = ROOT_CAUSES[root_cause].lower()
    dates = [ensure_utc(m.detected_at or m.awareness_at or m.created_at) for m in (members[0], members[-1])]
    first, last = (f"{at.day} {at:%B %Y}" for at in dates)
    aware_at = dates[1]
    incident = Incident(
        title=f"Repeat incidents: {cause} ({len(members)} incidents, {first} to {last})",
        description=(
            f"{len(members)} incidents between {first} and {last} with the same apparent root cause "
            f"({cause}), which together meet the criteria for a major incident (Delegated Regulation "
            "2024/1772 Article 8(2))."
        ),
        source=IncidentSource.REPEAT_CHECK,
        facts=facts,
        combines=[m.id for m in members],
        root_cause=root_cause,
        # For recurring incidents the form's "became aware" is when the last one
        # was detected, even if someone became aware of that one later
        # (Implementing Regulation 2025/302, Annex II, field 2.2).
        detected_at=members[-1].detected_at,
        awareness_at=aware_at,
        regulatory_profile={
            **profile_service.from_config(db.get(CustomerConfig, SINGLETON_ID)),
            "regimes": ["dora"],
            "nis2_override_reason": "",
            "version": 1,
            "source": IncidentSource.REPEAT_CHECK.value,
            "set_at": now.isoformat(),
            "set_by": label,
            "reason": "Only DORA counts repeat incidents together.",
        },
        created_by_id=actor.id if actor else None,
    )
    db.add(incident)
    db.flush()
    append_event(
        db,
        event_type="incident.created",
        summary=f"The check for repeat incidents proposed '{incident.title}'",
        payload={
            "source": incident.source.value,
            "combines": incident.combines,
            "root_cause": root_cause,
            "awareness_at": _utc_iso(aware_at),
        },
        incident_id=incident.id,
        actor_id=actor.id if actor else None,
        actor_label=label,
    )
    _store_run(
        db,
        incident,
        _evaluate(db, incident, facts),
        facts,
        actor_id=actor.id if actor else None,
        actor_label=label,
        summary="Classification run on the combined figures",
    )
    return incident


def source_key(source_system: str, source_reference: str | None) -> str | None:
    """What identifies one alert from one sending system, or None when the
    alert has no reference and so cannot be matched."""
    if not source_reference:
        return None
    return hashlib.sha256(json.dumps([source_system, source_reference]).encode("utf-8")).hexdigest()


def _find_by_source_key(db: Session, key: str) -> Incident | None:
    return db.execute(select(Incident).where(Incident.source_key == key)).scalar_one_or_none()


def same_alert(db: Session, incident: Incident) -> list[Incident]:
    """The other incidents the same alert opened, oldest first: one that
    comes back after its incident was closed opens a new one."""
    if incident.source is not IncidentSource.WEBHOOK or not incident.source_reference:
        return []
    return list(
        db.scalars(
            select(Incident)
            .where(
                Incident.source == IncidentSource.WEBHOOK,
                Incident.source_system == incident.source_system,
                Incident.source_reference == incident.source_reference,
                Incident.id != incident.id,
            )
            .order_by(Incident.created_at)
        )
    )


def _payload_hash(raw_payload: dict | None) -> str:
    return hashlib.sha256(
        json.dumps(raw_payload or {}, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()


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
    if governing is None:
        return {}, None, []
    waiting = (incident.fact_proposal or {}).get("facts", {})
    proposed = {k: v for k, v in {**waiting, **facts}.items() if incident.facts.get(k) != v}
    snapshot = {**incident.facts, **proposed}
    evaluation = _evaluate(db, incident, snapshot)
    return proposed, evaluation, review_service.material_changes(governing, evaluation.results, snapshot)


def _record_repeat_delivery(
    db: Session, incident: Incident, *, facts: dict, raw_payload: dict | None
) -> bool:
    """Log a repeat delivery on the open incident it repeats, which the
    caller holds. The incident's facts never change; the log says which facts the repeat disagrees on (names
    only) and a hash of what was sent, so a person can look.

    On a confirmed incident, a repeat whose facts would materially change
    the decision (brief item C3) leaves them as a proposal for a person to
    accept or reject, re-runs the rules on them and opens a review.

    False if the write hit a constraint anyway (a safety net: concurrent
    audit appends queue rather than collide); the caller tries again."""
    actor_label = f"webhook:{incident.source_system or 'unknown'}"
    proposed, evaluation, reasons = _propose_from_repeat(db, incident, facts)
    governing = latest_confirmed_run(incident)
    differing = sorted(k for k, v in facts.items() if incident.facts.get(k) != v)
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
                "payload_sha256": _payload_hash(raw_payload),
                "proposed": bool(reasons),
            },
            incident_id=incident.id,
            actor_label=actor_label,
        )
        if reasons and evaluation is not None and governing is not None:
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
                governing=governing,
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
    received_at: datetime,
    description: str = "",
    claimed_detected_at: datetime | None = None,
    claimed_awareness_at: datetime | None = None,
) -> tuple[Incident, bool]:
    """An alert from a webhook: (incident, created).

    The sender only claims its times (brief item H2). Both claims are kept;
    the awareness time starts at receipt until a named person confirms or
    moves it (confirm_awareness), and the detection time is the claimed one,
    never later than receipt. A firm whose laws don't ask when it became
    aware gets the detection time only: the earliest the sender claims, or
    receipt.

    The same source_system and source_reference returns the incident that
    alert already created, logs the repeat and changes nothing on it. Two
    concurrent deliveries cannot both create one: the unique source_key
    makes the second insert fail, and that delivery then looks again and
    finds the first one's incident. Without a reference every alert is a
    new incident.

    Once that incident is closed, nobody works on it, and the same rule or
    host raising the alert again is a new event. It opens a new incident,
    which takes over the source_key; the two name each other.
    """
    key = source_key(source_system, source_reference)
    detected_at = min(claimed_detected_at, received_at) if claimed_detected_at else None
    awareness_at: datetime | None = received_at
    config = db.get(CustomerConfig, SINGLETON_ID)
    if not asks_awareness(config.entity_type if config else None):
        known = (claimed_detected_at, claimed_awareness_at, received_at)
        detected_at, awareness_at = min(at for at in known if at is not None), None
    for _attempt in range(_DELIVERY_ATTEMPTS):
        earlier = None
        existing = _find_by_source_key(db, key) if key is not None else None
        if existing is not None:
            incident_lock.hold(db, existing.id)
            if existing.source_key != key:
                continue  # another delivery just opened the new incident: look again
            if existing.status is not IncidentStatus.CLOSED and existing.erased_at is None:
                if _record_repeat_delivery(db, existing, facts=facts, raw_payload=raw_payload):
                    return existing, False
                continue
            earlier = existing
            earlier.source_key = None
            db.flush()  # before the insert that takes the key over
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
                received_at=received_at,
                claimed_detected_at=claimed_detected_at,
                claimed_awareness_at=claimed_awareness_at,
                earlier=earlier,
            )
        except IntegrityError:
            db.rollback()  # lost a race; look again
            continue
        return incident, True
    raise RuntimeError(f"webhook delivery from {source_system!r} kept colliding; gave up after retries")


def _utc_iso(value: datetime | None) -> str | None:
    return value.astimezone(UTC).isoformat() if value else None


def _plain(value: Any) -> Any:
    """One of approval_service.HELD_VALUES as JSON. _from_plain undoes it."""
    if isinstance(value, datetime):
        return _utc_iso(value)
    return value.isoformat() if isinstance(value, date) else value


def _from_plain(name: str, value: Any) -> Any:
    if value is None or name in DEADLINE_FACTS:
        return value  # facts are kept as JSON
    return date.fromisoformat(value) if name in DAY_COLUMNS else datetime.fromisoformat(value)


def _shown(name: str, value: Any) -> str:
    """The same for a person: '2026-03-10 08:15 UTC', 'not affected'."""
    if value is None:
        return "unset"
    if name in (PAYMENTS_AFFECTED, TRUST_SERVICES_AFFECTED):
        return "affected" if value else "not affected"
    if name in DAY_COLUMNS:
        return in_words(date.fromisoformat(value))
    return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M UTC")


def facts_version(incident: Incident) -> str:
    return incident_lock.version_of(incident.facts, incident.detected_at, incident.awareness_at)


def update_facts(
    db: Session,
    incident: Incident,
    *,
    facts: dict[str, Any],
    detected_at: datetime | None = None,
    awareness_at: datetime | None = None,
    actor: User,
    reason: str | None = None,
    seen: str | None = None,
) -> Approval | None:
    """Store new facts and any new detection or awareness time.

    The facts replace all the stored ones, so a page sends what it showed as
    `seen` (facts_version) and is refused when they changed since.

    On a confirmed incident, a time change that would make a deadline still
    to meet fall later or disappear is held for a second person's check
    (brief item C6) and returned; it needs a reason, without which nothing
    is saved. So is such a change to a fact that deadlines depend on
    (DEADLINE_FACTS). The other facts apply at once. MAS's deadlines are
    guarded like this before the confirmation too.
    """
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    changed_times = {
        name: new_value
        for name, new_value in (("detected_at", detected_at), ("awareness_at", awareness_at))
        if new_value is not None and getattr(incident, name) != new_value
    }
    if seen and seen != facts_version(incident) and (changed_times or facts != incident.facts):
        raise incident_lock.ChangedMeanwhile(
            incident.id,
            "Nothing saved: someone else changed these facts while you had the page open. They are shown as "
            "they are now. Your browser's Back button shows what you typed",
            at="facts",
        )
    _refuse_future(**changed_times)
    before = dict(incident.facts)
    changed_facts = {name: facts.get(name) for name in DEADLINE_FACTS if facts.get(name) != before.get(name)}
    changes: list[dict[str, Any]] = [changed_times, *({n: v} for n, v in changed_facts.items())]
    change = _sorted_out(db, incident, changes, reason)
    for name in change.held.keys() & changed_facts.keys():
        facts = {k: v for k, v in facts.items() if k != name}
        if name in before:
            facts[name] = before[name]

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
    _drop_settled_proposal(incident)
    _recheck(
        db, incident, trigger="an edit to the facts", actor_id=actor.id, actor_label=actor.display_label()
    )
    check = _set_or_hold(db, incident, change, actor=actor)
    if changed_facts.keys() - change.held.keys():
        deadline_service.record(db, incident, trigger="a change to the facts", actor=actor)
    db.commit()
    db.refresh(incident)
    return check


def _drop_settled_proposal(incident: Incident) -> None:
    """A repeat alert's proposed facts that the incident now has are settled."""
    if incident.fact_proposal:
        remaining = {k: v for k, v in incident.fact_proposal["facts"].items() if incident.facts.get(k) != v}
        incident.fact_proposal = {**incident.fact_proposal, "facts": remaining} if remaining else None


def confirm_awareness(
    db: Session,
    incident: Incident,
    *,
    awareness_at: datetime | None = None,
    actor: User,
    reason: str | None = None,
) -> Approval | None:
    """A named person confirms the awareness time, or moves it (brief item H2).

    Without a new time the current one is confirmed as it stands. A new
    time is set as by an edit to the facts, by the same rule: on a confirmed
    incident, one that would move a deadline still to meet later waits for
    a second person's check (brief item C6) and is returned, and needs a
    reason. Whoever sets the time is recorded as having confirmed it.
    """
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    target = awareness_at or incident.awareness_at
    if target is None:
        raise IncidentInputError("Give the time the organisation became aware of the incident")
    _refuse_future(awareness_at=target)
    if target != incident.awareness_at:
        change = _sorted_out(db, incident, [{"awareness_at": target}], reason)
        check = _set_or_hold(db, incident, change, actor=actor)
    else:
        check = None
        incident.awareness_confirmed_by_id = actor.id
        incident.awareness_confirmed_at = datetime.now(UTC)
        append_event(
            db,
            event_type="incident.awareness_confirmed",
            summary=f"{actor.display_label()} confirmed the awareness time "
            f"{_shown('awareness_at', _utc_iso(target))}",
            payload={
                "awareness_at": _utc_iso(target),
                "received_at": _utc_iso(incident.received_at),
                "claimed_awareness_at": _utc_iso(incident.claimed_awareness_at),
            },
            incident_id=incident.id,
            actor_id=actor.id,
            actor_label=actor.display_label(),
        )
    db.commit()
    db.refresh(incident)
    return check


@dataclass(frozen=True)
class _Change:
    """New values of what deadlines run from, sorted by what they do."""

    at_once: dict[str, Any]
    # These would move a deadline still to meet later, or end it.
    held: dict[str, Any]
    moves: list[DeadlineChange]
    reason: str


def _sorted_out(
    db: Session, incident: Incident, changes: Iterable[dict[str, Any]], reason: str | None
) -> _Change:
    """Each of `changes` that would move a deadline later is held, and then
    the reason is required (ApprovalReasonError). Before a decision only
    MAS's deadlines count for this."""
    run = latest_confirmed_run(incident)
    governing = profile_service.governing(db, incident)
    at_once: dict[str, Any] = {}
    held: dict[str, Any] = {}
    moves: list[DeadlineChange] = []
    for values in changes:
        found = (
            clock_service.deadline_changes(incident, run, values=values, governing=governing)
            if values
            else []
        )
        if any(m.looser for m in found):
            held |= values
            moves += found
        else:
            at_once |= values
    if held:
        first = next(m for m in moves if m.looser)
        reason = approval_service.required_reason(
            {"times": f"This would move a deadline later: {first.text}"}, reason, held=True
        )
    return _Change(at_once, held, moves, reason or "")


def _set_or_hold(db: Session, incident: Incident, change: _Change, *, actor: User) -> Approval | None:
    """Set the new values, and hold those that would move a deadline later
    for a second person; the held check is returned."""
    if change.at_once:
        _set_values(db, incident, change.at_once, actor=actor)
    if not change.held:
        return None
    current = clock_service.runs_from(incident)
    before = {name: _plain(current[name]) for name in change.held}
    after = {name: _plain(value) for name, value in change.held.items()}
    return approval_service.request_change(
        db,
        incident,
        kind=approval_service.KIND_TIMESTAMPS,
        subject_id=incident.id,
        summary="; ".join(
            f"{sentence_case(HELD_VALUES[name])} {_shown(name, before[name])} to {_shown(name, value)}"
            for name, value in after.items()
        ),
        before=before,
        after=after,
        effects=[m.text for m in change.moves],
        frameworks=list(dict.fromkeys(m.framework for m in change.moves if m.looser)),
        actor=actor,
        reason=change.reason,
        now=datetime.now(UTC),
    )


def _set_values(
    db: Session, incident: Incident, values: Mapping[str, Any], *, actor: User, how: str = ""
) -> None:
    """Statutory clocks run from these values, so a change to one is audited
    with both values, separately from the facts, and records a new deadline
    version. None stands for "not known"."""
    profile = profile_service.governing(db, incident)
    rules_before = rules_service.rulesets_for(incident, profile)
    current = clock_service.runs_from(incident)
    changes: dict[str, dict[str, Any]] = {}
    for name, new_value in values.items():
        if current[name] == new_value:
            continue
        changes[name] = {"from": _plain(current[name]), "to": _plain(new_value)}
        if name in DEADLINE_FACTS:
            known = {k: v for k, v in incident.facts.items() if k != name}
            incident.facts = known if new_value is None else {**known, name: new_value}
        else:
            setattr(incident, name, new_value)
    if not changes:
        return
    if "awareness_at" in changes:
        # Whoever sets the awareness time has confirmed it (brief item H2);
        # undoing a held change back to no time leaves nothing confirmed.
        confirmed = incident.awareness_at is not None
        incident.awareness_confirmed_by_id = actor.id if confirmed else None
        incident.awareness_confirmed_at = datetime.now(UTC) if confirmed else None
    _drop_settled_proposal(incident)
    described = "; ".join(
        f"the {HELD_VALUES[name]} from {_shown(name, change['from'])} to {_shown(name, change['to'])}"
        for name, change in changes.items()
    )
    append_event(
        db,
        event_type="incident.timestamps_changed",
        summary=(
            f"{actor.display_label()} changed {described} (the deadlines move with it)"
            + (f", {how}" if how else "")
        ),
        payload=changes,
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    if rules_service.rulesets_for(incident, profile) != rules_before:
        trigger, label = "a change of its time, so that different rules apply", actor.display_label()
        if latest_confirmed_run(incident) is not None:
            _recheck(db, incident, trigger=trigger, actor_id=actor.id, actor_label=label)
        elif latest_classification_run(incident) is not None:
            _store_run(
                db,
                incident,
                _evaluate(db, incident, incident.facts),
                incident.facts,
                actor_id=actor.id,
                actor_label=label,
                summary=f"Classification re-run after {trigger}",
            )
    trigger = f"a change to the {approval_service.value_names(changes)}"
    deadline_service.record(db, incident, trigger=trigger, actor=actor)


def _held_now(db: Session, check: Approval) -> dict[str, Any]:
    current = clock_service.runs_from(check.about())
    return {name: _plain(current[name]) for name in check.payload["from"]}


def _apply_held(db: Session, check: Approval, values: dict, actor: User, how: str) -> None:
    changed = {name: _from_plain(name, value) for name, value in values.items()}
    _set_values(db, check.about(), changed, actor=actor, how=how)


approval_service.register(approval_service.KIND_TIMESTAMPS, current=_held_now, apply=_apply_held)


def record_discovery(
    db: Session, incident: Incident, *, discovered_at: datetime, actor: User, reason: str | None
) -> Approval | None:
    """The firm only found out at `discovered_at` how serious the incident is,
    later than it was detected. MAS's deadlines run from then once a second
    person agrees; the check is returned. Going back to an earlier time, or to
    the detection itself, applies at once."""
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    if mas_notice(profile_service.governing(db, incident)) is None:
        raise IncidentInputError("Only a firm that reports to MAS has a time of discovery")
    _refuse_future(mas_discovered_at=discovered_at)
    _, detected = clock_service.first_detected(incident)
    if discovered_at < detected.replace(second=0, microsecond=0):  # forms have no seconds
        raise IncidentInputError(
            "The time of discovery is before the incident was detected. If it was detected earlier, correct "
            "that time under Facts"
        )
    later = discovered_at if discovered_at > detected else None
    values = {} if later == incident.mas_discovered_at else {DISCOVERED: later}
    check = _set_or_hold(db, incident, _sorted_out(db, incident, [values], reason), actor=actor)
    db.commit()
    db.refresh(incident)
    return check


# A typing error in the year would put a report off for good.
_MAS_ALLOWS_AT_MOST = timedelta(days=366)


@dataclass(frozen=True)
class _FinalReport:
    """A final report that may come later than the rules say at first."""

    framework: str
    stage: str
    column: str  # where the later day is kept
    due: date
    at_most: date


def _final_report(incident: Incident, clocks: Mapping[str, FrameworkClock]) -> _FinalReport | None:
    clock = clocks.get(UK_INCIDENT)
    if isinstance(clock, UkClock) and clock.final_due and clock.final_at_most:
        return _FinalReport(
            UK_INCIDENT, clock_service.UK_FINAL, FINAL_EXPECTED, clock.final_due, clock.final_at_most
        )
    clock = clocks.get(MAS_INCIDENT)
    if isinstance(clock, MasClock) and clock.final_due:
        at_most = clock.final_due + _MAS_ALLOWS_AT_MOST
        return _FinalReport(MAS_INCIDENT, clock_service.MAS_FINAL, FINAL_ALLOWED, clock.final_due, at_most)
    return None


def _is_sent(incident: Incident, final: _FinalReport) -> bool:
    return (final.framework, clock_service.STAGE_LABEL[final.stage]) in clock_service.met_at(incident)


def final_report_to_put_off(
    incident: Incident, clocks: Mapping[str, FrameworkClock]
) -> tuple[date, date] | None:
    """(due, at most) of a UK or MAS final report that is still to be sent,
    and that nobody has asked to put off yet."""
    final = _final_report(incident, clocks)
    if final is None or _is_sent(incident, final):
        return None
    asked = any(
        final.column in check.payload["from"]
        for check in incident.approvals
        if check.is_open and check.kind == approval_service.KIND_TIMESTAMPS
    )
    return None if asked else (final.due, final.at_most)


def put_off_final_report(
    db: Session, incident: Incident, *, expected_on: date, actor: User, reason: str | None
) -> Approval | None:
    """The final report comes later than the rules say at first. In the UK,
    because it can't be sent within 30 working days: give the day it will be,
    at most 60 after it was resolved (SUP 15.18.9R(2), Regulatory Reporting
    25.4(2)). In Singapore, because MAS allowed a longer period than 14 days
    (paragraph 8 of its notices). It moves a deadline later, so a second
    person has to agree; the check is returned. An earlier day than the one
    agreed before applies at once."""
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    final = _final_report(
        incident, clock_service.compute_incident_clocks(incident, latest_confirmed_run(incident))
    )
    if final is None and mas_notice(profile_service.governing(db, incident)):
        raise IncidentInputError(
            "The final report to MAS has this once the incident is confirmed as one to report"
        )
    if final is None:
        raise IncidentInputError(
            "Only the final report of a detailed FCA/PRA report has this, once the incident is confirmed as "
            "reportable and resolved"
        )
    if _is_sent(incident, final):
        raise IncidentInputError("The final report was already sent")
    if expected_on <= final.due:
        raise IncidentInputError(
            f"Choose a day after {in_words(final.due)}: until then the final report is not late"
        )
    if expected_on > final.at_most and final.framework == MAS_INCIDENT:
        raise IncidentInputError(
            f"{in_words(expected_on)} is more than a year after the final report is due. Check the year"
        )
    if expected_on > final.at_most:
        raise IncidentInputError(
            f"The final report is due on {in_words(final.at_most)} at the latest, 60 working days "
            "after the incident was resolved"
        )
    values = {} if expected_on == getattr(incident, final.column) else {final.column: expected_on}
    check = _set_or_hold(db, incident, _sorted_out(db, incident, [values], reason), actor=actor)
    db.commit()
    db.refresh(incident)
    return check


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
    rulesets = rules_service.rulesets_for(incident, profile)
    applicable = {fw: rs for fw, rs in rulesets.items() if applicability.applies(fw)}
    evaluations = evaluate_all(facts, applicable)

    results = {}
    for fw in rulesets:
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
    incident_lock.hold_open(db, incident)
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
    if (
        latest is None
        or deciding_facts(latest.facts_snapshot) != deciding_facts(incident.facts)
        or latest.ruleset_versions != evaluation.ruleset_versions
    ):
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
    facts. The review stays open until someone confirms a run. An alert can't
    move a deadline later: that takes a person's reason, and a second person."""
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    proposal = incident.fact_proposal
    if not proposal:
        raise NoProposalError("No facts from a repeat alert are waiting on this incident")
    before = dict(incident.facts)
    after = {**before, **proposal["facts"]}
    for name in DEADLINE_FACTS:
        moves = clock_service.deadline_changes(
            incident, latest_confirmed_run(incident), values={name: after.get(name)}
        )
        if later := next((m for m in moves if m.looser), None):
            raise IncidentInputError(
                f"The {HELD_VALUES[name]} would move a deadline later ({later.text}). Enter these facts "
                "yourself, under Edit facts and times, and give a reason"
            )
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
    if proposal["facts"].keys() & set(DEADLINE_FACTS):
        deadline_service.record(db, incident, trigger="accepting facts from a repeat alert", actor=actor)
    db.commit()
    db.refresh(incident)
    return incident


def reject_fact_proposal(db: Session, incident: Incident, actor: User, *, reason: str) -> Incident:
    """Keep the incident's facts and drop what a repeat alert sent. The
    rules are re-run on the facts as they are, ready to be re-confirmed."""
    permissions.require(actor, Action.CONFIRM_CLASSIFICATION)
    incident_lock.hold_open(db, incident)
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


class RunNotFoundError(LookupError):
    """The classification to confirm is not one of this incident's."""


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
    incident_lock.hold_open(db, incident)
    run = db.execute(
        select(ClassificationRun).where(
            ClassificationRun.id == run_id, ClassificationRun.incident_id == incident.id
        )
    ).scalar_one_or_none()
    if run is None:
        raise RunNotFoundError("Classification run not found for this incident")
    if incident.fact_proposal:
        raise ProposalPendingError(
            "Facts from a repeat alert are waiting: accept or reject them before confirming"
        )
    if deciding_facts(run.facts_snapshot) != deciding_facts(incident.facts):
        raise StaleClassificationError(
            "Incident facts have changed since this classification run; re-run classification first"
        )
    profile = profile_service.governing(db, incident)
    if rules_service.other_rules_govern(incident, run, profile.get("member_state")):
        raise StaleClassificationError(
            "The incident's time was changed since this classification run and other rules apply; "
            "confirm the newer run"
        )
    previous = latest_confirmed_run(incident)
    if (
        incident.status is IncidentStatus.CONFIRMED
        and previous is not None
        and previous.id == run.id
        and incident.review_opened_at is None
    ):
        # Already the incident's decision: a double click or a retry
        # records nothing more (brief item M8).
        return run
    # The newest confirmed run governs, so an older one confirmed now would
    # be on record as the decision without being it.
    if (newest := latest_classification_run(incident)) is not None and newest.id != run.id:
        raise StaleClassificationError("There is a newer classification run; confirm that one instead")
    if profile_service.run_is_outdated(incident, run, profile):
        what = "The profile was corrected" if incident.regulatory_profile else "Settings changed"
        raise StaleClassificationError(
            f"{what} since this classification run; run classification again before confirming"
        )

    now = datetime.now(UTC)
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
        approval_service.request_check(
            db, incident, run, contested, actor=actor, reason=reason or "", now=now
        )
    deadline_service.record(db, incident, trigger="classification confirmed", actor=actor)
    db.commit()
    db.refresh(run)
    return run


NOT_A_REPEAT = "not_a_repeat"

# Fixed reasons a compliance user may give for closing an incident while
# statutory deadlines are still open (brief item C4). The deadlines stay
# live: the incident goes on the "closed with exceptions" register and its
# reminders keep running.
CLOSURE_EXCEPTIONS: dict[str, str] = {
    "reported_outside_corvin": "Reported to the authority outside Corvin",
    "tracked_on_another_incident": "Reported under another incident",
    "authority_confirmed_not_required": "The authority confirmed no report is needed",
    "legal_advice_not_applicable": "Legal advice: the obligation does not apply",
    NOT_A_REPEAT: "The combined incidents are not repeats of one problem",
}
MIN_JUSTIFICATION_LENGTH = 20

NOT_ESTABLISHED = "not_established"

# What caused the incident, asked at closure (brief item M10). Corvin's own
# list, short on purpose: the check for repeat incidents groups by it. Keep
# the keys, which are stored, and keep any one country's law out of the labels.
ROOT_CAUSES: dict[str, str] = {
    "outside_attack": "Attack from outside",
    "inside_attack": "Deliberate act by someone inside",
    "human_error": "Human error",
    "failed_change": "Change or release that went wrong",
    "software_fault": "Software fault",
    "hardware_fault": "Hardware fault",
    "capacity": "Not enough capacity",
    "process_failure": "Process or control that failed or was missing",
    "supplier_failure": "Failure at a supplier",
    "outside_event": "Outside event, such as a power cut or fire",
    NOT_ESTABLISHED: "Not established",
}


def describe_deadline(open_deadline: OpenDeadline) -> str:
    """'DORA initial notification, due 2026-03-10 12:15 UTC'."""
    d = open_deadline.deadline
    return f"{law_name(open_deadline.framework)} {d.label.lower()}, due {d.due_at:%Y-%m-%d %H:%M} UTC"


class ClosureBlockedError(Exception):
    """Closing would drop statutory deadlines, or something else the law
    asks for, that is still open."""

    def __init__(self, open_deadlines: list[OpenDeadline], duties: list[Duty]):
        self.open_deadlines = open_deadlines
        self.duties = duties
        if not open_deadlines and not duties:
            super().__init__(
                "These incidents may count as one major incident. Confirm or change its classification "
                "first, or ask a compliance user to close it as not a repeat."
            )
            return
        still_open = []
        if open_deadlines:
            listed = "; ".join(describe_deadline(o) for o in open_deadlines)
            still_open.append(
                f"This incident has open statutory deadlines: {listed}. Record the submissions first"
            )
        if duties:
            asked = "; ".join(duty.what for duty in duties)
            still_open.append(f"{'Also' if open_deadlines else 'Before closing this incident'}: {asked}")
        super().__init__(f"{'. '.join(still_open)}. Or ask a compliance user to close it with an exception.")


class AwarenessMissingError(Exception):
    """Reportable, but without the time its deadlines run from. Nothing is
    listed as open then, only because nothing can be worked out."""

    def __init__(self) -> None:
        super().__init__(
            "This incident is reportable, but it has no awareness time, so its deadlines can't be worked "
            "out. Set the awareness time before closing it."
        )


class ClosureExceptionError(ValueError):
    """The exception reason or justification is missing or not allowed."""


class RootCauseError(ValueError):
    """Closing an incident needs one of ROOT_CAUSES."""


def open_obligations(incident: Incident) -> list[OpenDeadline]:
    """Statutory deadlines of the confirmed classification not yet met,
    soonest first. Closing the incident would drop these."""
    clocks = clock_service.compute_incident_clocks(incident, latest_confirmed_run(incident))
    return clock_service.outstanding_deadlines(incident, clocks)


def open_duties(incident: Incident) -> list[Duty]:
    """What else the law still asks for under the confirmed classification."""
    return duty_service.owed(incident, latest_confirmed_run(incident))


def duties_besides(still_open: list[OpenDeadline], incident: Incident) -> list[Duty]:
    """The open duties, without those to send a report that is already among
    the open deadlines: closing names each report once."""
    reports = {o.stage for o in still_open}
    return [duty for duty in open_duties(incident) if duty.stage not in reports]


def deadlines_unknown(incident: Incident) -> bool:
    """Confirmed as reportable, with no awareness time to count from."""
    run = latest_confirmed_run(incident)
    return (
        incident.awareness_at is None
        and run is not None
        and any(
            r.get("result") == "reportable" for law, r in run.results.items() if law not in WITHOUT_AWARENESS
        )
    )


def is_undecided_repeat(incident: Incident) -> bool:
    """A combined incident the repeat check proposed that nobody has decided
    on. Closing it as it is would drop a possible report."""
    return incident.combines is not None and latest_confirmed_run(incident) is None


def allowed_exceptions(incident: Incident) -> dict[str, str]:
    """The reasons this incident may be closed for with something left open."""
    if is_undecided_repeat(incident):
        return CLOSURE_EXCEPTIONS
    return {code: label for code, label in CLOSURE_EXCEPTIONS.items() if code != NOT_A_REPEAT}


def _validated_exception(incident: Incident, exception: str | None, justification: str) -> tuple[str, str]:
    if exception not in allowed_exceptions(incident):
        raise ClosureExceptionError(
            "Choose one of the listed reasons to close an incident with something left open"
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
    root_cause: str | None = None,
    reason: str = "",
    exception: str | None = None,
    justification: str = "",
) -> Incident:
    """Close the incident, unless that would drop an open statutory deadline
    or duty (duty_service). Closing it takes a root cause, one of ROOT_CAUSES.

    With something open, only a compliance user can close it, with one of
    CLOSURE_EXCEPTIONS and a written justification; the deadlines stay
    live. Without open deadlines an exception has nothing to cover and is
    not recorded. A reportable incident without an awareness time can't be
    closed at all: setting that one time shows what is open.
    """
    permissions.require(actor, Action.CLOSE_INCIDENT)
    incident_lock.hold(db, incident.id)
    if incident.status is IncidentStatus.CLOSED:
        return incident  # a double click or a retry records nothing more (brief item M8)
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

    if deadlines_unknown(incident):
        raise AwarenessMissingError()
    still_open = open_obligations(incident)
    duties = duties_besides(still_open, incident)
    needs_exception = bool(still_open or duties) or is_undecided_repeat(incident)
    if needs_exception and not exception:
        raise ClosureBlockedError(still_open, duties)
    if needs_exception:
        permissions.require(actor, Action.CLOSE_WITH_EXCEPTION)
        exception, justification = _validated_exception(incident, exception, justification)
    else:
        exception, justification = None, ""
    if root_cause not in ROOT_CAUSES:
        raise RootCauseError("Choose the root cause from the list before closing the incident")

    now = datetime.now(UTC)
    incident.status = IncidentStatus.CLOSED
    incident.closed_at = now
    incident.closed_by_id = actor.id
    incident.closure_exception = exception
    incident.closure_justification = justification or None
    incident.root_cause = root_cause
    db.flush()

    payload: dict[str, Any] = {"reason": reason, "root_cause": root_cause}
    summary = f"{actor.display_label()} closed the incident"
    if exception:
        summary += f" with an exception ({CLOSURE_EXCEPTIONS[exception]})"
    if reason:
        summary += f": {reason}"
    summary += f". Root cause: {ROOT_CAUSES[root_cause]}"
    if still_open:
        summary += ". Deadlines still open: " + "; ".join(describe_deadline(o) for o in still_open)
    if duties:
        summary += ". Not done: " + "; ".join(duty.what for duty in duties)
    if exception:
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
            "open_duties": [duty.what for duty in duties],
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


class NotClosedError(Exception):
    """Only a closed incident can be reopened."""


def reopen_incident(db: Session, incident: Incident, *, actor: User, reason: str) -> Incident:
    """Reopen a closed incident, so its facts, times and classification can
    change again. A compliance user or an admin does it alone, with a written
    reason. Deadlines still open when it was closed were never stopped."""
    permissions.require(actor, Action.REOPEN_INCIDENT)
    incident_lock.hold(db, incident.id)
    if incident.erased_at is not None:
        raise IncidentErased(f"Incident {incident.id} was erased")
    if incident.status is not IncidentStatus.CLOSED:
        raise NotClosedError("This incident is not closed")
    reason = (reason or "").strip()
    if len(reason) < approval_service.MIN_REASON_LENGTH:
        raise approval_service.ApprovalReasonError(
            f"Say why the incident is reopened, in at least {approval_service.MIN_REASON_LENGTH} characters"
        )
    approval_service.reopen(
        db,
        incident,
        actor=actor,
        summary=f"{actor.display_label()} reopened the incident: {reason}",
        payload={"reason": reason},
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
