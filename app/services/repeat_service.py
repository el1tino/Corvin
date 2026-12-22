"""DORA repeat incidents (Delegated Regulation 2024/1772 Article 8(2)).

Incidents that are not major on their own count as one major incident when
at least two of them happened within six months, have the same apparent root
cause and together meet the criteria of Article 8(1). Financial entities
look for them every month. Microenterprises and the entities in DORA Article
16(1) are exempt (CustomerConfig.repeats_exempt).

What Corvin does with that:

- It looks once in every calendar month, and when someone asks. The trail
  records each check, with how many incidents it compared.
- Six months are calendar months between the incidents, not before the
  check, so incidents closed late are still found.
- "Apparent root cause" is the one chosen at closure. Incidents without one,
  or with "not established", are not compared.
- It proposes a combined incident, waiting for a named person to confirm its
  classification like any other. Its figures are added up (COMBINED_FACTS),
  which can count the same client twice; the person corrects them first.
- An incident counts once: one that is part of a combined incident still
  undecided, or confirmed as major, is not compared again.
- Where facts are missing it says so instead of saying there is nothing.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from dateutil.relativedelta import relativedelta
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..clocks.start_dates import legal_day
from ..clocks.utils import ensure_utc
from ..models import AuditEvent, CustomerConfig, Incident, IncidentStatus, User
from ..models.customer_config import SINGLETON_ID
from ..rules_engine import evaluate_framework
from ..rules_engine.models import Result
from . import applicability_service, incident_service, lease_service, permissions, rules_service
from .permissions import Action

CHECKED_EVENT = "repeats.checked"
MONTHS = 6
LEASE = timedelta(minutes=10)


# How each fact the DORA rules use is combined. "any": yes if one incident
# says yes. "add": the figures added up. "share": added up, to 100% at most.
# "most": the highest one, since which countries were hit is not recorded.
# "downtime": added up over the incidents where critical functions were down,
# the only downtime that counts (Article 9(3)(b)).
COMBINED_FACTS: dict[str, str] = {
    "critical_services_affected": "any",
    "malicious_unauthorised_access": "any",
    "affected_clients_pct": "share",
    "affected_clients_count": "add",
    "affected_financial_counterparts_pct": "share",
    "affected_transactions_count_pct": "share",
    "affected_transactions_value_pct": "share",
    "relevant_clients_or_counterparts_affected": "any",
    "reputational_impact": "any",
    "incident_duration_hours": "add",
    "downtime_minutes": "downtime",
    "downtime_affects_critical_functions": "any",
    "clients_financial_interests_affected": "any",
    "member_states_affected_count": "most",
    "data_loss_confidentiality": "any",
    "data_loss_integrity": "any",
    "data_loss_availability": "any",
    "data_loss_authenticity": "any",
    "data_loss_adverse_impact": "any",
    "economic_impact_amount_eur": "add",
}


@dataclass(frozen=True)
class Combined:
    """Several incidents' facts as one incident's."""

    at_least: dict[str, Any]  # from what is known: a total can only be higher
    certain: dict[str, Any]  # only the facts no incident's missing answer could change


def _critical_downtime(facts: list[dict[str, Any]]) -> list[int | None]:
    """Each incident's downtime of critical functions, None where it is not
    known. Where no incident is known to have had any, the plain figures:
    `downtime_affects_critical_functions` then decides."""
    critical = "downtime_affects_critical_functions"
    if not any(f.get(critical) for f in facts):
        return [f.get("downtime_minutes") for f in facts]
    known = [f for f in facts if f.get(critical) is not False]
    return [f.get("downtime_minutes") if f.get(critical) else None for f in known]


def combine(facts: list[dict[str, Any]]) -> Combined:
    at_least: dict[str, Any] = {}
    certain: dict[str, Any] = {}
    for name, how in COMBINED_FACTS.items():
        answers = [f.get(name) for f in facts]
        if how == "downtime":
            answers = _critical_downtime(facts)
        known = [a for a in answers if a is not None]
        complete = len(known) == len(answers)
        if how == "any":
            if any(known) or complete:
                at_least[name] = certain[name] = any(known)
            continue
        if not known:
            continue
        value = max(known) if how == "most" else round(sum(known), 6)
        at_least[name] = min(value, 100) if how == "share" else value
        if complete:
            certain[name] = at_least[name]
    return Combined(at_least, certain)


@dataclass
class CheckResult:
    compared: int
    proposed: list[Incident] = field(default_factory=list)
    undecided: list[dict[str, Any]] = field(default_factory=list)


def applies(config: CustomerConfig | None) -> bool:
    """Only to an entity known to be under DORA, and not an exempt one."""
    if config is None or config.repeats_exempt:
        return False
    applicability = applicability_service.for_config(config)
    return applicability.configured and applicability.applies("dora")


def last_check(db: Session) -> AuditEvent | None:
    return db.scalars(
        select(AuditEvent)
        .where(AuditEvent.event_type == CHECKED_EVENT)
        .order_by(AuditEvent.seq.desc())
        .limit(1)
    ).first()


def happened_at(incident: Incident) -> datetime:
    return ensure_utc(incident.detected_at or incident.awareness_at or incident.created_at)


def members(db: Session, combined: Incident) -> list[Incident]:
    """The incidents a combined one counts together, oldest first."""
    if not combined.combines:
        return []
    found = {i.id: i for i in db.scalars(select(Incident).where(Incident.id.in_(combined.combines)))}
    return [found[i] for i in combined.combines if i in found]


def combined_with(db: Session, incident: Incident) -> list[Incident]:
    """The combined incidents this one is part of, oldest first."""
    query = select(Incident).where(Incident.combines.is_not(None)).order_by(Incident.created_at)
    return [c for c in db.scalars(query) if incident.id in (c.combines or [])]


def _compared(incident: Incident) -> bool:
    """Not major on its own, as far as anyone decided, and under DORA then."""
    run = incident_service.latest_confirmed_run(incident)
    return run is None or run.results.get("dora", {}).get("result") not in ("reportable", "not_applicable")


def _earlier_proposals(db: Session) -> tuple[set[str], list[set[str]]]:
    """(incidents that count in a combined one already; every set of incidents
    that was proposed before)."""
    counted: set[str] = set()
    proposed: list[set[str]] = []
    for combined in db.scalars(select(Incident).where(Incident.combines.is_not(None))):
        ids = set(combined.combines or [])
        proposed.append(ids)
        run = incident_service.latest_confirmed_run(combined)
        if run is None:
            waiting = combined.status is not IncidentStatus.CLOSED
        else:
            waiting = run.results.get("dora", {}).get("result") == "reportable"
        if waiting:
            counted |= ids
    return counted, proposed


def check(db: Session, *, now: datetime, actor: User | None = None) -> CheckResult:
    """Compare the incidents and propose what counts together. Commits."""
    if actor is not None:
        permissions.require(actor, Action.CLASSIFY)
    counted, proposed_before = _earlier_proposals(db)
    query = select(Incident).where(
        Incident.root_cause.is_not(None),
        Incident.root_cause != incident_service.NOT_ESTABLISHED,
        Incident.combines.is_(None),
        Incident.erased_at.is_(None),
    )
    incidents = [i for i in db.scalars(query) if _compared(i)]
    by_cause: dict[str, list[Incident]] = defaultdict(list)
    for incident in incidents:
        if incident.id not in counted:
            by_cause[str(incident.root_cause)].append(incident)

    result = CheckResult(compared=len(incidents))
    for cause, group in sorted(by_cause.items()):
        _check_cause(db, cause, group, proposed_before, result, now=now, actor=actor)

    append_event(
        db,
        event_type=CHECKED_EVENT,
        summary=(
            f"Checked for repeat incidents (2024/1772 Article 8(2)): {len(incidents)} compared, "
            f"{len(result.proposed)} combined incident(s) proposed"
            + (f", {len(result.undecided)} group(s) lack facts" if result.undecided else "")
        ),
        payload={
            "month": _month(now),
            "compared": result.compared,
            "proposed": [i.id for i in result.proposed],
            "undecided": result.undecided,
        },
        **({"actor_id": actor.id, "actor_label": actor.display_label()} if actor else {}),
    )
    db.commit()
    return result


def _check_cause(
    db: Session,
    cause: str,
    group: Iterable[Incident],
    proposed_before: list[set[str]],
    result: CheckResult,
    *,
    now: datetime,
    actor: User | None,
) -> None:
    config = db.get(CustomerConfig, SINGLETON_ID)
    member_state = config.member_state if config else None
    left = sorted(group, key=lambda i: (happened_at(i), i.id))

    def day_of(incident: Incident) -> date:
        return legal_day(happened_at(incident), member_state)

    unclear: list[set[str]] = []
    start = 0
    while start < len(left):
        # Whole days: a period in months ends with the last hour of its last
        # day (Regulation 1182/71 Article 3(2)(c)).
        last_day = day_of(left[start]) + relativedelta(months=MONTHS)
        window = [i for i in left[start:] if day_of(i) <= last_day]
        ids = {i.id for i in window}
        start += 1
        if len(window) < 2 or any(ids <= known for known in [*proposed_before, *unclear]):
            continue
        facts = combine([i.facts for i in window])
        # The combined incident starts when the last one was detected.
        rules = rules_service.ruleset_for("dora", window[-1], member_state)
        if evaluate_framework(facts.at_least, rules).result is Result.REPORTABLE:
            result.proposed.append(
                incident_service.create_combined(
                    db, window, root_cause=cause, facts=facts.at_least, now=now, actor=actor
                )
            )
            left = [i for i in left if i.id not in ids]
            start -= 1
            continue
        outcome = evaluate_framework(facts.certain, rules)
        if outcome.result is Result.NEEDS_HUMAN_INPUT:
            unclear.append(ids)
            result.undecided.append(
                {"root_cause": cause, "incidents": [i.id for i in window], "missing": outcome.missing_fields}
            )


def run_due(db: Session, *, now: datetime | None = None) -> CheckResult | None:
    """This month's check, if it has not run yet. None when there is nothing
    to do or another process is doing it."""
    now = now or datetime.now(UTC)

    def due() -> bool:
        last = last_check(db)
        return last is None or last.payload["month"] != _month(now)

    if not applies(db.get(CustomerConfig, SINGLETON_ID)) or not due():
        return None
    return _alone(db, lambda: check(db, now=now) if due() else None)


def run_now(db: Session, *, actor: User) -> CheckResult | None:
    """A check someone asks for. None while another one runs."""
    permissions.require(actor, Action.CLASSIFY)
    return _alone(db, lambda: check(db, now=datetime.now(UTC), actor=actor))


def _month(at: datetime) -> str:
    return ensure_utc(at).strftime("%Y-%m")


def _alone(db: Session, work: Callable[[], CheckResult | None]) -> CheckResult | None:
    if not lease_service.acquire(db, lease_service.REPEAT_CHECK, LEASE):
        return None
    completed = False
    try:
        result = work()
        completed = True
        return result
    finally:
        db.rollback()
        lease_service.release(db, lease_service.REPEAT_CHECK, completed=completed)
