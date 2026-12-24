"""Telling the people a personal data breach affects (GDPR Article 34).

When a breach is likely to put people at high risk, they are told without
undue delay (Article 34(1)). They need not be told one by one if one of the
three conditions of Article 34(3) is met; under the third, a public notice
tells them instead.

A person claims a condition in writing, and it counts only once a second
person agrees (approval_service.KIND_NOT_TOLD), because it takes away
something people are owed. It belongs to the confirmed decision it was made
under: a newer decision, on other facts, needs it claimed again.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime

from sqlalchemy.orm import Session

from ..models import Approval, ClassificationRun, Incident, User
from . import approval_service, clock_service, incident_lock, permissions
from .permissions import Action

HIGH_RISK = "breach_likely_high_risk_to_individuals"


@dataclass(frozen=True)
class Condition:
    """One of the three ways out, with the law it comes from and since when."""

    law: str
    applies_from: date
    in_words: str


CONDITIONS: dict[str, Condition] = {
    "protected": Condition(
        "GDPR Article 34(3)(a)",
        date(2018, 5, 25),
        "The data was unreadable to whoever got it, for example encrypted",
    ),
    "risk_removed": Condition(
        "GDPR Article 34(3)(b)",
        date(2018, 5, 25),
        "Steps taken since then mean the high risk is no longer likely",
    ),
    "disproportionate": Condition(
        "GDPR Article 34(3)(c)",
        date(2018, 5, 25),
        "Telling each person would take disproportionate effort, so a public notice tells them",
    ),
}
PUBLIC_NOTICE = "disproportionate"


class ExemptionError(ValueError):
    """The condition cannot be claimed, or not like this."""


def at_high_risk(run: ClassificationRun | None) -> bool | None:
    """What the confirmed decision says; None while nobody has said."""
    if run is None or (run.results.get("gdpr") or {}).get("result") != "reportable":
        return False
    return run.facts_snapshot.get(HIGH_RISK)


def _claims(incident: Incident, run: ClassificationRun | None) -> list[Approval]:
    return [
        a
        for a in incident.approvals
        if run is not None and a.kind == approval_service.KIND_NOT_TOLD and a.subject_id == run.id
    ]


def exemption(incident: Incident, run: ClassificationRun | None) -> Approval | None:
    """The condition that holds: claimed under this decision and agreed with."""
    claims = _claims(incident, run)
    return claims[-1] if claims and claims[-1].is_settled else None


def waiting(incident: Incident, run: ClassificationRun | None) -> Approval | None:
    """A claim no second person has answered yet."""
    claims = _claims(incident, run)
    return claims[-1] if claims and claims[-1].is_open and not claims[-1].is_settled else None


def is_public(claim: Approval | None) -> bool:
    return claim is not None and claim.payload.get("condition") == PUBLIC_NOTICE


def claim(
    db: Session,
    incident: Incident,
    run: ClassificationRun | None,
    *,
    condition: str,
    reason: str,
    actor: User,
    now: datetime | None = None,
) -> Approval:
    """Ask a second person to agree that the people need not be told one by
    one. They stay owed the message until then."""
    permissions.require(actor, Action.EXEMPT_NOTICE)
    incident_lock.hold_open(db, incident)
    chosen = CONDITIONS.get(condition)
    if chosen is None:
        raise ExemptionError(f"Choose one of the conditions: {', '.join(CONDITIONS)}")
    if run is None or not at_high_risk(run):
        raise ExemptionError(
            "Only a breach confirmed as likely to put people at high risk has to be told to them"
        )
    if clock_service.earliest_submission(incident, clock_service.INDIVIDUALS) is not None:
        raise ExemptionError("The people affected have already been told")
    if waiting(incident, run) is not None:
        raise ExemptionError("A second person is already asked about this")
    reason = approval_service.required_reason(
        {"gdpr": "The people affected would not be told one by one"}, reason
    )
    check = approval_service.request_not_told(
        db,
        incident,
        run,
        condition=condition,
        in_words=chosen.in_words,
        law=chosen.law,
        actor=actor,
        reason=reason,
        now=now or datetime.now(UTC),
    )
    db.commit()
    db.refresh(incident)
    return check
