"""Telling the people a personal data breach affects (GDPR Article 34,
Singapore's PDPA section 26D(2)).

GDPR: when a breach is likely to put people at high risk, they are told
without undue delay (Article 34(1)). They need not be told one by one if one
of the three conditions of Article 34(3) is met; under the third, a public
notice tells them instead.

PDPA: when a breach is likely to do people significant harm, they are told at
the same time as the PDPC or after it. A breach that is notifiable for its
scale only is not told to them. Section 26D(5) to (7) has four exceptions, one
of which forbids telling them.

A person claims a condition in writing, and it counts only once a second
person agrees (approval_service.KIND_NOT_TOLD), because it takes away
something people are owed. It belongs to the confirmed decision it was made
under: a newer decision, on other facts, needs it claimed again.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime

from sqlalchemy.orm import Session

from ..laws import PDPA
from ..models import Approval, ClassificationRun, Incident, User
from ..schemas.facts import LISTED_DATA, OTHER_HARM
from . import approval_service, clock_service, incident_lock, permissions
from .permissions import Action

HIGH_RISK = "breach_likely_high_risk_to_individuals"
# Regulation 5(4): the PDPC takes a notification in the form on its website.
# For an urgent major case it can be phoned in working hours (guidelines,
# footnote 80).
PDPC_FORM, PDPC_PHONE = "https://eservice.pdpc.gov.sg/case/db", "+65 6377 3131"


@dataclass(frozen=True)
class BreachLaw:
    """One of the two laws on personal data breaches. A firm is under one of
    them, never both."""

    regime: str
    notification: str  # the text for the authority
    notice: str  # the text for the people affected
    late: str  # says that a late notification gives its reasons
    conditions: str  # says when the people need not be told


LAWS = {
    "gdpr": BreachLaw(
        "gdpr",
        "gdpr_article_33",
        clock_service.INDIVIDUALS,
        late="GDPR Article 33(1)",
        conditions="GDPR Article 34(3)",
    ),
    PDPA: BreachLaw(
        PDPA,
        "pdpa_commission",
        clock_service.PDPA_INDIVIDUALS,
        late="regulation 5(2) of the Notification of Data Breaches Regulations 2021",
        conditions="PDPA section 26D",
    ),
}


@dataclass(frozen=True)
class Condition:
    """One of the ways out, with the law it comes from and since when."""

    law: str
    applies_from: date
    in_words: str
    regime: str = "gdpr"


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
    "pdpa_averted": Condition(
        "PDPA section 26D(5)(a)",
        date(2021, 2, 1),
        "What was done since it was found notifiable makes significant harm to them unlikely",
        PDPA,
    ),
    "pdpa_protected": Condition(
        "PDPA section 26D(5)(b)",
        date(2021, 2, 1),
        "A technical measure in place before the breach, such as encryption, makes significant harm to them "
        "unlikely",
        PDPA,
    ),
    "pdpa_forbidden": Condition(
        "PDPA section 26D(6)",
        date(2021, 2, 1),
        "The police or another law enforcement agency, or the PDPC, said not to tell them",
        PDPA,
    ),
    "pdpa_waived": Condition(
        "PDPA section 26D(7)",
        date(2021, 2, 1),
        "The PDPC agreed in writing that they need not be told",
        PDPA,
    ),
}
PUBLIC_NOTICE, FORBIDDEN = "disproportionate", "pdpa_forbidden"


def conditions(regime: str) -> dict[str, Condition]:
    return {key: c for key, c in CONDITIONS.items() if c.regime == regime}


class ExemptionError(ValueError):
    """The condition cannot be claimed, or not like this."""


def law_of(run: ClassificationRun | None) -> BreachLaw | None:
    """The law under which the decision found a breach reportable."""
    results = run.results if run else {}
    return next(
        (law for law in LAWS.values() if (results.get(law.regime) or {}).get("result") == "reportable"), None
    )


def to_be_told(run: ClassificationRun | None) -> bool | None:
    """Whether the confirmed decision means that the people affected have to
    be told; None while nobody has said."""
    law = law_of(run)
    if run is None or law is None:
        return False
    if law.regime == "gdpr":
        return run.facts_snapshot.get(HIGH_RISK)
    harm = [run.facts_snapshot.get(name) for name in (LISTED_DATA, OTHER_HARM)]
    return True if True in harm else None if None in harm else False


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


def is_forbidden(claim: Approval | None) -> bool:
    """Telling them is not only unnecessary: the law says not to."""
    return claim is not None and claim.payload.get("condition") == FORBIDDEN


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
    """Ask a second person to agree that the people need not be told, or not
    one by one. They stay owed the message until then."""
    permissions.require(actor, Action.EXEMPT_NOTICE)
    incident_lock.hold_open(db, incident)
    law = law_of(run) or LAWS["gdpr"]
    choices = conditions(law.regime)
    chosen = choices.get(condition)
    if chosen is None:
        raise ExemptionError(f"Choose one of the conditions: {', '.join(choices)}")
    if run is None or not to_be_told(run):
        likely = "do people significant harm" if law.regime == PDPA else "put people at high risk"
        raise ExemptionError(f"Only a breach confirmed as likely to {likely} has to be told to them")
    if clock_service.earliest_submission(incident, law.notice) is not None:
        raise ExemptionError("The people affected have already been told")
    if waiting(incident, run) is not None:
        raise ExemptionError("A second person is already asked about this")
    what = "The people affected would not be told" + ("" if law.regime == PDPA else " one by one")
    reason = approval_service.required_reason({law.regime: what}, reason)
    check = approval_service.request_not_told(
        db,
        incident,
        run,
        regime=law.regime,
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
