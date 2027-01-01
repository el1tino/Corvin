"""The review after a major incident.

DORA (Regulation 2022/2554) Article 13(2): once a major incident has disrupted
its core activities, a financial entity reviews what caused it, whether the
procedures were followed and what was done worked, in four respects, and what
has to improve. The authority may ask for the changes that came of it.

Corvin keeps short answers, or only the day of the review and where it is when
the team writes its reviews in another tool. Nobody but the entity knows
whether core activities were disrupted, so that is asked first. An entity to
which Article 16(1) applies has no Article 13 and can say so.

A UK firm gives the same on the form of the FCA and the PRA, in the final
report, so nothing is asked twice. When the review is owed is in
duty_service.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..clocks.start_dates import legal_day
from ..drafting.form import MAX_LENGTH, AnswerError, written
from ..laws import UK_INCIDENT
from ..models import ClassificationRun, Incident, User
from . import incident_lock, permissions
from .permissions import Action

SECTION = "post-incident"  # its place on the incident page

YES = "yes"
DISRUPTED: dict[str, str] = {
    YES: "Yes",
    "no": "No, so DORA asks for no review",
    "exempt": "Article 16(1) of DORA applies to us, so Article 13 does not",
}


@dataclass(frozen=True)
class Question:
    key: str
    label: str
    lacking: str  # completes "Still missing: ..."
    help: str = ""
    optional: bool = False


# Article 13(2), third subparagraph, points (a) to (d), and the improvements
# that the first two ask for.
QUESTIONS = (
    Question(
        "alerts",
        "Were the alerts answered, and the impact and severity worked out, fast enough?",
        "how fast alerts were answered",
    ),
    Question(
        "forensics",
        "Was the forensic analysis good enough and fast enough?",
        "the forensic analysis",
        "Leave it empty if none was needed.",
        optional=True,
    ),
    Question(
        "escalation",
        "Did it reach the right people inside the organisation?",
        "how it was escalated",
    ),
    Question(
        "communication",
        "Did the communication work, inside and outside the organisation?",
        "how communication went",
    ),
    Question(
        "changes",
        "What was changed, or will be, and by when?",
        "what was changed or will be",
        "The authority can ask for these changes. Write it down too if nothing has to change.",
    ),
)
_TEXTS = ("kept_at", *(q.key for q in QUESTIONS))
FIELDS = ("disrupted", "reviewed_on", *_TEXTS)
_NAMES = {
    "disrupted": "whether core activities were disrupted",
    "reviewed_on": "the day of the review",
    "kept_at": "where the review is kept",
    **{q.key: q.lacking for q in QUESTIONS},
}


class ReviewError(ValueError):
    """An answer that makes no sense; the message says which."""


class NotNeeded(Exception):
    """No review is recorded here for this incident."""


def is_major(run: ClassificationRun | None) -> bool:
    return run is not None and (run.results.get("dora") or {}).get("result") == "reportable"


def answers(incident: Incident) -> dict[str, str]:
    return incident.post_incident_review or {}


def missing(incident: Incident) -> list[str]:
    """What the review still lacks, in words."""
    given = answers(incident)
    if "disrupted" not in given:
        return [_NAMES["disrupted"]]
    if given["disrupted"] != YES:
        return []
    asked = ["reviewed_on"]
    if "kept_at" not in given:
        asked += [q.key for q in QUESTIONS if not q.optional]
    return [_NAMES[key] for key in asked if key not in given]


def version(incident: Incident) -> str:
    """What the page shows, to notice a change made meanwhile (`seen`)."""
    return incident_lock.version_of(answers(incident))


def _day(incident: Incident, value: Any) -> str:
    try:
        day = date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ReviewError("Choose the day of the review") from None
    country = (incident.regulatory_profile or {}).get("member_state")
    if day > legal_day(datetime.now(UTC), country):
        raise ReviewError("The day of the review is in the future. Enter it once the review is done")
    started = incident.detected_at or incident.awareness_at
    if started is not None and day < legal_day(started, country):
        raise ReviewError("The day of the review is before the incident")
    return day.isoformat()


def _clean(incident: Incident, key: str, value: Any) -> str | None:
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if key == "disrupted":
        if value not in DISRUPTED:
            raise ReviewError("Choose whether core activities were disrupted")
        return value
    if key == "reviewed_on":
        return _day(incident, value)
    kind = "line" if key == "kept_at" else "text"
    try:
        return written(value, MAX_LENGTH[kind], one_line=kind == "line")
    except AnswerError as exc:
        name = _NAMES[key]
        raise ReviewError(f"{name[:1].upper()}{name[1:]}: {exc}") from None


def save(
    db: Session,
    incident: Incident,
    run: ClassificationRun | None,
    values: Mapping[str, Any],
    *,
    actor: User,
    seen: str | None = None,
) -> bool:
    """Store the review as `values` gives it: what is left out is taken away,
    and so is the rest when no review is needed.
    Says whether anything changed. `run` is the confirmed decision."""
    permissions.require(actor, Action.EDIT_FACTS)
    incident_lock.hold_open(db, incident)
    if not is_major(run):
        raise NotNeeded(
            "A UK firm writes what came out of the review on the FCA/PRA form"
            if run is not None and UK_INCIDENT in run.results
            else "This incident is not confirmed as major under DORA, so there is no review to record"
        )
    if values.get("disrupted") in DISRUPTED and values["disrupted"] != YES:
        values = {"disrupted": values["disrupted"]}  # the page hides the rest then
    before = answers(incident)
    after = {key: kept for key in FIELDS if (kept := _clean(incident, key, values.get(key))) is not None}
    changed = [key for key in FIELDS if before.get(key) != after.get(key)]
    if not changed:
        return False
    if seen and seen != version(incident):
        raise incident_lock.ChangedMeanwhile(
            incident.id,
            "Nothing saved: someone else changed the review after the incident while you had the page open. "
            "It is shown as it is now. Your browser's Back button shows what you typed",
            at=SECTION,
        )
    incident.post_incident_review = after
    append_event(
        db,
        event_type="incident.post_incident_review_saved",
        summary=(
            f"{actor.display_label()} recorded the review after the incident: "
            f"{', '.join(_NAMES[key] for key in changed)}"
        ),
        payload={"changes": {key: {"from": before.get(key), "to": after.get(key)} for key in changed}},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(incident)
    return True
