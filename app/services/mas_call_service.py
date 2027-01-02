"""The phone call to MAS: what to say, whom to call, and the record of it.

A firm in Singapore phones MAS as soon as possible, and within an hour of
discovering a serious incident (paragraph 7 of MAS's notices). What it says and
whom it calls is in circular MAS/TCRS/2025/08, paragraphs 4 to 6.

An hour leaves no time to wait for anybody. So the call may be made and
recorded before the incident is classified and with no text approved, by
anyone who may record a report as sent. A second person checks the record
afterwards, as for every report (the owner's decision, 1 January 2027).

The record is a Draft of stage `mas_call` that is born sent. Who answered is
in its text only: a name outside the firm, which goes when the incident is
erased.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time
from typing import Literal
from zoneinfo import ZoneInfo

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..clocks.uk import in_words
from ..clocks.utils import ensure_utc
from ..laws import MAS_INCIDENT, law_name, mas_notice
from ..models import CustomerConfig, Draft, DraftStage, DraftStatus, Incident, User
from ..models.customer_config import SINGLETON_ID
from ..plain_text import one_line, readable, sentence_case
from ..schemas.base import CLOCK_SKEW
from ..schemas.facts import MAS_CUSTOMERS, MAS_OPERATIONS
from . import (
    approval_service,
    clock_service,
    deadline_service,
    incident_lock,
    incident_service,
    permissions,
    profile_service,
)
from .clock_service import MAS_CALL, STAGE_LABEL
from .draft_service import SUBMISSION_GRACE, AlreadySubmittedError, DraftNotAllowedError, sha256_hex
from .permissions import Action
from .working_day_service import holiday_name

# MAS BCM hotlines, 24 hours (circular, paragraph 5; FAQ A11).
DUTY_LINE = "6229 9526 or 6229 9527"
# Monday to Friday except public holidays (circular, footnote 1).
OFFICE_OPENS, OFFICE_CLOSES = time(8, 30), time(18, 0)
_SINGAPORE = ZoneInfo("Asia/Singapore")

MAX_NAME = 200
MAX_NOTE = 5000
MILESTONE = f"{law_name(MAS_INCIDENT)} {STAGE_LABEL[MAS_CALL].lower()}"


@dataclass(frozen=True)
class Line:
    label: str
    value: str | None  # None: Corvin does not know it, so the caller says it


@dataclass(frozen=True)
class Sheet:
    """What MAS wants to hear (circular, paragraph 6), and whom to call."""

    lines: list[Line]
    office_hours: bool
    review_officer: str
    duty_line: str = DUTY_LINE


def in_office_hours(moment: datetime) -> bool:
    local = moment.astimezone(_SINGAPORE)
    return (
        local.weekday() < 5
        and OFFICE_OPENS <= local.time() < OFFICE_CLOSES
        and holiday_name("SG", local.date()) is None
    )


def _in_singapore(moment: datetime) -> str:
    local = moment.astimezone(_SINGAPORE)
    return f"{in_words(local.date())}, {local:%H:%M} in Singapore"


def _when(incident: Incident) -> str | None:
    event, detected = clock_service.first_detected(incident)
    if event == "recorded":
        return None
    later_event, later = clock_service.discovered(incident)
    found = f". Found to be serious on {_in_singapore(later)}" if later_event == "discovery" else ""
    return f"{_in_singapore(detected)}{found}"


def _impact(incident: Incident) -> str | None:
    said = {
        MAS_OPERATIONS: (
            "severe and widespread impact on operations",
            "no severe and widespread impact on operations",
        ),
        MAS_CUSTOMERS: (
            "service to customers is materially affected",
            "service to customers is not materially affected",
        ),
    }
    answers = [
        words[0] if answer else words[1]
        for name, words in said.items()
        if isinstance(answer := incident.facts.get(name), bool)
    ]
    return sentence_case("; ".join(answers)) or None


def lines(
    config: CustomerConfig, *, what: str | None = None, when: str | None = None, impact: str | None = None
) -> list[Line]:
    """The points in order. Without an incident, as on the printed sheet."""
    caller = (
        config.dora_contact_name,
        config.uk_contact_role,
        config.uk_contact_department,
        config.dora_contact_phone,
    )
    return [
        Line("Firm", config.entity_name or None),
        Line("Who is calling", ", ".join(part for part in caller if part) or None),
        Line("What happened", what),
        Line("When", when),
        Line("Where", None),
        Line("Impact on services and customers", impact),
    ]


def sheet(incident: Incident, config: CustomerConfig, *, now: datetime) -> Sheet:
    what = ". ".join(
        part for part in (one_line(incident.title), readable(incident.description or "").strip()) if part
    )
    return Sheet(
        lines=lines(config, what=what or None, when=_when(incident), impact=_impact(incident)),
        office_hours=in_office_hours(now),
        review_officer=config.sg_review_officer,
    )


def calls(incident: Incident) -> list[Draft]:
    """Every recorded call, newest first, with those a second person disputed."""
    return sorted((d for d in incident.drafts if d.is_call), key=lambda d: d.version, reverse=True)


def standing(incident: Incident) -> Draft | None:
    """The recorded call that nobody disputed."""
    return next((call for call in calls(incident) if clock_service.stands(incident, call)), None)


def _result(incident: Incident) -> str | None:
    run = incident_service.latest_confirmed_run(incident)
    return (run.results.get(MAS_INCIDENT) or {}).get("result") if run else None


def state(incident: Incident, profile: dict) -> Literal["call", "recorded"] | None:
    """ "call" while MAS is still to be phoned if the incident is serious,
    "recorded" once it was. None where there is nothing to phone about."""
    if standing(incident):
        return "recorded"
    if mas_notice(incident.regulatory_profile or profile) is None:
        return None
    provisional = clock_service.provisional_deadlines(incident, profile)
    wanted = _result(incident) == "reportable" or any(p.framework == MAS_INCIDENT for p in provisional)
    return "call" if wanted else None


def not_serious_after_all(incident: Incident) -> bool:
    """MAS was phoned, and then the incident was settled as not one to
    report. None of MAS's texts says what follows, so the page advises it."""
    return (
        standing(incident) is not None
        and _result(incident) == "not_reportable"
        and MAS_INCIDENT not in approval_service.contested_regimes(incident)
    )


def _checked(value: str, missing: str) -> str:
    """A name as typed, on one line."""
    name = one_line(value)
    if not name:
        raise DraftNotAllowedError(missing)
    if len(name) > MAX_NAME:
        raise DraftNotAllowedError(f"A name can have at most {MAX_NAME} characters")
    return name


def _record_text(call: Sheet, *, called_at: datetime, caller: str, answered_by: str, note: str) -> str:
    lines = [
        "# Phone call to MAS",
        "",
        f"- Called: {_in_singapore(called_at)}",
        f"- Who called: {caller}",
        f"- Who answered: {answered_by}",
        f"- What MAS said or asked for: {note or 'nothing was noted'}",
        "",
        "## On the call sheet when this was recorded",
        "",
        *(f"- {line.label}: {line.value or 'not known to Corvin'}" for line in call.lines),
    ]
    return "\n".join(lines) + "\n"


def record(
    db: Session,
    incident: Incident,
    *,
    called_at: datetime,
    caller: str,
    answered_by: str,
    note: str = "",
    actor: User,
    now: datetime | None = None,
) -> Draft:
    """Record that MAS was phoned. It counts once a second person checked it."""
    permissions.require(actor, Action.RECORD_SUBMISSION)
    incident_lock.hold(db, incident.id)
    profile = profile_service.governing(db, incident)
    if mas_notice(profile) is None:
        raise DraftNotAllowedError("Only a firm under a notice of MAS phones MAS about an incident")
    if standing(incident):
        # A double click or a retry records nothing more (brief item M8).
        raise AlreadySubmittedError("The phone call is already recorded")
    now = now or datetime.now(UTC)
    called_at = ensure_utc(called_at)
    if called_at > now + CLOCK_SKEW:
        raise DraftNotAllowedError("The time of the call is in the future")
    event, detected = clock_service.first_detected(incident)
    if event != "recorded" and called_at < detected.replace(second=0, microsecond=0):
        raise DraftNotAllowedError("The call was before the incident was detected. Check both times")
    caller = _checked(caller, "Say who called")
    answered_by = _checked(answered_by, "Say who answered the call")
    note = readable(note).strip()
    if len(note) > MAX_NOTE:
        raise DraftNotAllowedError(f"The note can have at most {MAX_NOTE:,} characters")
    config = db.get(CustomerConfig, SINGLETON_ID)
    assert config is not None  # it names the firm's notice, so it is there

    call = Draft(
        incident_id=incident.id,
        framework=MAS_INCIDENT,
        stage=DraftStage.MAS_CALL,
        version=max((c.version for c in calls(incident)), default=0) + 1,
        content=_record_text(
            sheet(incident, config, now=now),
            called_at=called_at,
            caller=caller,
            answered_by=answered_by,
            note=note,
        ),
        placeholders=[],
        model_used="",
        status=DraftStatus.SUBMITTED,
        created_by_id=actor.id,
        submitted_at=called_at,
        submission_recorded_at=now,
        # There is no reference or receipt to a call: who answered is its evidence.
        submission_verified=True,
    )
    incident.drafts.append(call)
    db.flush()
    append_event(
        db,
        event_type="draft.submitted",
        summary=f"{actor.display_label()} recorded the phone call to MAS at {called_at:%Y-%m-%d %H:%M} UTC",
        payload={
            "draft_id": call.id,
            "stage": MAS_CALL,
            "version": call.version,
            "submitted_at": called_at.isoformat(),
            "recorded_at": now.isoformat(),
            "content_sha256": sha256_hex(call.content),
            "caller": caller,
            "answered_by": answered_by,
            "back_dated": called_at < now - SUBMISSION_GRACE,
        },
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    approval_service.request_submission_check(db, incident, call, milestone=MILESTONE, actor=actor, now=now)
    deadline_service.record(db, incident, trigger="the phone call to MAS was recorded", actor=actor)
    db.commit()
    db.refresh(call)
    return call
