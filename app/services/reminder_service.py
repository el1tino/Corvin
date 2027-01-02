"""Reminders that cannot fail silently (brief item H3): tell people when a
statutory deadline is close or has passed, instead of relying on someone
opening the dashboard, and make sure someone hears it.

**What is due.** Each run finds every outstanding milestone on an open
incident (the same milestones the dashboard counts: confirmed, reportable,
not yet met by a submitted notification) and the stage it has reached
(REMINDER_STAGES, default halfway through the time limit, 2 hours before,
30 minutes before and overdue). Only the latest stage reached is raised, so
a late run does not send them all.

Before sign-off no clock runs, so three more kinds escalate towards the
earliest provisional deadline (brief item C8: usually DORA's initial
notification or NIS2's early warning, from clock_service.provisional_deadlines)
without claiming a legal deadline: 12 hours before it,
REMINDER_SIGNOFF_LEAD_MINUTES (default 4 hours) before it and when it
passes, all worded "classification not confirmed" and "provisional". A
confirmed classification can leave a regime unsettled: undecided because a
fact is missing, or found not reportable by a decision a second person has
not agreed with. Each of those keeps these reminders, saying which of the
two it is. An open incident with no awareness time is reminded about once.
Under the UK's incident rules most firms have no deadline before the
decision, so one reminder a day after detection says that it is still to be
made; it is Corvin's own and says so.
While a confirmed decision is under review after a material change to the
facts (brief item C3), one alert goes out at once, naming the person who
confirmed the decision, and another when the review's own clock passes.
When a decision waits for a second person's check (brief item C6), one
alert goes out at once, naming who decided and the regimes; when one person
settles a check alone on the emergency path, another alert says so. Neither
carries the reason, which can describe the breach.

**The intent to notify.** A due reminder is written as a DeadlineReminder
row with its message, plus one NotificationDelivery row per channel, in one
transaction; the unique key makes it once only. The state that makes it
due (a confirmed classification, an open check, a review) is written in
the same transaction as the change that creates it, and the reminder is
derived from that state, so a change that commits is never left without
its reminder and one that rolls back never gets one. A run that stops
between planning and sending loses nothing: the next run sends what is
pending.

**Delivery.** Each channel is tried on its own. A failure is retried after
1, 2, 4, 8... minutes (at most 30) until REMINDER_MAX_ATTEMPTS; then it
counts as failed for good (a dead letter): every other channel and the
escalation contacts are told, the audit trail records it and the dashboard
shows it. A channel that failed is never counted as sent. A worker claims a
delivery with a conditional update before sending, so two workers never
send the same one; a worker that dies mid-send leaves its claim to expire,
and the delivery is tried again (at least once, never lost).

**Acknowledgement.** A reminder stays open until someone signed in
acknowledges it on the incident page or what it warned about is settled
(the milestone met, the check decided). Nobody acknowledged it within
REMINDER_ESCALATE_AFTER_MINUTES: it goes to the deputy contact; after twice
as long, to management. A contact with no channel is skipped. Later
reminders on an escalated incident go to the contacts already reached.

**Runs.** run_once takes a lease (lease_service) so only one process runs a
pass at a time, records when the run completed, and calls
REMINDER_HEARTBEAT_URL so an outside monitor raises the alarm by its own
channel when the runs stop. An incident the pass cannot handle is left out
and logged, and the others still get their reminders; the pass counts as
failed, so the monitor raises the alarm.

Messages carry the framework, the milestone, the due time and a link. The
incident title is left out unless REMINDER_INCLUDE_TITLE is set: chat and
mail providers may be outside the EU, and a title can describe the breach.
"""

from __future__ import annotations

import logging
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import ColumnElement, and_, or_, select, update
from sqlalchemy.exc import IntegrityError, InterfaceError, OperationalError
from sqlalchemy.orm import Session, selectinload

from ..audit.service import append_event
from ..clocks.start_dates import end_of_day
from ..clocks.utils import add_calendar_month, to_local
from ..config import ReminderStage, Settings, get_settings, parse_reminder_stages
from ..database import get_session_factory, rows_changed
from ..laws import MAS_INCIDENT, PDPA, WITHOUT_AWARENESS, law_name
from ..models import (
    Approval,
    ApprovalStatus,
    CustomerConfig,
    DeadlineReminder,
    DeliveryStatus,
    Incident,
    IncidentStatus,
    NotificationDelivery,
    User,
)
from ..models.customer_config import SINGLETON_ID
from ..notifications import (
    DEPUTY,
    ESCALATION,
    MANAGEMENT,
    TEAM,
    NotificationFailed,
    Notifier,
    build_audiences,
    check_heartbeat_url,
    ping_heartbeat,
)
from ..plain_text import one_line, sentence_case
from . import (
    approval_service,
    clock_service,
    dashboard_service,
    duty_service,
    incident_service,
    lease_service,
    permissions,
    profile_service,
    review_service,
    rules_service,
)
from .clock_service import MAS_CALL, STAGE_LABEL, DecideFirst, OpenDeadline, ProvisionalDeadline
from .dashboard_service import relative_due
from .permissions import Action

logger = logging.getLogger("corvin.reminders")

# What went wrong in a pass, by incident ID.
Failures = dict[str, Exception]

# Statutory deadlines (confirmed classification): "due_<stage>" for each
# stage before the deadline (ReminderStage.kind), and this one.
OVERDUE = "overdue"
# Before sign-off: not legal deadlines, so they never say "due" or "overdue".
SIGNOFF_HALFWAY = "signoff_halfway"
SIGNOFF_DUE_SOON = "signoff_due_soon"
SIGNOFF_PASSED = "signoff_passed"
NO_AWARENESS = "no_awareness"
# A law with no deadline before the decision: nobody decided within a day, and
# the day a guideline wants the decision by comes near.
DECISION_WAITING = "decision_waiting"
DECISION_BY = "decision_by"
# A confirmed decision under review (brief item C3).
REVIEW_OPENED = "review_opened"
REVIEW_OVERDUE = "review_overdue"

# Stored in DeadlineReminder.framework / .milestone for the reminders that
# are about an incident rather than a framework's deadline.
SIGNOFF = "signoff"
SIGNOFF_MILESTONE = "Earliest provisional deadline"
INCIDENT = "incident"
AWARENESS_MILESTONE = "Awareness time"
SIGNOFF_HALFWAY_LEAD = timedelta(hours=12)
# No law sets this: Corvin's own reminder to decide.
DECIDE_WITHIN = timedelta(hours=24)
GUIDELINE_LEAD = timedelta(days=7)
REVIEW = "review"
REVIEW_MILESTONE = "Classification review"
# A decision waiting for a second person (brief item C6); the milestone is the check's id.
CHECK_REQUESTED = "check_requested"
CHECK_SETTLED_ALONE = "check_settled_alone"
CHECK = "check"

DEFAULT_STAGES = parse_reminder_stages(Settings.model_fields["reminder_stages"].default)
# How long a worker owns a delivery it is sending, and the reminder lease.
CLAIM_FOR = timedelta(minutes=5)
LEASE_FOR = timedelta(minutes=5)
MAX_BACKOFF = timedelta(minutes=30)
# Failures in a row after which a pass leaves a channel alone.
GIVE_UP_AFTER = 3

Audiences = Mapping[str, Sequence[Notifier]]


@dataclass(frozen=True)
class DueReminder:
    incident: Incident
    kind: str
    framework: str
    milestone: str
    due_at: datetime
    open_deadline: OpenDeadline | None = None  # set for statutory deadline reminders only
    provisional: ProvisionalDeadline | None = None  # set for sign-off reminders only
    only_gdpr_waits: bool = False  # for NO_AWARENESS: the other deadlines run without it
    decide: DecideFirst | None = None  # for DECISION_WAITING and DECISION_BY

    @property
    def key(self) -> tuple[str, str, str, str, datetime]:
        return (self.incident.id, self.framework, self.milestone, self.kind, self.due_at)

    @property
    def subject_key(self) -> tuple[str, str, str, datetime]:
        """What it is about, whatever stage it reached."""
        return (self.incident.id, self.framework, self.milestone, self.due_at)


def _subject_key(row: DeadlineReminder) -> tuple[str, str, str, datetime]:
    return (row.incident_id, row.framework, row.milestone, row.due_at)


def _row_key(row: DeadlineReminder) -> tuple[str, str, str, str, datetime]:
    return (row.incident_id, row.framework, row.milestone, row.kind, row.due_at)


def _stage_reached(
    starts_at: datetime | None, due_at: datetime, now: datetime, stages: Sequence[ReminderStage]
) -> ReminderStage | None:
    """The latest stage reached by `now`; on a tie, the one listed later."""
    reached = [
        (at, index, stage)
        for index, stage in enumerate(stages)
        if (at := stage.fires_at(starts_at, due_at)) is not None and at <= now
    ]
    return max(reached, key=lambda r: (r[0], r[1]))[2] if reached else None


def _deadline_reminders(
    incident: Incident, now: datetime, stages: Sequence[ReminderStage]
) -> list[DueReminder]:
    clocks = clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident))
    due = []
    for open_deadline in clock_service.outstanding_deadlines(incident, clocks):
        deadline = open_deadline.deadline
        stage = _stage_reached(deadline.starts_at, deadline.due_at, now, stages)
        if stage is None:
            continue
        due.append(
            DueReminder(
                incident, stage.kind, open_deadline.framework, deadline.label, deadline.due_at, open_deadline
            )
        )
    return due


def _signoff_reminders(
    incident: Incident, now: datetime, lead: timedelta, profile: dict
) -> list[DueReminder]:
    """The stage reached by the earliest provisional deadline: of the
    incident while nobody has confirmed it, which settles every regime at
    once, and after that of each regime the decision left unsettled."""
    provisional = clock_service.provisional_deadlines(incident, profile)
    if incident.awareness_at is None:
        # The reminder to enter it comes first for the laws that count from it.
        provisional = [p for p in provisional if p.framework in WITHOUT_AWARENESS]
    firsts = clock_service.first_reports_due(provisional)
    if incident.classification_confirmed_at is None:
        firsts = firsts[:1]
    due = []
    for first in firsts:
        mark = first.deadline.due_at
        if now >= mark:
            kind = SIGNOFF_PASSED
        elif mark - now <= lead:
            kind = SIGNOFF_DUE_SOON
        elif mark - now <= SIGNOFF_HALFWAY_LEAD:
            kind = SIGNOFF_HALFWAY
        else:
            continue
        due.append(DueReminder(incident, kind, SIGNOFF, SIGNOFF_MILESTONE, mark, provisional=first))
    return due


def _decision_reminders(incident: Incident, now: datetime, profile: dict) -> list[DueReminder]:
    """One, when nobody has settled within a day whether a law wants a
    report, and no deadline says so. Another in the week before the day that a
    guideline wants the decision by."""
    first = clock_service.decide_first(incident, profile)
    if first is None:
        return []
    kind, due_at = DECISION_WAITING, first.since + DECIDE_WITHIN
    if first.by is not None:
        by = end_of_day(first.by, (incident.regulatory_profile or profile).get("member_state"))
        if now >= by - GUIDELINE_LEAD:
            kind, due_at = DECISION_BY, by
    if kind == DECISION_WAITING and now < due_at:
        return []
    return [DueReminder(incident, kind, SIGNOFF, f"{law_name(first.regime)} decision", due_at, decide=first)]


def _review_reminders(incident: Incident, now: datetime) -> list[DueReminder]:
    """The alert when a review opens (due at once, whatever the time) and
    the one when its clock passes."""
    if incident.review_opened_at is None or incident.review_due_at is None:
        return []
    due = [DueReminder(incident, REVIEW_OPENED, REVIEW, REVIEW_MILESTONE, incident.review_opened_at)]
    if now >= incident.review_due_at:
        due.append(DueReminder(incident, REVIEW_OVERDUE, REVIEW, REVIEW_MILESTONE, incident.review_due_at))
    return due


def _check_reminders(incident: Incident) -> list[DueReminder]:
    """One alert per check when it is asked for, and one when it is settled
    alone, each due at once."""
    due = []
    for check in incident.approvals:
        if not check.is_open:
            continue
        if check.emergency_at is None:
            due.append(DueReminder(incident, CHECK_REQUESTED, CHECK, check.id, check.requested_at))
        else:
            due.append(DueReminder(incident, CHECK_SETTLED_ALONE, CHECK, check.id, check.emergency_at))
    return due


@contextmanager
def _on_its_own(failures: Failures, incident_id: str, *, undo: Session | None = None) -> Iterator[None]:
    """What goes wrong with one incident must not stop the reminders of the
    others: it is noted, undone, and the pass goes on. The pass still counts
    as failed (run_once), so the heartbeat stays silent. A database that
    cannot be reached stops the pass: it would fail for every incident."""
    try:
        yield
    except (OperationalError, InterfaceError):
        raise
    except Exception as exc:
        logger.exception("The reminders of incident %s failed; the others go on", incident_id)
        failures.setdefault(incident_id, exc)
        if undo is not None:
            undo.rollback()


def _candidates(
    db: Session,
    now: datetime,
    stages: Sequence[ReminderStage],
    signoff_lead: timedelta,
    failures: Failures,
) -> list[tuple[Incident, list[DueReminder]]]:
    """Every reminder that is due now, planned or not, per incident."""
    incidents = (
        db.execute(
            select(Incident)
            # Closed with an exception: the deadlines were still open when it
            # was closed, so they keep their reminders (brief item C4).
            .where(
                # Nothing more is written about an erased incident, so
                # nobody is reminded of it either.
                Incident.erased_at.is_(None),
                or_(
                    Incident.status != IncidentStatus.CLOSED,
                    Incident.closure_exception.is_not(None),
                    # A check settled alone still waits for its review.
                    Incident.approvals.any(Approval.status == ApprovalStatus.PENDING.value),
                ),
            )
            .options(
                selectinload(Incident.classification_runs),
                selectinload(Incident.drafts),
                selectinload(Incident.approvals),
            )
        )
        .scalars()
        .all()
    )
    if not incidents:
        return []
    # No classification is confirmed, so no profile is frozen yet: today's settings.
    settings_profile = profile_service.from_config(db.get(CustomerConfig, SINGLETON_ID))

    result = []
    for incident in incidents:
        with _on_its_own(failures, incident.id):
            result.append((incident, _due_for(incident, now, stages, signoff_lead, settings_profile)))
    return result


def _due_for(
    incident: Incident,
    now: datetime,
    stages: Sequence[ReminderStage],
    signoff_lead: timedelta,
    settings_profile: dict,
) -> list[DueReminder]:
    if incident.status is IncidentStatus.CLOSED:
        candidates = _deadline_reminders(incident, now, stages) if incident.closure_exception else []
    else:
        # Statutory ones once a classification is confirmed, and the
        # provisional ones of every regime that still leaves open.
        candidates = _signoff_reminders(incident, now, signoff_lead, settings_profile)
        candidates += _decision_reminders(incident, now, settings_profile)
        if incident.classification_confirmed_at is not None:
            candidates = _deadline_reminders(incident, now, stages) + candidates
        waits = clock_service.waits_for_awareness(incident, settings_profile)
        if incident.awareness_at is None and waits:
            missing = DueReminder(
                incident,
                NO_AWARENESS,
                INCIDENT,
                AWARENESS_MILESTONE,
                incident.created_at,
                only_gdpr_waits=waits == "gdpr",
            )
            candidates = [missing, *candidates]
    if incident.review_opened_at is not None and incident.status is not IncidentStatus.CLOSED:
        candidates = candidates + _review_reminders(incident, now)
    return candidates + _check_reminders(incident)


def _planned(db: Session, incident_ids: list[str]) -> list[DeadlineReminder]:
    if not incident_ids:
        return []
    return list(
        db.execute(
            select(DeadlineReminder)
            .where(DeadlineReminder.incident_id.in_(incident_ids))
            .options(selectinload(DeadlineReminder.deliveries))
        ).scalars()
    )


def find_due_reminders(
    db: Session,
    now: datetime,
    stages: Sequence[ReminderStage] = DEFAULT_STAGES,
    signoff_lead: timedelta = timedelta(hours=4),
) -> list[DueReminder]:
    """Reminders that are due and not yet raised, most urgent first."""
    failures: Failures = {}
    by_incident = _candidates(db, now, stages, signoff_lead, failures)
    _raise_first(failures)
    raised = {_row_key(r) for r in _planned(db, [incident.id for incident, _ in by_incident])}
    due = [r for _, candidates in by_incident for r in candidates if r.key not in raised]
    return sorted(due, key=lambda r: r.due_at)


def _compose_signoff(reminder: DueReminder, *, now: datetime, name: str, local: str) -> tuple[str, str]:
    first = reminder.provisional
    assert first is not None  # set for every sign-off reminder
    what = f"{law_name(first.framework)} {first.deadline.label.lower()}"
    if reminder.kind == SIGNOFF_PASSED:
        when = dashboard_service.provisional_due(reminder.due_at, now)
        status = f"passed at {local}"
    else:
        when = relative_due(reminder.due_at, now)
        status = f"is at {local} ({when})"
    regime = law_name(first.framework)
    if first.framework in approval_service.undecided_regimes(reminder.incident):
        subject = f"Corvin: {regime} undecided, provisional deadline {when}"
        opening = f"The confirmed classification of incident {name} left {regime} undecided."
        until = f"Add the missing facts, then run and confirm the classification again to settle {regime}."
    elif reminder.incident.classification_confirmed_at is not None:
        subject = f"Corvin: {regime} decision not checked, provisional deadline {when}"
        opening = (
            f"The decision that {regime} is not reportable for incident {name} is not settled: a second "
            "person has not checked it yet, or disagreed."
        )
        until = f"Settle that check, or run and confirm the classification again, to settle {regime}."
    else:
        subject = f"Corvin: classification not confirmed, provisional deadline {when}"
        opening = f"Classification not confirmed for incident {name}."
        until = "No deadline clock runs until a person confirms the classification."
    lines = [
        f"{opening} Its earliest provisional deadline, {what}, {status}.",
        "This is a provisional deadline, not a confirmed legal deadline: it is the earliest the deadline can "
        f"fall if the incident is reportable. {until}",
    ]
    if (first.framework, first.deadline.label) == (MAS_INCIDENT, STAGE_LABEL[MAS_CALL]):
        lines.append(_about_the_call(reminder.incident))
    return subject, "\n".join(lines)


def _about_the_call(incident: Incident) -> str:
    check = clock_service.unchecked_milestones(incident).get((MAS_INCIDENT, STAGE_LABEL[MAS_CALL]))
    if check is None:
        return (
            "The phone call needs no confirmed classification. If the incident looks serious, phone MAS now "
            "and record the call."
        )
    who = check.requested_by.full_name if check.requested_by else "someone"
    return f"The call was recorded by {who}, but a second person has not checked that it was made."


def _compose_review(reminder: DueReminder, *, now: datetime, name: str, tz_name: str) -> tuple[str, str]:
    incident = reminder.incident
    owner = review_service.owner(incident, incident_service.latest_confirmed_run(incident))
    # Which regimes, not what changed: like the title, the details can
    # describe the breach, and the provider may be outside the EU.
    regimes = " and ".join(review_service.frameworks_in(incident.review_reasons or [])) or "its regimes"
    governs = "The confirmed decision still governs the deadlines until someone re-confirms or replaces it."
    assert incident.review_due_at is not None  # open reviews have one
    local_due = to_local(incident.review_due_at, tz_name).strftime("%Y-%m-%d %H:%M %Z")
    if reminder.kind == REVIEW_OVERDUE:
        subject = f"Corvin: classification review overdue for incident {name}"
        first = (
            f"The review of the classification of incident {name} was due at {local_due} "
            f"({relative_due(reminder.due_at, now)})."
        )
    else:
        subject = f"Corvin: classification of incident {name} needs review"
        first = (
            f"The confirmed classification of incident {name} under {regimes} needs review. "
            f"Owner of the decision: {owner}. Review due by {local_due}."
        )
    return subject, "\n".join([first, governs])


def _compose_check(reminder: DueReminder, *, name: str) -> tuple[str, str]:
    check = next(a for a in reminder.incident.approvals if a.id == reminder.milestone)
    # Who and which regimes, never the reason: like the title, it can
    # describe the breach, and the provider may be outside the EU.
    frameworks = check.payload.get("frameworks", [])
    regimes = " and ".join(law_name(f) for f in frameworks) or "a regime"
    only_pdpa = frameworks == [PDPA]  # it has no deadline before the decision
    if reminder.kind == CHECK_SETTLED_ALONE:
        who = check.emergency_by.full_name if check.emergency_by else "Someone"
        subject = f"Corvin: incident {name}: a decision was settled by one person"
        lines = [
            f"{who} settled the check on {approval_service.what(check)} on incident {name} "
            "alone, on the emergency path.",
            "Someone else must review it afterwards.",
        ]
    elif check.kind in approval_service.HELD_KINDS:
        who = check.requested_by.full_name if check.requested_by else "Someone"
        subject = f"Corvin: a change on incident {name} waits for a second person"
        lines = [
            f"{who} asked for {approval_service.what(check)} on incident {name}. It would move a deadline "
            f"of {regimes} later or stop it applying, so it is not applied until a second person checks it.",
            "Until then the current values and their earlier deadlines stay. The person who asked, whoever "
            "confirmed the classification and the incident's creator cannot check it.",
        ]
    elif check.kind in approval_service.ERASURE_KINDS:
        who = check.requested_by.full_name if check.requested_by else "Someone"
        subject = f"Corvin: erasing incident {name} waits for a second person"
        lines = [
            f"{who} asked for incident {name} to be erased. Nothing is erased until a second person "
            "with the right to erase checks it.",
            "The person who asked cannot check it, and there is no emergency path.",
        ]
    elif check.kind == approval_service.KIND_SUBMISSION:
        who = check.requested_by.full_name if check.requested_by else "Someone"
        milestone = check.payload.get("milestone", "a notification")
        subject = f"Corvin: a recorded submission on incident {name} waits for a second person"
        lines = [
            f"{who} recorded {milestone} on incident {name} as submitted. A second person must check that "
            "it reached the authority.",
            "Until then the milestone stays open. The person who recorded it, whoever confirmed the "
            "classification and the incident's creator cannot check it.",
        ]
    else:
        who = check.requested_by.full_name if check.requested_by else "Someone"
        subject = f"Corvin: a decision on incident {name} waits for a second person"
        lines = [
            f"{who} decided that {regimes} is not reportable on incident {name}, although part of a "
            "criterion is met or the regime was reportable before. A second person must check it.",
            f"Until then, {regimes} {'stays undecided' if only_pdpa else 'keeps its provisional deadlines'}. "
            "The person who decided and the incident's creator cannot check it.",
        ]
    return subject, "\n".join(lines)


def compose(reminder: DueReminder, *, now: datetime, settings: Settings, tz_name: str) -> tuple[str, str]:
    """(subject, text) for one reminder."""
    incident = reminder.incident
    name = f'"{one_line(incident.title)}"' if settings.reminder_include_title else f"#{incident.id[:8]}"
    link = f"Open it: {settings.app_base_url.rstrip('/')}/incidents/{incident.id}"
    local_due = to_local(reminder.due_at, tz_name).strftime("%Y-%m-%d %H:%M %Z")

    if reminder.kind == NO_AWARENESS:
        subject = f"Corvin: incident {name} has no awareness time"
        stops = (
            "its GDPR deadline can't be worked out"
            if reminder.only_gdpr_waits
            else "no deadline clocks can run"
        )
        text = (
            f"Incident {name} is open but has no awareness time, so {stops}. "
            "Set the awareness time on the incident page."
        )
        return subject, f"{text}\n{link}"
    if reminder.kind == DECISION_WAITING:
        assert reminder.decide is not None  # set for both kinds of reminder to decide
        rules = law_name(reminder.decide.regime)
        subject = f"Corvin: {rules} report for incident {name} not decided yet"
        if reminder.decide.regime == PDPA:
            wanted = "the PDPA wants a report on it"
            then = (
                "The PDPA wants it decided without delay. Once the breach is found notifiable, the PDPC must "
                "be told within 3 calendar days."
            )
        else:
            wanted = f"the {rules} rules want a report on it"
            then = (
                "Once it is found reportable, the report is expected as soon as practicable, and within 24 "
                "hours."
            )
        text = (
            f"A day after incident {name} was detected, nobody has settled whether {wanted}.\n"
            f"This is Corvin's own reminder: no time limit runs before the decision. {then}"
        )
        return subject, f"{text}\n{link}"
    if reminder.kind == DECISION_BY:
        assert reminder.decide is not None and reminder.decide.by is not None
        when = f"by {reminder.decide.by}" + ("" if now <= reminder.due_at else ", which has passed")
        subject = f"Corvin: PDPA report for incident {name} not decided yet"
        text = (
            f"Nobody has settled whether the PDPA wants a report on incident {name}. The PDPC expects the "
            f"decision generally within 30 days of detecting a breach: {when}.\n"
            "That is its guideline, not a legal limit. If it takes longer, write down why: you have to be "
            "able to explain it."
        )
        return subject, f"{text}\n{link}"
    if reminder.kind in (REVIEW_OPENED, REVIEW_OVERDUE):
        subject, text = _compose_review(reminder, now=now, name=name, tz_name=tz_name)
        return subject, f"{text}\n{link}"
    if reminder.kind in (CHECK_REQUESTED, CHECK_SETTLED_ALONE):
        subject, text = _compose_check(reminder, name=name)
        return subject, f"{text}\n{link}"
    if reminder.kind in (SIGNOFF_HALFWAY, SIGNOFF_DUE_SOON, SIGNOFF_PASSED):
        subject, text = _compose_signoff(reminder, now=now, name=name, local=local_due)
        return subject, f"{text}\n{link}"

    d = reminder.open_deadline
    assert d is not None  # what is left is about a statutory deadline
    what = f"{law_name(d.framework)} {d.deadline.label.lower()}"
    when = relative_due(d.deadline.due_at, now)
    subject = f"Corvin: {what} {when}" if reminder.kind == OVERDUE else f"Corvin: {what} due {when}"
    if reminder.kind == OVERDUE:
        status = f"{when} (it was due {local_due})."
    else:
        status = f"due {when}, at {local_due}."
    lines = [f"{sentence_case(what)} for incident {name} is {status}"]
    check = clock_service.unchecked_milestones(incident).get((d.framework, d.deadline.label))
    if check is not None:
        who = check.requested_by.full_name if check.requested_by else "someone"
        lines.append(
            f"It was recorded as submitted by {who}, but a second person has not checked that it reached "
            "the authority yet, so it stays open."
        )
    if d.deadline.provisional:
        lines.append("This deadline is provisional: it is projected from an earlier one not yet submitted.")
    elif d.framework == "dora" and check is None:
        told = duty_service.delays_told(incident).get(d.deadline.label)
        if told is not None:
            at = to_local(told, tz_name).strftime("%Y-%m-%d %H:%M %Z")
            lines.append(f"The authority was told on {at} that it will be late.")
        elif reminder.kind == OVERDUE:
            lines.append("If the authority does not know that it is late, tell it now and say why.")
        else:
            lines.append("If it can't be sent in time, tell the authority before then and say why.")
    if incident.closure_exception:
        reason = incident_service.CLOSURE_EXCEPTIONS.get(
            incident.closure_exception, incident.closure_exception
        )
        lines.append(f"The incident was closed with an exception ({reason}); its deadlines still apply.")
    lines.append(link)
    return subject, "\n".join(lines)


def _tz_name(db: Session, settings: Settings) -> str:
    config = db.get(CustomerConfig, SINGLETON_ID)
    return config.default_timezone if config else settings.default_timezone


def _open_reminders(db: Session) -> list[DeadlineReminder]:
    """Raised since delivery tracking, not acknowledged and not settled."""
    return list(
        db.execute(
            select(DeadlineReminder)
            .where(
                DeadlineReminder.subject.is_not(None),
                DeadlineReminder.acknowledged_at.is_(None),
                DeadlineReminder.resolved_at.is_(None),
            )
            .options(selectinload(DeadlineReminder.deliveries), selectinload(DeadlineReminder.incident))
            .order_by(DeadlineReminder.created_at)
        ).scalars()
    )


def _reached(rows: Sequence[DeadlineReminder]) -> set[str]:
    """The escalation contacts already told about these reminders."""
    return {d.audience for r in rows for d in r.deliveries if d.audience != TEAM}


def _add_deliveries(row: DeadlineReminder, audience: str, audiences: Audiences, now: datetime) -> None:
    names = {d.channel for d in row.deliveries if d.audience == audience}
    for notifier in audiences.get(audience) or []:
        if notifier.name in names:
            continue
        names.add(notifier.name)
        row.deliveries.append(
            NotificationDelivery(
                audience=audience,
                channel=notifier.name,
                status=DeliveryStatus.PENDING.value,
                attempts=0,
                next_attempt_at=now,
                last_error="",
                created_at=now,
            )
        )


def _cancel_pending(row: DeadlineReminder) -> None:
    for delivery in row.deliveries:
        if delivery.status == DeliveryStatus.PENDING.value:
            delivery.status = DeliveryStatus.CANCELLED.value


def plan_reminders(
    db: Session, audiences: Audiences, *, now: datetime, settings: Settings, failures: Failures | None = None
) -> list[DeadlineReminder]:
    """Write every reminder that is due as an intent with one delivery per
    channel, and settle the open ones whose subject was dealt with."""
    if not audiences.get(TEAM):
        return []
    stages = parse_reminder_stages(settings.reminder_stages)
    signoff_lead = timedelta(minutes=settings.reminder_signoff_lead_minutes)
    failures = {} if failures is None else failures
    by_incident = _candidates(db, now, stages, signoff_lead, failures)

    live = {c.subject_key for _, candidates in by_incident for c in candidates}
    open_rows = _open_reminders(db)
    for row in open_rows:
        if _subject_key(row) not in live and row.incident_id not in failures:
            # What it warned about was dealt with (the milestone met, the
            # check decided, the incident closed or erased): nothing left to
            # escalate.
            row.resolved_at = now
            _cancel_pending(row)
    still_open: dict[str, list[DeadlineReminder]] = {}
    for row in open_rows:
        if row.resolved_at is None:
            still_open.setdefault(row.incident_id, []).append(row)

    raised = {_row_key(r) for r in _planned(db, [incident.id for incident, _ in by_incident])}
    tz_name = _tz_name(db, settings)
    new_rows = []
    for incident, candidates in by_incident:
        already_told = _reached(still_open.get(incident.id, []))
        messages = []
        with _on_its_own(failures, incident.id):
            for reminder in sorted(candidates, key=lambda r: r.due_at):
                if reminder.key not in raised:
                    messages.append(
                        (reminder, *compose(reminder, now=now, settings=settings, tz_name=tz_name))
                    )
        for reminder, subject, body in messages:
            row = DeadlineReminder(
                incident_id=incident.id,
                framework=reminder.framework,
                milestone=reminder.milestone,
                kind=reminder.kind,
                due_at=reminder.due_at,
                channels=[],
                subject=subject,
                body=body,
                created_at=now,
            )
            for audience in (TEAM, *(a for a in ESCALATION if a in already_told)):
                _add_deliveries(row, audience, audiences, now)
            db.add(row)
            raised.add(reminder.key)
            new_rows.append(row)
    try:
        db.commit()
    except IntegrityError:
        # Another process raised the same reminders first; it delivers them.
        db.rollback()
        logger.info("Reminders were raised by another process; skipped")
        return []
    return new_rows


def escalate(
    db: Session, audiences: Audiences, *, now: datetime, settings: Settings, failures: Failures | None = None
) -> list[tuple[DeadlineReminder, str]]:
    """Tell the deputy, then management, about incidents whose reminders
    nobody acknowledged in time. Returns (reminder, contact) pairs."""
    steps = [audience for audience in ESCALATION if audiences.get(audience)]
    if not steps:
        return []
    after = timedelta(minutes=settings.reminder_escalate_after_minutes)
    by_incident: dict[str, list[DeadlineReminder]] = {}
    for row in _open_reminders(db):
        by_incident.setdefault(row.incident_id, []).append(row)

    escalated = []
    failures = {} if failures is None else failures
    for incident_id, rows in by_incident.items():
        with _on_its_own(failures, incident_id, undo=db):
            waited = now - min(r.created_at for r in rows)
            due_steps = min(int(waited / after), len(steps))
            told = _reached(rows)
            latest = max(rows, key=lambda r: (r.created_at, r.id))
            untold = [audience for audience in steps[:due_steps] if audience not in told]
            if not untold:
                continue
            minutes = int(waited.total_seconds() // 60)
            for audience in untold:
                _add_deliveries(latest, audience, audiences, now)
                append_event(
                    db,
                    event_type="reminder.escalated",
                    summary=(
                        f"Nobody acknowledged the reminders on this incident within {minutes} minutes: "
                        f"escalated to the {audience} contact"
                    ),
                    payload={
                        "audience": audience,
                        "waited_minutes": minutes,
                        "framework": latest.framework,
                        "milestone": latest.milestone,
                        "kind": latest.kind,
                        "channels": [n.name for n in audiences[audience]],
                    },
                    incident_id=incident_id,
                )
            db.commit()
            escalated += [(latest, audience) for audience in untold]
    return escalated


def _short_subject(reminder: DeadlineReminder) -> str:
    """The subject without the name of the app, to quote in another message."""
    return (reminder.subject or "").removeprefix("Corvin: ")


def message_for(delivery: NotificationDelivery) -> tuple[str, str]:
    """(subject, text) for one delivery: the reminder itself for the team,
    marked as escalated for the deputy and management."""
    reminder = delivery.reminder
    if delivery.audience == TEAM:
        return reminder.subject or "", reminder.body or ""
    role = "deputy" if delivery.audience == DEPUTY else "management"
    subject = f"Corvin: not acknowledged: {_short_subject(reminder)}"
    text = (
        f"Nobody has acknowledged this reminder in Corvin, so it now goes to you as the {role} contact. "
        "Whoever takes it on acknowledges it on the incident page.\n"
        f"{reminder.body}"
    )
    return subject, text


def _backoff(attempts: int) -> timedelta:
    return min(timedelta(minutes=2 ** max(attempts - 1, 0)), MAX_BACKOFF)


def _to_send(now: datetime) -> ColumnElement[bool]:
    """Deliveries whose time to be tried has come, or whose worker died. A
    time further ahead than Corvin ever sets was written while the clock
    was ahead, so it has come too."""
    status, next_try = NotificationDelivery.status, NotificationDelivery.next_attempt_at
    claimed_until = NotificationDelivery.claimed_until
    return or_(
        and_(status == DeliveryStatus.PENDING.value, or_(next_try <= now, next_try > now + 2 * MAX_BACKOFF)),
        and_(
            status == DeliveryStatus.SENDING.value,
            or_(claimed_until <= now, claimed_until > now + 2 * CLAIM_FOR),
        ),
    )


def _send(notifier: Notifier, subject: str, text: str) -> str | None:
    """Send one message; the error if it failed. Whatever went wrong is this
    message's problem: the others must still go out in this pass."""
    try:
        notifier.send(subject, text)
    except NotificationFailed as exc:
        return str(exc)
    except Exception as exc:
        logger.exception("Sending by %s failed unexpectedly", notifier.name)
        return f"{notifier.name} failed ({type(exc).__name__})"
    return None


def _claim(db: Session, delivery: NotificationDelivery, now: datetime) -> bool:
    """Take a delivery for sending; False if another worker has it or it is
    not due. One conditional update, so two workers cannot both win."""
    result = db.execute(
        update(NotificationDelivery)
        .where(
            NotificationDelivery.id == delivery.id,
            _to_send(now),
        )
        .values(
            status=DeliveryStatus.SENDING.value,
            claimed_until=now + CLAIM_FOR,
            attempts=NotificationDelivery.attempts + 1,
        )
        .execution_options(synchronize_session=False)
    )
    db.commit()
    if rows_changed(result) != 1:
        return False
    db.refresh(delivery)
    return True


def _payload(delivery: NotificationDelivery) -> dict:
    reminder = delivery.reminder
    return {
        "framework": reminder.framework,
        "milestone": reminder.milestone,
        "kind": reminder.kind,
        "due_at": reminder.due_at.isoformat(),
        "audience": delivery.audience,
        "channels": [delivery.channel],
        "attempts": delivery.attempts,
    }


def _alert_dead_letter(delivery: NotificationDelivery, audiences: Audiences, settings: Settings) -> list[str]:
    """Tell every other channel and contact that a delivery failed for good.
    One try each: if all of them fail too, the dashboard and the heartbeat,
    which then stops (`nobody_reached`), are what is left."""
    reminder = delivery.reminder
    link = f"{settings.app_base_url.rstrip('/')}/incidents/{reminder.incident_id}"
    subject = "Corvin: a reminder could not be delivered"
    text = (
        f"Corvin tried {delivery.attempts} times to send a reminder to the {delivery.audience} contact by "
        f"{delivery.channel} and gave up. Last error: {delivery.last_error}.\n"
        f"The reminder was: {_short_subject(reminder)}\n"
        f"Check the {delivery.channel} settings. Open the incident: {link}"
    )
    alerted = []
    for audience in (TEAM, DEPUTY, MANAGEMENT):
        for notifier in audiences.get(audience) or []:
            if (audience, notifier.name) == (delivery.audience, delivery.channel):
                continue
            error = _send(notifier, subject, text)
            if error is None:
                alerted.append(f"{audience} {notifier.name}")
            else:
                logger.error(
                    "Telling the %s contact by %s about a dead letter failed: %s",
                    audience,
                    notifier.name,
                    error,
                )
    return alerted


def _failed(
    db: Session,
    delivery: NotificationDelivery,
    error: str,
    *,
    now: datetime,
    audiences: Audiences,
    settings: Settings,
    permanent: bool = False,
) -> None:
    delivery.last_error = error[:500]
    delivery.claimed_until = None
    reminder = delivery.reminder
    if permanent or delivery.attempts >= settings.reminder_max_attempts:
        delivery.status = DeliveryStatus.DEAD.value
        alerted = _alert_dead_letter(delivery, audiences, settings)
        logger.error(
            "Reminder for incident %s to the %s contact by %s failed for good after %d tries: %s",
            reminder.incident_id,
            delivery.audience,
            delivery.channel,
            delivery.attempts,
            error,
        )
        append_event(
            db,
            event_type="reminder.delivery_failed",
            summary=(
                f"Reminder could not be delivered to the {delivery.audience} contact by {delivery.channel} "
                f"after {delivery.attempts} tries ({error}): {_short_subject(reminder)}"
            ),
            payload={**_payload(delivery), "error": delivery.last_error, "alerted": alerted},
            incident_id=reminder.incident_id,
        )
    else:
        delivery.status = DeliveryStatus.PENDING.value
        delivery.next_attempt_at = now + _backoff(delivery.attempts)
        logger.warning(
            "Reminder for incident %s to the %s contact by %s failed (try %d of %d), retrying at %s: %s",
            reminder.incident_id,
            delivery.audience,
            delivery.channel,
            delivery.attempts,
            settings.reminder_max_attempts,
            delivery.next_attempt_at.isoformat(),
            error,
        )
    db.commit()


def deliver_pending(
    db: Session, audiences: Audiences, *, now: datetime, settings: Settings, failures: Failures | None = None
) -> list[NotificationDelivery]:
    """Send every delivery that is due, each channel on its own; returns
    the ones sent. A channel that fails GIVE_UP_AFTER times in a row is left
    until the next pass: each try can take its whole timeout, and the other
    channels' messages are waiting behind it."""
    due = list(
        db.execute(
            select(NotificationDelivery)
            .where(_to_send(now))
            .order_by(NotificationDelivery.next_attempt_at, NotificationDelivery.created_at)
        ).scalars()
    )
    sent = []
    failures = {} if failures is None else failures
    failures_in_a_row: Counter[tuple[str, str]] = Counter()
    for delivery in due:
        with _on_its_own(failures, delivery.reminder.incident_id, undo=db):
            channel = (delivery.audience, delivery.channel)
            if failures_in_a_row[channel] >= GIVE_UP_AFTER or not _claim(db, delivery, now):
                continue
            notifier = next(
                (n for n in audiences.get(delivery.audience) or [] if n.name == delivery.channel), None
            )
            if notifier is None:
                _failed(
                    db,
                    delivery,
                    f"the {delivery.audience} contact's {delivery.channel} channel is no longer configured",
                    now=now,
                    audiences=audiences,
                    settings=settings,
                    permanent=True,
                )
                continue
            subject, text = message_for(delivery)
            error = _send(notifier, subject, text)
            if error is not None:
                failures_in_a_row[channel] += 1
                _failed(db, delivery, error, now=now, audiences=audiences, settings=settings)
                continue
            failures_in_a_row[channel] = 0
            delivery.status = DeliveryStatus.SENT.value
            delivery.sent_at = now
            delivery.claimed_until = None
            delivery.last_error = ""
            to = "" if delivery.audience == TEAM else f" to the {delivery.audience} contact"
            append_event(
                db,
                event_type="reminder.sent",
                summary=f"Reminder sent{to} by {delivery.channel}: {subject.removeprefix('Corvin: ')}",
                payload=_payload(delivery),
                incident_id=delivery.reminder.incident_id,
            )
            db.commit()
            sent.append(delivery)
    return sent


def run_pass(
    db: Session, audiences: Audiences, *, now: datetime, settings: Settings, failures: Failures | None = None
) -> list[NotificationDelivery]:
    """One pass: raise what is due, escalate, deliver. Returns the deliveries
    sent. An incident it could not handle is left out and put in `failures`,
    or raised at the end when the caller does not ask for them."""
    if not audiences.get(TEAM):
        return []
    found: Failures = {} if failures is None else failures
    plan_reminders(db, audiences, now=now, settings=settings, failures=found)
    escalate(db, audiences, now=now, settings=settings, failures=found)
    sent = deliver_pending(db, audiences, now=now, settings=settings, failures=found)
    if failures is None:
        _raise_first(found)
    return sent


def _raise_first(failures: Failures) -> None:
    for exc in failures.values():
        raise exc


def remind_rule_checks(
    db: Session, notifiers: Sequence[Notifier], *, now: datetime, settings: Settings
) -> None:
    """Tell the team, at most once a month, that nobody has compared Corvin's
    rules with the law for three months (rules_service). Tried again on the
    next pass if no channel took it."""
    due = rules_service.due_checks(db, db.get(CustomerConfig, SINGLETON_ID), now=now)
    reminded_at = rules_service.last_reminded(db)
    if not due or (reminded_at and add_calendar_month(reminded_at) > now):
        return
    names = " and ".join(law.name for law in due)
    subject = f"Corvin: check the {names} rules against the law"
    text = (
        f"Someone in compliance should compare Corvin's {names} rules with the law in force. Nobody has "
        "done that in the last three months, or the rules have changed since.\n"
        f"What to compare, and where to say it is done: {settings.app_base_url.rstrip('/')}/rules"
    )
    told = [notifier.name for notifier in notifiers if _send(notifier, subject, text) is None]
    if told:
        rules_service.record_reminder(db, due, told, now=now)


def send_due_reminders(
    db: Session,
    notifiers: Sequence[Notifier],
    *,
    now: datetime,
    settings: Settings,
    deputy: Sequence[Notifier] = (),
    management: Sequence[Notifier] = (),
) -> list[NotificationDelivery]:
    """run_pass with the team's channels and, optionally, the contacts'."""
    return run_pass(db, {TEAM: notifiers, DEPUTY: deputy, MANAGEMENT: management}, now=now, settings=settings)


# --- acknowledgement and the screens ---------------------------------------------


def reminders_for(db: Session, incident: Incident) -> list[DeadlineReminder]:
    """An incident's reminders, newest first."""
    return list(
        db.execute(
            select(DeadlineReminder)
            .where(DeadlineReminder.incident_id == incident.id)
            .options(
                selectinload(DeadlineReminder.deliveries), selectinload(DeadlineReminder.acknowledged_by)
            )
            .order_by(DeadlineReminder.created_at.desc())
        ).scalars()
    )


def acknowledge(db: Session, incident: Incident, *, actor: User, now: datetime | None = None) -> int:
    """Someone has seen the incident's open reminders and is on it: stop
    their escalation and the deliveries still waiting. Returns how many."""
    permissions.require(actor, Action.ACKNOWLEDGE_REMINDERS)
    now = now or datetime.now(UTC)
    rows = [r for r in reminders_for(db, incident) if r.is_open]
    if not rows:
        return 0
    for row in rows:
        row.acknowledged_at = now
        row.acknowledged_by_id = actor.id
        _cancel_pending(row)
    count = len(rows)
    append_event(
        db,
        event_type="reminder.acknowledged",
        summary=f"{actor.display_label()} acknowledged {count} reminder{'s' if count != 1 else ''}",
        payload={"count": count, "kinds": sorted({r.kind for r in rows})},
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return count


def describe_stages(stages: Sequence[ReminderStage]) -> str:
    """REMINDER_STAGES in words, e.g. "halfway through the time limit,
    2 hours before and when it passes"."""

    def words(stage: ReminderStage) -> str:
        if stage.token == "half":
            return "halfway through the time limit"
        if stage.token == "overdue":
            return "when it passes"
        amount, unit = int(stage.token[:-1]), "hour" if stage.token.endswith("h") else "minute"
        return f"{amount} {unit}{'s' if amount != 1 else ''} before"

    parts = [words(s) for s in stages]
    return parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])} and {parts[-1]}"


def escalation_steps(settings: Settings) -> list[tuple[str, int, list[str]]]:
    """(contact, minutes after the reminder, channels) for each configured
    escalation step, for the screens."""
    try:
        audiences = build_audiences(settings)
    except ValueError:
        return []
    steps = [audience for audience in ESCALATION if audiences[audience]]
    after = settings.reminder_escalate_after_minutes
    return [(a, after * (i + 1), [n.name for n in audiences[a]]) for i, a in enumerate(steps)]


@dataclass
class ReminderHealth:
    """What the dashboard warns about (brief item H3)."""

    configured: bool
    last_completed_at: datetime | None = None
    stale: bool = False
    failed: list[NotificationDelivery] = field(default_factory=list)
    unacknowledged: list[Incident] = field(default_factory=list)


def stale_after(settings: Settings) -> timedelta:
    """How long without a completed run before the dashboard warns."""
    if settings.reminder_interval_seconds > 0:
        return max(timedelta(seconds=3 * settings.reminder_interval_seconds), timedelta(minutes=10))
    return timedelta(minutes=30)  # run by cron, e.g. every 5 minutes


def health(db: Session, settings: Settings, *, now: datetime | None = None) -> ReminderHealth:
    now = now or datetime.now(UTC)
    try:
        configured = bool(build_audiences(settings)[TEAM])
    except ValueError:
        configured = True  # startup refuses this; say it is broken rather than off
    if not configured:
        return ReminderHealth(configured=False)
    last = lease_service.last_completed(db, lease_service.REMINDERS)
    open_rows = _open_reminders(db)
    failed, seen = [], set()
    for row in open_rows:
        for delivery in row.deliveries:
            where = (row.incident_id, delivery.audience, delivery.channel)
            if delivery.status == DeliveryStatus.DEAD.value and where not in seen:
                seen.add(where)
                failed.append(delivery)
    incidents = {r.incident_id: r.incident for r in open_rows}
    return ReminderHealth(
        configured=True,
        last_completed_at=last,
        # Either way: a last run in the future was recorded by a wrong clock.
        stale=last is None or abs(now - last) > stale_after(settings),
        failed=failed,
        unacknowledged=sorted(incidents.values(), key=lambda i: i.created_at),
    )


# --- running it ----------------------------------------------------------------------


def nobody_reached(db: Session) -> list[str]:
    """Incidents with an open reminder that was tried and has reached nobody,
    on any channel or contact. While there is one, the heartbeat stays
    silent, so that the outside monitor raises the alarm Corvin cannot."""
    return sorted(
        {
            row.incident_id
            for row in _open_reminders(db)
            if any(d.attempts for d in row.deliveries)
            and not any(d.status == DeliveryStatus.SENT.value for d in row.deliveries)
        }
    )


def check_settings(settings: Settings) -> dict[str, list[Notifier]]:
    """The audiences, or ValueError for a reminder setting that cannot work.
    Called at startup so a broken setting stops it."""
    audiences = build_audiences(settings)
    check_heartbeat_url(settings.reminder_heartbeat_url)
    if audiences[TEAM] and not any(audiences[a] for a in ESCALATION):
        logger.warning(
            "No deputy or management contact is set (REMINDER_DEPUTY_*, REMINDER_MANAGEMENT_*): "
            "reminders nobody acknowledges are not escalated"
        )
    return audiences


def run_once(now: datetime | None = None) -> int:
    """One reminder pass with the configured channels; the entry point for
    the in-app loop, the worker and `python -m scripts.send_reminders`.
    Returns how many deliveries were sent."""
    settings = get_settings()
    audiences = build_audiences(settings)
    if not audiences[TEAM]:
        return 0
    db = get_session_factory()()
    try:
        if not lease_service.acquire(db, lease_service.REMINDERS, LEASE_FOR):
            logger.info("Another process is running the reminders; skipped this pass")
            return 0
        completed = False
        failures: Failures = {}
        try:
            now = now or datetime.now(UTC)
            sent = run_pass(db, audiences, now=now, settings=settings, failures=failures)
            remind_rule_checks(db, audiences[TEAM], now=now, settings=settings)
            unreached = nobody_reached(db)
            completed = not failures
        finally:
            db.rollback()
            lease_service.release(db, lease_service.REMINDERS, completed=completed)
    finally:
        db.close()
    if sent:
        logger.info("Sent %d reminder message(s)", len(sent))
    _raise_first(failures)  # after the others' reminders; no heartbeat is sent
    if unreached:
        logger.error(
            "No channel delivers: reminders on %d incident(s) have reached nobody, so no heartbeat is sent",
            len(unreached),
        )
    elif settings.reminder_heartbeat_url:
        try:
            ping_heartbeat(settings.reminder_heartbeat_url)
        except NotificationFailed as exc:
            logger.warning("Reminder heartbeat failed: %s", exc)
    return len(sent)
