"""Deadline reminders: tell people when a statutory deadline is close or has
passed, instead of relying on someone opening the dashboard.

Each run finds every outstanding milestone on an open incident (the same
milestones the dashboard counts: confirmed, reportable, not yet met by a
submitted notification) that is due within the lead time ("due_soon") or
already past ("overdue"), and sends one reminder per milestone, kind and due
date. A reminder is recorded only after at least one channel delivered it,
so a failed delivery is retried on the next run; a crash between sending
and recording can repeat a reminder but never lose one.

Before sign-off no clock runs, so three more kinds escalate towards the
earliest provisional 24-hour deadline (brief item C8: DORA's initial
notification or NIS2's early warning, from clock_service.provisional_deadlines)
without claiming a legal deadline. While an open incident's classification
is not confirmed, one reminder goes out 12 hours before that deadline (12
hours after awareness for DORA), one REMINDER_SIGNOFF_LEAD_MINUTES (default
4 hours, so 20 hours after awareness) before it and one when it passes, all
worded "classification not confirmed" and "provisional". Only the latest
step reached is sent, so a late first run does not send all three. They are
skipped when the settings say neither DORA nor NIS2 applies. An open
incident with no awareness time is reminded about once.

While a confirmed decision is under review after a material change to the
facts (brief item C3), one alert goes out at once, naming the person who
confirmed the decision, and another when the review's own clock passes.
The decision's deadline reminders keep running meanwhile.

When a decision waits for a second person's check (brief item C6), one
alert goes out at once, naming who decided and the regimes; when one person
settles a check alone on the emergency path, another alert says so. Neither
carries the reason, which can describe the breach.

Messages carry the framework, the milestone, the due time and a link. The
incident title is left out unless REMINDER_INCLUDE_TITLE is set: chat and
mail providers may be outside the EU, and a title can describe the breach.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session, selectinload

from ..audit.service import append_event
from ..clocks.utils import to_local
from ..config import Settings, get_settings
from ..database import get_session_factory
from ..models import Approval, ApprovalStatus, CustomerConfig, DeadlineReminder, Incident, IncidentStatus
from ..models.customer_config import SINGLETON_ID
from ..notifications import NotificationFailed, Notifier, build_notifiers
from . import (
    approval_service,
    clock_service,
    dashboard_service,
    incident_service,
    profile_service,
    review_service,
)
from .clock_service import OpenDeadline, ProvisionalDeadline
from .dashboard_service import relative_due

logger = logging.getLogger("corvin.reminders")

# Statutory deadlines (confirmed classification).
DUE_SOON = "due_soon"
OVERDUE = "overdue"
# Before sign-off: not legal deadlines, so they never say "due" or "overdue".
SIGNOFF_HALFWAY = "signoff_halfway"
SIGNOFF_DUE_SOON = "signoff_due_soon"
SIGNOFF_PASSED = "signoff_passed"
NO_AWARENESS = "no_awareness"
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
REVIEW = "review"
REVIEW_MILESTONE = "Classification review"
# A decision waiting for a second person (brief item C6); the milestone is the check's id.
CHECK_REQUESTED = "check_requested"
CHECK_SETTLED_ALONE = "check_settled_alone"
CHECK = "check"


@dataclass(frozen=True)
class DueReminder:
    incident: Incident
    kind: str
    framework: str
    milestone: str
    due_at: datetime
    open_deadline: OpenDeadline | None = None  # set for statutory deadline reminders only
    provisional: ProvisionalDeadline | None = None  # set for sign-off reminders only

    @property
    def key(self) -> tuple[str, str, str, str, datetime]:
        return (self.incident.id, self.framework, self.milestone, self.kind, self.due_at)


def _deadline_reminders(incident: Incident, now: datetime, lead: timedelta) -> list[DueReminder]:
    clocks = clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident))
    due = []
    for open_deadline in clock_service.outstanding_deadlines(incident, clocks):
        due_at = open_deadline.deadline.due_at
        if due_at <= now:
            kind = OVERDUE
        elif due_at - now <= lead:
            kind = DUE_SOON
        else:
            continue
        due.append(
            DueReminder(
                incident, kind, open_deadline.framework, open_deadline.deadline.label, due_at, open_deadline
            )
        )
    return due


def _signoff_reminder(
    incident: Incident, now: datetime, lead: timedelta, profile: dict
) -> DueReminder | None:
    first = clock_service.first_report_due(clock_service.provisional_deadlines(incident, profile))
    if first is None:
        return None
    mark = first.deadline.due_at
    if now >= mark:
        kind = SIGNOFF_PASSED
    elif mark - now <= lead:
        kind = SIGNOFF_DUE_SOON
    elif mark - now <= SIGNOFF_HALFWAY_LEAD:
        kind = SIGNOFF_HALFWAY
    else:
        return None
    return DueReminder(incident, kind, SIGNOFF, SIGNOFF_MILESTONE, mark, provisional=first)


def _review_reminders(incident: Incident, now: datetime) -> list[DueReminder]:
    """The alert when a review opens (due at once, whatever the time) and
    the one when its clock passes."""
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


def find_due_reminders(
    db: Session, now: datetime, lead: timedelta, signoff_lead: timedelta = timedelta(hours=4)
) -> list[DueReminder]:
    """Reminders that are due and not yet sent, most urgent first."""
    incidents = (
        db.execute(
            select(Incident)
            # Closed with an exception: the deadlines were still open when it
            # was closed, so they keep their reminders (brief item C4).
            .where(
                or_(
                    Incident.status != IncidentStatus.CLOSED,
                    Incident.closure_exception.is_not(None),
                    # A check settled alone still waits for its review.
                    Incident.approvals.any(Approval.status == ApprovalStatus.PENDING.value),
                )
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
    sent = {
        (r.incident_id, r.framework, r.milestone, r.kind, r.due_at)
        for r in db.execute(
            select(DeadlineReminder).where(DeadlineReminder.incident_id.in_([i.id for i in incidents]))
        ).scalars()
    }
    # No classification is confirmed, so no profile is frozen yet: today's settings.
    settings_profile = profile_service.from_config(db.get(CustomerConfig, SINGLETON_ID))

    due: list[DueReminder] = []
    for incident in incidents:
        if incident.status is IncidentStatus.CLOSED:
            candidates = _deadline_reminders(incident, now, lead) if incident.closure_exception else []
        elif incident.awareness_at is None:
            candidates = [
                DueReminder(incident, NO_AWARENESS, INCIDENT, AWARENESS_MILESTONE, incident.created_at)
            ]
        elif incident.classification_confirmed_at is None:
            reminder = _signoff_reminder(incident, now, signoff_lead, settings_profile)
            candidates = [reminder] if reminder else []
        else:
            candidates = _deadline_reminders(incident, now, lead)
        if incident.review_opened_at is not None and incident.status is not IncidentStatus.CLOSED:
            candidates = candidates + _review_reminders(incident, now)
        candidates = candidates + _check_reminders(incident)
        due.extend(r for r in candidates if r.key not in sent)
    return sorted(due, key=lambda r: r.due_at)


def _compose_signoff(reminder: DueReminder, *, now: datetime, name: str, local: str) -> tuple[str, str]:
    first = reminder.provisional
    what = f"{first.framework.upper()} {first.deadline.label.lower()}"
    if reminder.kind == SIGNOFF_PASSED:
        when = dashboard_service.provisional_due(reminder.due_at, now)
        status = f"passed at {local}"
    else:
        when = relative_due(reminder.due_at, now)
        status = f"is at {local} ({when})"
    opening = (
        f"Classification not confirmed for incident {name}. "
        f"Its earliest provisional deadline, {what}, {status}."
    )
    subject = f"Corvin: classification not confirmed, provisional deadline {when}"
    lines = [
        opening,
        "This is a provisional deadline, not a confirmed legal deadline: it is the earliest the deadline can "
        "fall if the incident is reportable. No deadline clock runs until a person confirms the "
        "classification.",
    ]
    return subject, "\n".join(lines)


def _compose_review(reminder: DueReminder, *, now: datetime, name: str, tz_name: str) -> tuple[str, str]:
    incident = reminder.incident
    owner = review_service.owner(incident, incident_service.latest_confirmed_run(incident))
    # Which regimes, not what changed: like the title, the details can
    # describe the breach, and the provider may be outside the EU.
    regimes = " and ".join(review_service.frameworks_in(incident.review_reasons or [])) or "its regimes"
    governs = "The confirmed decision still governs the deadlines until someone re-confirms or replaces it."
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
    regimes = " and ".join(f.upper() for f in check.payload.get("frameworks", [])) or "a regime"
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
            f"Until then, {regimes} keeps its provisional deadlines. The person who decided and the "
            "incident's creator cannot check it.",
        ]
    return subject, "\n".join(lines)


def compose(reminder: DueReminder, *, now: datetime, settings: Settings, tz_name: str) -> tuple[str, str]:
    """(subject, text) for one reminder."""
    incident = reminder.incident
    name = f'"{incident.title}"' if settings.reminder_include_title else f"#{incident.id[:8]}"
    link = f"Open it: {settings.app_base_url.rstrip('/')}/incidents/{incident.id}"
    local_due = to_local(reminder.due_at, tz_name).strftime("%Y-%m-%d %H:%M %Z")

    if reminder.kind == NO_AWARENESS:
        subject = f"Corvin: incident {name} has no awareness time"
        text = (
            f"Incident {name} is open but has no awareness time, so no deadline clocks can run. "
            "Set the awareness time on the incident page."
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
    what = f"{d.framework.upper()} {d.deadline.label.lower()}"
    when = relative_due(d.deadline.due_at, now)
    subject = f"Corvin: {what} {when}" if reminder.kind == OVERDUE else f"Corvin: {what} due {when}"
    if reminder.kind == OVERDUE:
        status = f"{when} (it was due {local_due})."
    else:
        status = f"due {when}, at {local_due}."
    lines = [f"{what[:1].upper()}{what[1:]} for incident {name} is {status}"]
    check = clock_service.unchecked_milestones(incident).get((d.framework, d.deadline.label))
    if check is not None:
        who = check.requested_by.full_name if check.requested_by else "someone"
        lines.append(
            f"It was recorded as submitted by {who}, but a second person has not checked that it reached "
            "the authority yet, so it stays open."
        )
    if d.deadline.provisional:
        lines.append("This deadline is provisional: it is projected from an earlier one not yet submitted.")
    if incident.closure_exception:
        reason = incident_service.CLOSURE_EXCEPTIONS.get(
            incident.closure_exception, incident.closure_exception
        )
        lines.append(f"The incident was closed with an exception ({reason}); its deadlines still apply.")
    lines.append(link)
    return subject, "\n".join(lines)


def send_due_reminders(
    db: Session, notifiers: list[Notifier], *, now: datetime, settings: Settings
) -> list[DueReminder]:
    """Deliver every due reminder; returns the ones delivered on at least one channel."""
    if not notifiers:
        return []
    config = db.get(CustomerConfig, SINGLETON_ID)
    tz_name = config.default_timezone if config else settings.default_timezone
    lead = timedelta(minutes=settings.reminder_lead_minutes)
    signoff_lead = timedelta(minutes=settings.reminder_signoff_lead_minutes)

    delivered_reminders = []
    for reminder in find_due_reminders(db, now, lead, signoff_lead):
        subject, text = compose(reminder, now=now, settings=settings, tz_name=tz_name)
        delivered = []
        for notifier in notifiers:
            try:
                notifier.send(subject, text)
                delivered.append(notifier.name)
            except NotificationFailed as exc:
                logger.error(
                    "Reminder for incident %s via %s failed: %s", reminder.incident.id, notifier.name, exc
                )
        if not delivered:
            continue  # not recorded, so the next run tries again

        db.add(
            DeadlineReminder(
                incident_id=reminder.incident.id,
                framework=reminder.framework,
                milestone=reminder.milestone,
                kind=reminder.kind,
                due_at=reminder.due_at,
                channels=delivered,
            )
        )
        append_event(
            db,
            event_type="reminder.sent",
            summary=f"Reminder sent by {' and '.join(delivered)}: {subject.removeprefix('Corvin: ')}",
            payload={
                "framework": reminder.framework,
                "milestone": reminder.milestone,
                "stage": reminder.open_deadline.stage if reminder.open_deadline else None,
                "kind": reminder.kind,
                "due_at": reminder.due_at.isoformat(),
                "channels": delivered,
            },
            incident_id=reminder.incident.id,
        )
        db.commit()
        delivered_reminders.append(reminder)
    return delivered_reminders


def run_once(now: datetime | None = None) -> int:
    """One reminder pass with the configured channels; the entry point for
    the in-app loop and for `python -m scripts.send_reminders`."""
    settings = get_settings()
    notifiers = build_notifiers(settings)
    if not notifiers:
        return 0
    db = get_session_factory()()
    try:
        sent = send_due_reminders(db, notifiers, now=now or datetime.now(UTC), settings=settings)
    finally:
        db.close()
    if sent:
        logger.info("Sent %d deadline reminder(s)", len(sent))
    return len(sent)
