"""Deadline reminders: tell people when a statutory deadline is close or has
passed, instead of relying on someone opening the dashboard.

Each run finds every outstanding milestone on an open incident (the same
milestones the dashboard counts: confirmed, reportable, not yet met by a
submitted notification) that is due within the lead time ("due_soon") or
already past ("overdue"), and sends one reminder per milestone, kind and due
date. A reminder is recorded only after at least one channel delivered it,
so a failed delivery is retried on the next run; a crash between sending
and recording can repeat a reminder but never lose one.

Before sign-off no clock runs, so two more kinds fill the gap without
claiming a legal deadline. While an open incident's classification is not
confirmed, one reminder goes out REMINDER_SIGNOFF_LEAD_MINUTES (default 4
hours) before the 24-hour mark after awareness and one when it passes, both
worded "classification not confirmed". They are skipped when the settings
say neither DORA nor NIS2 applies, as nothing then runs from that mark. An
open incident with no awareness time is reminded about once.

While a confirmed decision is under review after a material change to the
facts (brief item C3), one alert goes out at once, naming the person who
confirmed the decision, and another when the review's own clock passes.
The decision's deadline reminders keep running meanwhile.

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
from ..models import CustomerConfig, DeadlineReminder, Incident, IncidentStatus
from ..models.customer_config import SINGLETON_ID
from ..notifications import NotificationFailed, Notifier, build_notifiers
from . import applicability_service, clock_service, incident_service, review_service
from .clock_service import OpenDeadline
from .dashboard_service import relative_due

logger = logging.getLogger("corvin.reminders")

# Statutory deadlines (confirmed classification).
DUE_SOON = "due_soon"
OVERDUE = "overdue"
# Before sign-off: not legal deadlines, so they never say "due" or "overdue".
SIGNOFF_DUE_SOON = "signoff_due_soon"
SIGNOFF_PASSED = "signoff_passed"
NO_AWARENESS = "no_awareness"
# A confirmed decision under review (brief item C3).
REVIEW_OPENED = "review_opened"
REVIEW_OVERDUE = "review_overdue"

# Stored in DeadlineReminder.framework / .milestone for the reminders that
# are about an incident rather than a framework's deadline.
SIGNOFF = "signoff"
SIGNOFF_MILESTONE = "24 hours since awareness"
INCIDENT = "incident"
AWARENESS_MILESTONE = "Awareness time"
SIGNOFF_MARK = timedelta(hours=24)
REVIEW = "review"
REVIEW_MILESTONE = "Classification review"


@dataclass(frozen=True)
class DueReminder:
    incident: Incident
    kind: str
    framework: str
    milestone: str
    due_at: datetime
    open_deadline: OpenDeadline | None = None  # set for statutory deadline reminders only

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


def _signoff_reminder(incident: Incident, now: datetime, lead: timedelta) -> DueReminder | None:
    mark = incident.awareness_at + SIGNOFF_MARK
    if now >= mark:
        kind = SIGNOFF_PASSED
    elif mark - now <= lead:
        kind = SIGNOFF_DUE_SOON
    else:
        return None
    return DueReminder(incident, kind, SIGNOFF, SIGNOFF_MILESTONE, mark)


def _review_reminders(incident: Incident, now: datetime) -> list[DueReminder]:
    """The alert when a review opens (due at once, whatever the time) and
    the one when its clock passes."""
    due = [DueReminder(incident, REVIEW_OPENED, REVIEW, REVIEW_MILESTONE, incident.review_opened_at)]
    if now >= incident.review_due_at:
        due.append(DueReminder(incident, REVIEW_OVERDUE, REVIEW, REVIEW_MILESTONE, incident.review_due_at))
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
            .where(or_(Incident.status != IncidentStatus.CLOSED, Incident.closure_exception.is_not(None)))
            .options(selectinload(Incident.classification_runs), selectinload(Incident.drafts))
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
    applicability = applicability_service.for_config(db.get(CustomerConfig, SINGLETON_ID))
    signoff_matters = applicability.applies("dora") or applicability.applies("nis2")

    due: list[DueReminder] = []
    for incident in incidents:
        if incident.status is IncidentStatus.CLOSED:
            candidates = _deadline_reminders(incident, now, lead)
        elif incident.awareness_at is None:
            candidates = [
                DueReminder(incident, NO_AWARENESS, INCIDENT, AWARENESS_MILESTONE, incident.created_at)
            ]
        elif incident.classification_confirmed_at is None:
            reminder = _signoff_reminder(incident, now, signoff_lead) if signoff_matters else None
            candidates = [reminder] if reminder else []
        else:
            candidates = _deadline_reminders(incident, now, lead)
        if incident.review_opened_at is not None and incident.status is not IncidentStatus.CLOSED:
            candidates = candidates + _review_reminders(incident, now)
        due.extend(r for r in candidates if r.key not in sent)
    return sorted(due, key=lambda r: r.due_at)


def _compose_signoff(reminder: DueReminder, *, now: datetime, name: str, local: str) -> tuple[str, str]:
    if reminder.kind == SIGNOFF_PASSED:
        when = f"passed {relative_due(now, reminder.due_at).removeprefix('in ')} ago"
        first = (
            f"Classification not confirmed for incident {name}: 24 hours since awareness passed at {local}."
        )
    else:
        when = relative_due(reminder.due_at, now)
        first = (
            f"Classification not confirmed for incident {name}: "
            f"it will be 24 hours since awareness at {local} ({when})."
        )
    subject = f"Corvin: classification not confirmed, 24 hours since awareness {when}"
    lines = [
        first,
        "This is not a confirmed legal deadline. No deadline clock runs until a person confirms the "
        "classification. If the incident turns out to be reportable, DORA's initial notification and NIS2's "
        "early warning are normally expected within 24 hours of awareness.",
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
            f"New facts on incident {name} change its classification under {regimes}. "
            f"Owner of the decision: {owner}. Review due by {local_due}."
        )
    return subject, "\n".join([first, governs])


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
    if reminder.kind in (SIGNOFF_DUE_SOON, SIGNOFF_PASSED):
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
    lines = [f"{what.capitalize()} for incident {name} is {status}"]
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
