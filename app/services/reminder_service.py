"""Deadline reminders: tell people when a statutory deadline is close or has
passed, instead of relying on someone opening the dashboard.

Each run finds every outstanding milestone on an open incident (the same
milestones the dashboard counts: confirmed, reportable, not yet met by a
submitted notification) that is due within the lead time ("due_soon") or
already past ("overdue"), and sends one reminder per milestone, kind and due
date. A reminder is recorded only after at least one channel delivered it,
so a failed delivery is retried on the next run; a crash between sending
and recording can repeat a reminder but never lose one.

Messages carry the framework, the milestone, the due time and a link. The
incident title is left out unless REMINDER_INCLUDE_TITLE is set: chat and
mail providers may be outside the EU, and a title can describe the breach.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from ..audit.service import append_event
from ..clocks.utils import to_local
from ..config import Settings, get_settings
from ..database import get_session_factory
from ..models import CustomerConfig, DeadlineReminder, Incident, IncidentStatus
from ..models.customer_config import SINGLETON_ID
from ..notifications import NotificationFailed, Notifier, build_notifiers
from . import clock_service, incident_service
from .clock_service import OpenDeadline
from .dashboard_service import relative_due

logger = logging.getLogger("corvin.reminders")

DUE_SOON = "due_soon"
OVERDUE = "overdue"


@dataclass(frozen=True)
class DueReminder:
    incident: Incident
    open_deadline: OpenDeadline
    kind: str

    @property
    def key(self) -> tuple[str, str, str, str, datetime]:
        d = self.open_deadline
        return (self.incident.id, d.framework, d.deadline.label, self.kind, d.deadline.due_at)


def find_due_reminders(db: Session, now: datetime, lead: timedelta) -> list[DueReminder]:
    """Reminders that are due and not yet sent, most urgent first."""
    incidents = (
        db.execute(
            select(Incident)
            .where(Incident.status != IncidentStatus.CLOSED, Incident.awareness_at.is_not(None))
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

    due: list[DueReminder] = []
    for incident in incidents:
        clocks = clock_service.compute_incident_clocks(
            incident, incident_service.latest_confirmed_run(incident)
        )
        for open_deadline in clock_service.outstanding_deadlines(incident, clocks):
            due_at = open_deadline.deadline.due_at
            if due_at <= now:
                kind = OVERDUE
            elif due_at - now <= lead:
                kind = DUE_SOON
            else:
                continue
            reminder = DueReminder(incident, open_deadline, kind)
            if reminder.key not in sent:
                due.append(reminder)
    return sorted(due, key=lambda r: r.open_deadline.deadline.due_at)


def compose(reminder: DueReminder, *, now: datetime, settings: Settings, tz_name: str) -> tuple[str, str]:
    """(subject, text) for one reminder."""
    d = reminder.open_deadline
    what = f"{d.framework.upper()} {d.deadline.label.lower()}"
    when = relative_due(d.deadline.due_at, now)
    subject = f"Corvin: {what} {when}" if reminder.kind == OVERDUE else f"Corvin: {what} due {when}"

    incident = reminder.incident
    name = f'"{incident.title}"' if settings.reminder_include_title else f"#{incident.id[:8]}"
    local_due = to_local(d.deadline.due_at, tz_name).strftime("%Y-%m-%d %H:%M %Z")
    if reminder.kind == OVERDUE:
        status = f"{when} (it was due {local_due})."
    else:
        status = f"due {when}, at {local_due}."
    lines = [f"{what.capitalize()} for incident {name} is {status}"]
    if d.deadline.provisional:
        lines.append("This deadline is provisional: it is projected from an earlier one not yet submitted.")
    lines.append(f"Open it: {settings.app_base_url.rstrip('/')}/incidents/{incident.id}")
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

    delivered_reminders = []
    for reminder in find_due_reminders(db, now, lead):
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

        d = reminder.open_deadline
        db.add(
            DeadlineReminder(
                incident_id=reminder.incident.id,
                framework=d.framework,
                milestone=d.deadline.label,
                kind=reminder.kind,
                due_at=d.deadline.due_at,
                channels=delivered,
            )
        )
        append_event(
            db,
            event_type="reminder.sent",
            summary=f"Reminder sent by {' and '.join(delivered)}: {subject.removeprefix('Corvin: ')}",
            payload={
                "framework": d.framework,
                "milestone": d.deadline.label,
                "stage": d.stage,
                "kind": reminder.kind,
                "due_at": d.deadline.due_at.isoformat(),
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
