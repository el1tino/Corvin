"""NIS2 (Directive 2022/2555) notification clocks, Article 23(4).

- Early warning (point (a)): 24 hours from awareness.
- Incident notification (point (b)): 72 hours from awareness.
- Final report (point (d)): one month after the *submission* of the
  incident notification, not one month after awareness. Until that
  submission is recorded, the final report is projected from the incident
  notification's own deadline and marked provisional.

Intermediate reports on request (point (c)) and progress reports for
ongoing incidents (point (e)) are not tracked.
"""

from __future__ import annotations

from datetime import datetime

from .models import Deadline, Nis2Clock
from .utils import add_calendar_month, add_hours, ensure_utc


def compute_nis2_clock(
    awareness_at: datetime, incident_notification_sent_at: datetime | None = None
) -> Nis2Clock:
    awareness_at = ensure_utc(awareness_at)
    notification_due = add_hours(awareness_at, 72)

    if incident_notification_sent_at is not None:
        final = Deadline(
            label="Final report",
            due_at=add_calendar_month(ensure_utc(incident_notification_sent_at)),
            basis="one month from the incident notification actually submitted (NIS2 Article 23(4)(d))",
        )
    else:
        final = Deadline(
            label="Final report",
            due_at=add_calendar_month(notification_due),
            basis=(
                "one month from the incident notification's due date "
                "(provisional, not yet submitted; NIS2 Article 23(4)(d))"
            ),
            provisional=True,
        )

    deadlines = [
        Deadline(
            label="Early warning",
            due_at=add_hours(awareness_at, 24),
            basis="24 hours from awareness (NIS2 Article 23(4)(a))",
        ),
        Deadline(
            label="Incident notification",
            due_at=notification_due,
            basis="72 hours from awareness (NIS2 Article 23(4)(b))",
        ),
        final,
    ]
    return Nis2Clock(framework="nis2", deadlines=deadlines)
