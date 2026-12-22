"""GDPR (Regulation 2016/679, Articles 33-34) notification clocks.

The Article 33 supervisory-authority deadline runs from awareness. Article
34's data-subject notification has no fixed statutory deadline ("without
undue delay"), so it is surfaced as a required action rather than a hard
due date; gating it on a fake deadline would misrepresent the law.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from .models import Deadline, GdprClock
from .start_dates import in_force, legal_day
from .utils import add_hours, ensure_utc


@dataclass(frozen=True)
class GdprLimits:
    """The time limit of one version of the law."""

    version: int
    applies_from: date
    hours: int  # from awareness
    law: str = "GDPR Article 33(1)"

    @property
    def in_words(self) -> str:
        return f"{self.hours} hours from awareness"


# A change in the law is a new entry with its own start date.
LIMITS = (GdprLimits(version=1, applies_from=date(2018, 5, 25), hours=72),)  # Article 99(2)
METHOD = "GDPR Articles 33(1) and 34(1)"


def limits_for(awareness_at: datetime, member_state: str | None) -> GdprLimits:
    return in_force(LIMITS, legal_day(awareness_at, member_state))


def compute_gdpr_clock(
    awareness_at: datetime,
    high_risk_to_individuals: bool = False,
    *,
    member_state: str | None = None,
) -> GdprClock:
    awareness_at = ensure_utc(awareness_at)
    hours = limits_for(awareness_at, member_state).hours
    deadlines = [
        Deadline(
            label="Supervisory authority notification",
            due_at=add_hours(awareness_at, hours),
            basis=f"{hours} hours from awareness (Article 33)",
            starts_at=awareness_at,
        )
    ]
    return GdprClock(
        framework="gdpr",
        deadlines=deadlines,
        method=METHOD,
        data_subject_notification_required=high_risk_to_individuals,
    )
