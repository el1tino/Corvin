"""Singapore's Personal Data Protection Act 2012, Part 6A: the time limit for
telling the Personal Data Protection Commission (PDPC) of a data breach.

- An organisation with reason to believe that a breach occurred assesses "in a
  reasonable and expeditious manner" whether it is notifiable (section
  26C(2)). The PDPC expects that generally within 30 calendar days (Advisory
  Guidelines on Key Concepts, paragraph 20.4). That is a guideline, so it is
  no deadline here.
- Once it is assessed as notifiable, the PDPC is told as soon as practicable
  and no later than 3 calendar days after the day of that assessment (section
  26D(1)). The first of the three is the day after: assessed on 1 January, due
  by 4 January (guidelines, footnote 78). Weekends and holidays count.

The people affected are told with the PDPC or after it. The act sets no day
for that (services/duty_service.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta

from .models import Deadline, FrameworkClock
from .start_dates import end_of_day, in_force, legal_day
from .utils import ensure_utc

NOTIFICATION = "Commission notification"
_COUNTRY = "SG"


@dataclass(frozen=True)
class PdpaLimits:
    """The time limits of one version of the act."""

    version: int
    applies_from: date
    days_after_decision: int
    guideline_days: int  # to decide in
    law: str

    @property
    def in_words(self) -> str:
        return (
            f"The PDPC is told by the end of the {self.days_after_decision}rd calendar day after the day the "
            f"breach was found notifiable. Deciding that should generally take {self.guideline_days} days at "
            "most, which is a guideline of the PDPC (paragraph 20.4)"
        )


# A change in the law is a new entry with its own start date.
LIMITS = (
    PdpaLimits(
        version=1,
        applies_from=date(2021, 2, 1),
        days_after_decision=3,
        guideline_days=30,
        law="PDPA section 26D(1)",
    ),
)


def limits_for(moment: datetime) -> PdpaLimits:
    return in_force(LIMITS, legal_day(moment, _COUNTRY))


def decide_by(found_at: datetime) -> date:
    """The last of the days the PDPC's guideline gives for deciding."""
    return legal_day(found_at, _COUNTRY) + timedelta(days=limits_for(found_at).guideline_days)


def compute_pdpa_clock(decided_at: datetime) -> FrameworkClock:
    """`decided_at`: when a person first found the breach notifiable."""
    decided_at = ensure_utc(decided_at)
    limits = limits_for(decided_at)
    last_day = legal_day(decided_at, _COUNTRY) + timedelta(days=limits.days_after_decision)
    return FrameworkClock(
        framework="pdpa",
        deadlines=[
            Deadline(
                label=NOTIFICATION,
                due_at=end_of_day(last_day, _COUNTRY),
                basis=(
                    f"As soon as practicable, at most {limits.days_after_decision} calendar days after the "
                    f"day it was found notifiable, weekends and holidays included ({limits.law})"
                ),
                starts_at=decided_at,
            )
        ],
        method=limits.law,
    )
