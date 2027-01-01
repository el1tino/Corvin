"""UK operational incident reporting: the time limits of FCA SUP 15.14.18DD and
15.18.6R to 15.18.9R and PRA Regulatory Reporting 25.2 to 25.4 (in force on 18
March 2027).

- First report: as soon as practicable. The FCA (SUP 15.18.7G) and the PRA
  (SS1/26 paragraph 4.5) expect it within 24 hours of the firm deciding that a
  threshold is met. That is an expectation, not a limit in the rule, and the
  basis says so. A payment service provider has 4 hours from first detecting
  the incident instead (SUP 15.14.18DD), which takes precedence (15.18.16G).
- Update: as soon as practicable after a significant change, so no clock
  (services/duty_service.py).
- Final report: within 30 working days of the incident being resolved or,
  where that is impracticable, as soon as it can be and within 60.

Only a firm that sends the detailed report owes the last two (SUP 15.18.4G).
Each rule has a version and the day it applies from (start_dates.py).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta

from .models import Deadline, UkClock
from .start_dates import in_force, legal_day, legal_zone
from .utils import UTC, add_hours, ensure_utc

FIRST, UPDATE, FINAL = "First report", "Update", "Final report"
_COUNTRY = "GB"


@dataclass(frozen=True)
class UkLimits:
    """The time limits of one version of the rules."""

    version: int
    applies_from: date
    after_decision_hours: int
    payment_services_hours: int  # from first detection
    final_working_days: int  # after the day it was resolved
    final_at_most_working_days: int
    law: str = "SUP 15.14 and 15.18, Regulatory Reporting 25"

    @property
    def in_words(self) -> str:
        return (
            f"{self.after_decision_hours} hours after the decision that it is reportable, as the regulators "
            f"expect; where payment services may be affected, {self.payment_services_hours} hours from "
            f"detection; then {self.final_working_days} working days after it is resolved, "
            f"{self.final_at_most_working_days} at most"
        )


# A change in the rules is a new entry with its own start date.
LIMITS = (
    UkLimits(
        version=1,
        applies_from=date(2027, 3, 18),
        after_decision_hours=24,
        payment_services_hours=4,
        final_working_days=30,
        final_at_most_working_days=60,
    ),
)


def limits_for(detected_at: datetime) -> UkLimits:
    return in_force(LIMITS, legal_day(detected_at, _COUNTRY))


def first_report_for_payment_services(detected_at: datetime) -> Deadline:
    hours = limits_for(detected_at).payment_services_hours
    return Deadline(
        label=FIRST,
        due_at=add_hours(detected_at, hours),
        basis=f"{hours} hours from first detecting it, as payment services may be affected (SUP 15.14.18DD)",
        starts_at=ensure_utc(detected_at),
    )


def _first_report(decided_at: datetime, detected_at: datetime) -> Deadline:
    hours = limits_for(detected_at).after_decision_hours
    return Deadline(
        label=FIRST,
        due_at=add_hours(decided_at, hours),
        basis=(
            f"{hours} hours after the decision that it is reportable: what the FCA (SUP 15.18.7G) and the "
            "PRA (SS1/26, paragraph 4.5) expect. The rule itself says as soon as practicable"
        ),
        starts_at=ensure_utc(decided_at),
    )


def end_of_day(day: date) -> datetime:
    """A limit in days ends with its last day, in London."""
    return datetime.combine(day, time(23, 59), legal_zone(_COUNTRY)).astimezone(UTC)


def add_working_days(day: date, count: int, is_working_day: Callable[[date], bool]) -> date:
    """The `count`th working day after `day`, which does not count itself."""
    while count:
        day += timedelta(days=1)
        count -= is_working_day(day)
    return day


def in_words(day: date) -> str:
    return f"{day.day} {day:%B %Y}"


def _final_report(resolved_at: datetime, due: date, at_most: date, day: date, limits: UkLimits) -> Deadline:
    days = limits.final_working_days
    later = day > due
    return Deadline(
        label=FINAL,
        due_at=end_of_day(day),
        basis=(
            f"{days} working days after the day it was resolved (SUP 15.18.9R, Regulatory Reporting 25.4). "
            f"If that is impracticable, as soon as it can be and by {in_words(at_most)} at the latest, "
            f"{limits.final_at_most_working_days} working days"
        ),
        original_due_at=end_of_day(due) if later else None,
        adjustment=(
            f"Later than {days} working days: a second person agreed. Tell the regulator why, and when to "
            "expect it. The report form has no field for that (FG26/3, 7.13)"
            if later
            else None
        ),
        starts_at=ensure_utc(resolved_at),
    )


def compute_uk_clock(
    decided_at: datetime,
    detected_at: datetime,
    *,
    payment_services: bool,
    phased: bool,
    is_working_day: Callable[[date], bool],
    resolved_at: datetime | None = None,
    final_expected_on: date | None = None,
) -> UkClock:
    """`decided_at`: when a person first found it reportable. `phased`: the firm
    sends the detailed report, in phases. `final_expected_on`: the later day for
    the final report that a second person agreed to."""
    limits = limits_for(detected_at)
    first = (
        first_report_for_payment_services(detected_at)
        if payment_services
        else _first_report(decided_at, detected_at)
    )
    clock = UkClock(framework="uk_incident", deadlines=[first], method=limits.law)
    if phased and resolved_at is not None:
        resolved_on = legal_day(resolved_at, _COUNTRY)
        due = add_working_days(resolved_on, limits.final_working_days, is_working_day)
        at_most = add_working_days(resolved_on, limits.final_at_most_working_days, is_working_day)
        # A day agreed before the time it was resolved was corrected stays inside the limits.
        day = min(max(final_expected_on or due, due), at_most)
        clock.deadlines.append(_final_report(resolved_at, due, at_most, day, limits))
        clock.final_due, clock.final_at_most = due, at_most
    return clock
