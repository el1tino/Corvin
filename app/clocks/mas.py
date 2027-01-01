"""Singapore's financial regulator MAS: the time limits of its Notices on
Technology Risk Management (for banks FSM-N05, in force since 10 May 2024)
and of its circular MAS/TCRS/2025/08.

- Phone call: as soon as possible, within 1 hour of discovering the incident
  (notice, paragraph 7).
- Initial report: within 24 hours of discovery. The notice has no such limit.
  It is MAS's guidance since 1 February 2026 (circular, paragraph 8), and the
  basis says so.
- Final report: within 14 days of discovery, or a longer period that MAS
  allows (notice, paragraph 8).

All three count from discovery, none from the decision that it is reportable
or from an earlier report. None of the texts moves one for a weekend or a
holiday. MAS's FAQ calls discovery both the moment the failure was found (A14)
and the moment it was clear how serious it is (A12), so the caller says which
it is (services/clock_service.py). 14 days end at the time of day they began,
which is never later than the end of that day.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta

from .models import Deadline, MasClock
from .start_dates import in_force, legal_day, legal_zone
from .utils import UTC, add_hours, ensure_utc

CALL, INITIAL, FINAL = "Phone call", "Initial report", "Final report"
CIRCULAR = "MAS/TCRS/2025/08"
_COUNTRY = "SG"


@dataclass(frozen=True)
class MasLimits:
    """The time limits of one version of the rules."""

    version: int
    applies_from: date
    call_hours: int
    initial_hours: int | None  # None: MAS expected no initial report yet
    final_days: int
    law: str

    @property
    def in_words(self) -> str:
        hours = "1 hour" if self.call_hours == 1 else f"{self.call_hours} hours"
        initial = f"an initial report within {self.initial_hours} hours, " if self.initial_hours else ""
        return (
            f"From discovering the incident: a phone call within {hours}, {initial}and a final report within "
            f"{self.final_days} days or a longer period that MAS allows"
        )


# A change in the rules is a new entry with its own start date.
LIMITS = (
    MasLimits(
        version=1,
        applies_from=date(2024, 5, 10),
        call_hours=1,
        initial_hours=None,
        final_days=14,
        law="MAS Notices on Technology Risk Management",
    ),
    MasLimits(
        version=2,
        applies_from=date(2026, 2, 1),
        call_hours=1,
        initial_hours=24,
        final_days=14,
        law=f"MAS Notices on Technology Risk Management, circular {CIRCULAR}",
    ),
)


def limits_for(discovered_at: datetime) -> MasLimits:
    return in_force(LIMITS, legal_day(discovered_at, _COUNTRY))


def _end_of_day(day: date) -> datetime:
    return datetime.combine(day, time(23, 59), legal_zone(_COUNTRY)).astimezone(UTC)


def _final_report(discovered_at: datetime, days: int, notice: str, allowed_on: date | None) -> Deadline:
    due = discovered_at + timedelta(days=days)
    allowed = _end_of_day(allowed_on) if allowed_on else due
    later = allowed > due
    return Deadline(
        label=FINAL,
        due_at=max(allowed, due),
        basis=(
            f"{days} days from discovering it, or a longer period that MAS allows (Notice {notice}, "
            "paragraph 8)"
        ),
        original_due_at=due if later else None,
        adjustment=f"Later than {days} days: MAS allowed it, and a second person agreed" if later else None,
        starts_at=discovered_at,
    )


def compute_mas_clock(discovered_at: datetime, *, notice: str, allowed_on: date | None = None) -> MasClock:
    """`notice`: the number of the notice for this kind of firm. `allowed_on`:
    the later day for the final report that MAS allowed."""
    discovered_at = ensure_utc(discovered_at)
    limits = limits_for(discovered_at)
    hours = "1 hour" if limits.call_hours == 1 else f"{limits.call_hours} hours"
    deadlines = [
        Deadline(
            label=CALL,
            due_at=add_hours(discovered_at, limits.call_hours),
            basis=f"As soon as possible, within {hours} of discovering it (Notice {notice}, paragraph 7)",
            starts_at=discovered_at,
        )
    ]
    if limits.initial_hours is not None:
        deadlines.append(
            Deadline(
                label=INITIAL,
                due_at=add_hours(discovered_at, limits.initial_hours),
                basis=(
                    f"{limits.initial_hours} hours from discovering it (circular {CIRCULAR}, paragraph 8). "
                    "This is MAS's guidance: the notice itself has no such limit. MAS may ask for it earlier"
                ),
                starts_at=discovered_at,
            )
        )
    final = _final_report(discovered_at, limits.final_days, notice, allowed_on)
    deadlines.append(final)
    return MasClock(
        framework="mas_incident",
        deadlines=deadlines,
        method=limits.law,
        final_due=legal_day(final.original_due_at or final.due_at, _COUNTRY),
    )
