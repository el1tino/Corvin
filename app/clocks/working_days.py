"""Weekends and bank holidays for DORA deadlines: Delegated Regulation
2025/301, Article 5(4) and (5).

(4) Where a time limit falls on a weekend day or a bank holiday in the
    member state of the reporting financial entity, the report may be
    submitted by noon of the next working day.
(5) That does not apply to the initial notification or the intermediate
    report of credit institutions, central counterparties, operators of
    trading venues, and other financial entities identified as essential or
    important entities under NIS2 (Directive 2022/2555) Article 3. Their
    final report still gets it.

Pure: which days are bank holidays, and who is excluded, come in through
`WeekendRule`, built from the settings by app/services/working_day_service.py.
"Weekend day" and "noon" are judged in the member state's local time, not
in UTC. Every move, and every refusal to move, carries a note saying why.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta
from zoneinfo import ZoneInfo

from .utils import UTC, ensure_utc

STAGE_NAMES = {
    "initial": "initial notification",
    "intermediate": "intermediate report",
    "final": "final report",
}
_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
NOON = time(12, 0)


@dataclass(frozen=True)
class WeekendRule:
    member_state: str
    timezone: str
    # The bank holiday's name for a date in the member state, or None.
    holiday_name: Callable[[date], str | None]
    # Why Article 5(5) keeps initial and intermediate deadlines where they
    # fall, e.g. "a credit institution". None: the entity gets the relief.
    excluded_because: str | None = None
    # Why the rule cannot be applied at all, e.g. no member state is set.
    # The deadline then stays where it falls, the earlier and safer answer.
    unavailable_reason: str | None = None


@dataclass(frozen=True)
class Adjusted:
    due_at: datetime
    original_due_at: datetime | None = None  # set only when the deadline moved
    note: str | None = None


def _day(d: date) -> str:
    return f"{_WEEKDAYS[d.weekday()][:3]} {d.day} {_MONTHS[d.month - 1]} {d.year}"


def _not_working(d: date, rule: WeekendRule) -> str | None:
    """Why `d` is not a working day in the member state, or None if it is."""
    if d.weekday() >= 5:
        return f"a {_WEEKDAYS[d.weekday()]}"
    name = rule.holiday_name(d)
    return f"{name}, a bank holiday" if name else None


def apply_weekend_rule(due_at: datetime, stage: str, rule: WeekendRule | None) -> Adjusted:
    """The deadline for one DORA report stage after Article 5(4) and (5)."""
    if stage not in STAGE_NAMES:
        raise ValueError(f"unknown DORA report stage {stage!r}")
    due_at = ensure_utc(due_at)
    if rule is None:
        return Adjusted(due_at)
    if rule.unavailable_reason:
        return Adjusted(
            due_at,
            note=f"Weekend and holiday rule (2025/301 Article 5(4)) not applied: {rule.unavailable_reason}.",
        )

    tz = ZoneInfo(rule.timezone)
    local = due_at.astimezone(tz)
    why = _not_working(local.date(), rule)
    if why is None:
        return Adjusted(due_at)
    if stage != "final" and rule.excluded_because:
        return Adjusted(
            due_at,
            note=(
                f"Falls on {why} in {rule.member_state}, but the weekend and holiday rule does not apply "
                f"to the {STAGE_NAMES[stage]} of {rule.excluded_because} (2025/301 Article 5(5))."
            ),
        )

    day = local.date() + timedelta(days=1)
    skipped = []
    while (reason := _not_working(day, rule)) is not None:
        if day.weekday() < 5:
            skipped.append(f"{reason} on {_day(day)}")
        day += timedelta(days=1)
    moved = datetime.combine(day, NOON, tzinfo=tz).astimezone(UTC)
    also = f", then {'; '.join(skipped)}" if skipped else ""
    return Adjusted(
        moved,
        original_due_at=due_at,
        note=(
            f"Moved from {_day(local.date())} {local:%H:%M} to {_day(day)} 12:00 ({rule.timezone}): "
            f"it falls on {why} in {rule.member_state}{also}. 2025/301 Article 5(4) allows until noon "
            "of the next working day."
        ),
    )
