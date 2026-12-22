"""Timestamp arithmetic shared by all framework clocks.

Hours are counted in UTC. UTC has no daylight-saving transitions, so
"4 hours from now" is always exactly 4 hours of elapsed time. The DST edge
case the build spec calls out is a *display* concern (converting a UTC
instant to the customer's local timezone), never an arithmetic one. Doing
duration math on local wall-clock time is the classic bug this avoids: on a
spring-forward day, "add 4 hours" in naive local time would land 3 hours of
real time later than intended.

Months are the opposite: "one month" ends on a date, and a date is a local
thing. 30 minutes past midnight in Helsinki is still the day before in UTC.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, tzinfo
from zoneinfo import ZoneInfo

from dateutil.relativedelta import relativedelta

UTC = UTC


def ensure_utc(dt: datetime) -> datetime:
    """Normalize a timestamp to UTC, requiring it to be timezone-aware.

    A naive datetime is refused rather than assumed-UTC: silently guessing
    a timezone on a regulatory deadline is worse than failing loudly.
    """
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp {dt!r} is naive; all incident timestamps must be timezone-aware")
    return dt.astimezone(UTC)


def add_hours(dt: datetime, hours: float) -> datetime:
    return ensure_utc(dt) + timedelta(hours=hours)


def add_calendar_month(dt: datetime, months: int = 1, *, zone: tzinfo = UTC) -> datetime:
    """The same date and time of day `months` calendar months later in
    `zone`, the country whose dates count.

    Regulation (EEC, Euratom) 1182/71 Article 3(2)(c): a period in months
    ends with the last hour of the day "which falls on the same date", or of
    the month's last day if it has no such date (31 Jan + 1 month is 28 or
    29 Feb). Keeping the time of day as well is earlier than that, never later.
    """
    local = ensure_utc(dt).astimezone(zone).replace(tzinfo=None) + relativedelta(months=months)
    return local.replace(tzinfo=zone).astimezone(UTC)


def months_text(months: int) -> str:
    return "one month" if months == 1 else f"{months} months"


def to_local(dt: datetime, tz_name: str) -> datetime:
    """Convert a UTC instant to the customer's configured display timezone."""
    return ensure_utc(dt).astimezone(ZoneInfo(tz_name))


def is_overdue(due_at: datetime, now: datetime | None = None) -> bool:
    now = ensure_utc(now) if now is not None else datetime.now(UTC)
    return now > ensure_utc(due_at)


def remaining(due_at: datetime, now: datetime | None = None) -> timedelta:
    now = ensure_utc(now) if now is not None else datetime.now(UTC)
    return ensure_utc(due_at) - now
