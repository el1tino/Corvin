"""Times typed into the dashboard's forms.

A `datetime-local` box carries no time zone and no seconds. Each form
therefore says which zone its times are in (`time_zone`: the organisation's,
or UTC), and a box sent back as it was shown means the stored time, seconds
included, not a new one.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..schemas.base import check_year
from .forms import text

BOX_FORMAT = "%Y-%m-%dT%H:%M"
LABELS = {
    "detected_at": "The detection time",
    "awareness_at": "The awareness time",
    "submitted_at": "The submission time",
    "discovered_at": "The time of discovery",
    "called_at": "The time of the call",
    "regular_activities_recovered_at": "The time regular activities were back",
}


class FormTimeError(ValueError):
    """A time on a form that can't be used; the message names it and says why."""


def in_box(value: datetime | None, zone: str) -> str:
    """What the box shows for a stored time."""
    return value.astimezone(ZoneInfo(zone)).strftime(BOX_FORMAT) if value else ""


def read(
    form: Mapping[str, Any], name: str, *, current: datetime | None = None, label: str = ""
) -> datetime | None:
    """The time in the box `name`, or None when it is empty. `label` is what
    a message calls it.

    A form without `time_zone` is read as UTC, as every form was before the
    choice existed.
    """
    typed = text(form, name).strip()
    if not typed:
        return None
    label = label or LABELS.get(name, name)
    zone_name = text(form, "time_zone") or "UTC"
    try:
        zone = ZoneInfo(zone_name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        raise FormTimeError(f"{zone_name[:60]} is not a time zone") from None
    if current is not None and typed == in_box(current, zone_name):
        return current
    try:
        value = datetime.fromisoformat(typed)
    except ValueError:
        raise FormTimeError(f"{label} is not a date and time") from None
    try:
        check_year(value)
    except ValueError as exc:
        raise FormTimeError(f"{label} {exc}") from None
    if value.tzinfo is not None:
        return value.astimezone(UTC)

    # When the clocks change, an hour happens twice or not at all. Guessing
    # would move a statutory deadline by an hour, so ask instead.
    first, second = value.replace(tzinfo=zone, fold=0), value.replace(tzinfo=zone, fold=1)
    if first.utcoffset() != second.utcoffset():
        if in_box(first.astimezone(UTC), zone_name) != value.strftime(BOX_FORMAT):
            raise FormTimeError(
                f"{label} never happened in {zone_name}: the clocks went forward over it. Check the time"
            )
        raise FormTimeError(
            f"{label} happened twice in {zone_name}, as the clocks went back. "
            "Choose UTC as the time zone and give the time in UTC"
        )
    return first.astimezone(UTC)
