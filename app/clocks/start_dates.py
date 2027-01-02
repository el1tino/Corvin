"""Which version of a law governs an incident.

Every rule file and every set of time limits carries the day it applies
from. A change in the law is added as a new version with its own start date,
as early as it is known, and takes over by itself on that day. Incidents
from before it keep the version they started under.

The day that decides is the one on which the organisation became aware of
the incident, or detected it where the country's NIS2 law counts from
detection (app/clocks/nis2.py, app/services/rules_service.py).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date, datetime, time
from typing import Protocol, TypeVar
from zoneinfo import ZoneInfo

from .utils import UTC, ensure_utc

# EU and EEA member states, each judged in its capital's time zone.
MEMBER_STATE_TIMEZONES = {
    "AT": "Europe/Vienna",
    "BE": "Europe/Brussels",
    "BG": "Europe/Sofia",
    "CY": "Asia/Nicosia",
    "CZ": "Europe/Prague",
    "DE": "Europe/Berlin",
    "DK": "Europe/Copenhagen",
    "EE": "Europe/Tallinn",
    "ES": "Europe/Madrid",
    "FI": "Europe/Helsinki",
    "FR": "Europe/Paris",
    "GR": "Europe/Athens",
    "HR": "Europe/Zagreb",
    "HU": "Europe/Budapest",
    "IE": "Europe/Dublin",
    "IS": "Atlantic/Reykjavik",
    "IT": "Europe/Rome",
    "LI": "Europe/Vaduz",
    "LT": "Europe/Vilnius",
    "LU": "Europe/Luxembourg",
    "LV": "Europe/Riga",
    "MT": "Europe/Malta",
    "NL": "Europe/Amsterdam",
    "NO": "Europe/Oslo",
    "PL": "Europe/Warsaw",
    "PT": "Europe/Lisbon",
    "RO": "Europe/Bucharest",
    "SE": "Europe/Stockholm",
    "SI": "Europe/Ljubljana",
    "SK": "Europe/Bratislava",
}
# Apart from the list above, which also says where the EU's weekend rule for
# DORA deadlines applies.
_OTHER_TIMEZONES = {"GB": "Europe/London", "SG": "Asia/Singapore"}
_NO_COUNTRY = "Europe/Brussels"


class Version(Protocol):
    @property
    def version(self) -> int: ...

    @property
    def applies_from(self) -> date: ...


V = TypeVar("V", bound=Version)


def legal_zone(member_state: str | None) -> ZoneInfo:
    """Whose midnight ends a day for the entity."""
    country = (member_state or "").strip().upper()
    zone = MEMBER_STATE_TIMEZONES.get(country) or _OTHER_TIMEZONES.get(country) or _NO_COUNTRY
    return ZoneInfo(zone)


def legal_day(moment: datetime, member_state: str | None) -> date:
    """The calendar day of `moment` in the entity's country: a law starts at
    midnight there, not at midnight UTC."""
    return ensure_utc(moment).astimezone(legal_zone(member_state)).date()


def end_of_day(day: date, member_state: str | None) -> datetime:
    """A limit in days ends with its last day, in the entity's country."""
    return datetime.combine(day, time(23, 59), legal_zone(member_state)).astimezone(UTC)


def in_force(versions: Iterable[V], day: date) -> V:
    """The version that governs an incident of `day`: of those that had
    started, the one that started last. Versions with the same start date
    are corrections of one another, so the highest number wins. An incident
    from before the first version gets that one."""
    versions = list(versions)
    first = min(v.applies_from for v in versions)
    started = [v for v in versions if v.applies_from <= max(day, first)]
    return max(started, key=lambda v: (v.applies_from, v.version))
