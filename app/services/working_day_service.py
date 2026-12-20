"""Builds the weekend and holiday rule (2025/301 Article 5(4) and (5)) from
the settings: the member state's bank holidays and local time, and whether
Article 5(5) excludes this entity for initial and intermediate reports.

Bank holidays are the member state's national public and bank holidays from
the `holidays` package. Regional holidays (a German Land, a Spanish
autonomous community) are not included, and each member state is judged in
its capital's time zone. Where something needed is missing, the deadline
stays where it falls, which is the earlier and safer answer, and the note
next to it says why.
"""

from __future__ import annotations

from datetime import date
from functools import lru_cache

import holidays
from holidays.constants import BANK, PUBLIC

from ..clocks.working_days import WeekendRule
from ..models import CustomerConfig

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

# Named in 2025/301 Article 5(5) by type.
_EXCLUDED_TYPES = {
    "credit_institution": "a credit institution",
    "central_counterparty": "a central counterparty",
    "trading_venue": "an operator of a trading venue",
}
NIS2_IDENTIFIED = "a financial entity identified as an essential or important entity under NIS2 Article 3"


@lru_cache(maxsize=256)
def _holidays_for(member_state: str, year: int) -> dict[date, str]:
    country = holidays.country_holidays(member_state)
    categories = tuple(c for c in (PUBLIC, BANK) if c in type(country).supported_categories)
    return dict(holidays.country_holidays(member_state, years=year, categories=categories, language="en_US"))


def holiday_name(member_state: str, day: date) -> str | None:
    return _holidays_for(member_state, day.year).get(day)


def _excluded_because(entity_type: str, nis2_identified_entity: bool) -> str | None:
    if entity_type in _EXCLUDED_TYPES:
        return _EXCLUDED_TYPES[entity_type]
    if nis2_identified_entity:
        return NIS2_IDENTIFIED
    if not entity_type:
        return "an entity with no entity type set in Settings, which may be one that Article 5(5) excludes"
    return None


def weekend_rule(member_state: str, entity_type: str, nis2_identified_entity: bool) -> WeekendRule:
    """The rule for one regulatory profile: an incident's frozen profile, or
    today's settings (see app/services/profile_service.py)."""
    member_state = (member_state or "").upper()
    if not member_state:
        return WeekendRule(
            "", "UTC", lambda _day: None, unavailable_reason="no member state is set in Settings"
        )
    if member_state not in MEMBER_STATE_TIMEZONES:
        return WeekendRule(
            member_state,
            "UTC",
            lambda _day: None,
            unavailable_reason=f"no bank holiday calendar for member state {member_state}",
        )
    return WeekendRule(
        member_state=member_state,
        timezone=MEMBER_STATE_TIMEZONES[member_state],
        holiday_name=lambda day: holiday_name(member_state, day),
        excluded_because=_excluded_because(entity_type or "", bool(nis2_identified_entity)),
    )


def weekend_rule_for(config: CustomerConfig | None) -> WeekendRule:
    if config is None:
        return weekend_rule("", "", False)
    return weekend_rule(config.member_state or "", config.entity_type or "", config.nis2_identified_entity)
