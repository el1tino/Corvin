from __future__ import annotations

import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator

from .. import laws
from ..drafting.dora_form import ENTITY_TYPES as FORM_ENTITY_TYPES
from ..drafting.dora_form import is_lei
from ..plain_text import one_line
from .base import RequestBody

_TEXT = Field(default="", max_length=200)

# Entity types an admin can choose. The flag says whether the type is a
# financial entity under DORA Article 2(1), which decides whether DORA
# incident reporting applies and whether NIS2 reporting is displaced by it
# (NIS2 Article 4(1) and recital 28). The first three are named in
# Delegated Regulation 2025/301 Article 5(5).
ENTITY_TYPES: dict[str, tuple[str, bool]] = {
    "credit_institution": ("Credit institution", True),
    "central_counterparty": ("Central counterparty (CCP)", True),
    "trading_venue": ("Operator of a trading venue", True),
    "payment_or_e_money_institution": ("Payment or e-money institution", True),
    "investment_firm": ("Investment firm", True),
    "insurance_or_reinsurance": ("Insurance or reinsurance undertaking", True),
    "other_dora_financial_entity": ("Other financial entity under DORA Article 2(1)", True),
    "nis2_entity": ("Essential or important entity under NIS2, not a DORA financial entity", False),
    "other": ("Other organisation", False),
}
# Every law Corvin knows, in the order pages show them. An entity is only ever
# under those of its own country (app/laws.py).
REGIMES: tuple[str, ...] = ("dora", "nis2", laws.UK_INCIDENT, laws.MAS_INCIDENT, "gdpr", laws.PDPA)


# Record types with a retention period (brief item H5, owner answer 15).
# An incident's classification runs, drafts, checks, reminders, alert
# deliveries and audit content are erased with it, since they share its
# keys; quarantined webhook payloads belong to no incident.
RETENTION_TYPES: dict[str, str] = {
    "incidents": (
        "Closed incidents, with their classification runs, drafts, checks, reminders and audit content"
    ),
    "webhook_payloads": "Quarantined webhook payloads (alerts that failed validation)",
}
MAX_RETENTION_DAYS = 36500


class CustomerConfigIn(RequestBody):
    entity_name: str = _TEXT
    # ISO 3166-1 alpha-2, e.g. "NL"; the column holds exactly two characters.
    member_state: str = Field(default="", pattern=r"^([A-Z]{2})?$")
    default_timezone: str = Field(default="Europe/Brussels", max_length=64)
    dora_authority_name: str = _TEXT
    dora_authority_contact: str = _TEXT
    # The entity's own part of the official DORA form (app/drafting/dora_form.py).
    dora_lei: str = Field(default="", max_length=40)
    # Needed only where the entity type does not say which of the form's
    # types it is.
    dora_form_entity_type: str = Field(default="", max_length=100)
    dora_contact_name: str = _TEXT
    dora_contact_email: str = _TEXT
    dora_contact_phone: str = Field(default="", max_length=40)
    dora_second_contact_name: str = _TEXT
    dora_second_contact_email: str = _TEXT
    dora_second_contact_phone: str = Field(default="", max_length=40)
    dora_parent_name: str = _TEXT
    dora_parent_lei: str = Field(default="", max_length=40)
    nis2_csirt_or_authority_name: str = _TEXT
    nis2_csirt_or_authority_contact: str = _TEXT
    gdpr_supervisory_authority_name: str = _TEXT
    gdpr_supervisory_authority_contact: str = _TEXT
    gdpr_dpo_contact: str = _TEXT
    # Which regimes apply. Left empty, every framework is evaluated and the
    # incident page says so (see app/services/applicability_service.py).
    entity_type: str = Field(default="", max_length=40)
    regimes: list[str] = Field(default_factory=list)
    # Why NIS2 is evaluated for a DORA financial entity anyway, e.g. a
    # national rule. Empty means DORA applies instead of NIS2.
    nis2_override_reason: str = Field(default="", max_length=500)
    # Identified under NIS2 Article 3: no weekend relief for initial and
    # intermediate DORA reports (2025/301 Article 5(5)).
    nis2_identified_entity: bool = False
    # Provides trust services: the NIS2 incident notification is then due
    # within 24 hours when they are affected (Article 23(4)).
    nis2_trust_services: bool = False
    # A microenterprise or a DORA Article 16(1) entity: no monthly check for
    # repeat incidents (2024/1772 Article 8(2)).
    repeats_exempt: bool = False
    # UK firms only (app/laws.py): a payment service provider besides what the
    # firm type says, and one the PRA also asks about the stability of the UK
    # financial system (Regulatory Reporting 25.2(1)(a)).
    uk_payment_services: bool = False
    uk_financial_stability: bool = False
    # The form of the FCA and the PRA (app/drafting/uk_form.py) takes the LEI,
    # the contacts and the parent's name from the fields above, and these.
    uk_frn: str = Field(default="", max_length=20)
    uk_parent_frn: str = Field(default="", max_length=20)
    uk_contact_role: str = _TEXT
    uk_contact_department: str = _TEXT
    uk_second_contact_role: str = _TEXT
    uk_second_contact_department: str = _TEXT
    uk_regulator_contact: str = _TEXT
    # Singapore firms only. MAS's form takes the contacts, with their roles
    # and departments, from the fields above.
    sg_fi_code: str = Field(default="", max_length=40)
    sg_review_officer: str = _TEXT
    # Per authority: may a report be sent without a reference or receipt?
    # Off, a submission recorded without one is unverified (brief item H1).
    dora_reference_optional: bool = False
    nis2_reference_optional: bool = False
    gdpr_reference_optional: bool = False
    uk_incident_reference_optional: bool = False
    mas_incident_reference_optional: bool = False
    pdpa_reference_optional: bool = False
    # Days per record type; replaces every period at once. A type left out
    # or null has no period: nothing of it is listed for erasure.
    retention_days: dict[str, int | None] | None = None
    # Not stored: why a change that stops a regime applying is made. Needed
    # then, since a second person checks it before it applies (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)

    @field_validator("dora_lei", "dora_parent_lei")
    @classmethod
    def _real_lei(cls, value: str) -> str:
        code = "".join(value.split()).upper()
        if code and not is_lei(code):
            raise ValueError(
                "this is not an LEI code: it has 20 letters and digits, and the last two check the rest"
            )
        return code

    @field_validator("uk_frn", "uk_parent_frn")
    @classmethod
    def _real_frn(cls, value: str) -> str:
        number = "".join(value.split())
        if number and not re.fullmatch(r"[0-9]{6,7}", number):
            raise ValueError("this is not a Firm Reference Number: it has 6 or 7 digits")
        return number

    @field_validator("dora_form_entity_type")
    @classmethod
    def _on_the_form(cls, value: str) -> str:
        if value and value not in FORM_ENTITY_TYPES:
            raise ValueError(f"unknown type {value!r}; choose one of {'; '.join(FORM_ENTITY_TYPES)}")
        return value

    @field_validator(
        "dora_contact_name",
        "dora_second_contact_name",
        "dora_parent_name",
        "gdpr_dpo_contact",
        "uk_contact_role",
        "uk_contact_department",
        "uk_second_contact_role",
        "uk_second_contact_department",
        "uk_regulator_contact",
        "sg_fi_code",
        "sg_review_officer",
    )
    @classmethod
    def _one_line(cls, value: str) -> str:
        return one_line(value)

    @field_validator("dora_contact_email", "dora_second_contact_email")
    @classmethod
    def _email(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
            raise ValueError("this is not an email address")
        return value

    @field_validator("dora_contact_phone", "dora_second_contact_phone")
    @classmethod
    def _international(cls, value: str) -> str:
        value = value.strip()
        if value and not re.fullmatch(r"\+[0-9][0-9 ()/.-]{5,}", value):
            raise ValueError("start with + and the country code, e.g. +358 9 123 4567")
        return value

    @field_validator("entity_type")
    @classmethod
    def _known_entity_type(cls, value: str) -> str:
        value = value.strip()
        known = [*ENTITY_TYPES, *(name for country in laws.COUNTRIES for name in country.firms)]
        if value and value not in known:
            raise ValueError(f"unknown entity type {value!r}; choose one of {', '.join(known)}")
        return value

    @field_validator("regimes")
    @classmethod
    def _known_regimes(cls, value: list[str]) -> list[str]:
        unknown = sorted(set(value) - set(REGIMES))
        if unknown:
            raise ValueError(f"unknown regime(s) {', '.join(unknown)}; choose from {', '.join(REGIMES)}")
        return [regime for regime in REGIMES if regime in value]

    @field_validator("nis2_override_reason")
    @classmethod
    def _strip(cls, value: str) -> str:
        return value.strip()

    @field_validator("retention_days")
    @classmethod
    def _known_periods(cls, value: dict[str, int | None] | None) -> dict[str, int]:
        periods: dict[str, int] = {}
        for record_type, days in (value or {}).items():
            if record_type not in RETENTION_TYPES:
                raise ValueError(
                    f"unknown record type {record_type!r}; choose from {', '.join(RETENTION_TYPES)}"
                )
            if days is None:
                continue
            if isinstance(days, bool) or not 1 <= days <= MAX_RETENTION_DAYS:
                raise ValueError(
                    f"a retention period is a whole number of days from 1 to {MAX_RETENTION_DAYS}"
                )
            periods[record_type] = days
        return periods

    @field_validator("member_state", mode="before")
    @classmethod
    def _upper(cls, value: str) -> str:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("default_timezone")
    @classmethod
    def _known_timezone(cls, value: str) -> str:
        # Every page formats times in this zone, so an unknown name would
        # break the whole dashboard, not just this setting.
        try:
            ZoneInfo(value)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(
                f"unknown timezone {value!r}; use an IANA name such as Europe/Amsterdam"
            ) from exc
        return value
