from __future__ import annotations

from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import Field, field_validator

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
REGIMES: tuple[str, ...] = ("dora", "nis2", "gdpr")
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
    nis2_csirt_or_authority_name: str = _TEXT
    nis2_csirt_or_authority_contact: str = _TEXT
    gdpr_supervisory_authority_name: str = _TEXT
    gdpr_supervisory_authority_contact: str = _TEXT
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
    # A microenterprise or a DORA Article 16(1) entity: no monthly check for
    # repeat incidents (2024/1772 Article 8(2)).
    repeats_exempt: bool = False
    # Per authority: may a report be sent without a reference or receipt?
    # Off, a submission recorded without one is unverified (brief item H1).
    dora_reference_optional: bool = False
    nis2_reference_optional: bool = False
    gdpr_reference_optional: bool = False
    # Days per record type; replaces every period at once. A type left out
    # or null has no period: nothing of it is listed for erasure.
    retention_days: dict[str, int | None] | None = None
    # Not stored: why a change that stops a regime applying is made. Needed
    # then, since a second person checks it before it applies (brief item C6).
    reason: str | None = Field(default=None, max_length=5000)

    @field_validator("entity_type")
    @classmethod
    def _known_entity_type(cls, value: str) -> str:
        value = value.strip()
        if value and value not in ENTITY_TYPES:
            raise ValueError(f"unknown entity type {value!r}; choose one of {', '.join(ENTITY_TYPES)}")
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
