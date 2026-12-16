from __future__ import annotations

from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, Field, field_validator

_TEXT = Field(default="", max_length=200)


class CustomerConfigIn(BaseModel):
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
    allow_non_eu_llm: bool = False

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
