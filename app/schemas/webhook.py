"""The generic webhook intake schema.

Deliberately minimal and documented (see build spec: "keep the webhook
schema simple and documented so Microsoft Sentinel, Wazuh, Splunk or a
custom Python scanner can feed it with minimal mapping"). Any source that
can POST this JSON shape, with whatever subset of `facts` it knows, works --
unknown fields are preserved in `raw_payload` for provenance, and unmapped
`facts` fields simply come back as "needs human input" from the engine
rather than causing a failure.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ..plain_text import one_line
from .facts import IncidentFacts

# The payload format this endpoint reads. A sender states it, so a later
# format can be told apart instead of being misread.
SCHEMA_VERSION = 1


class WebhookIncidentIn(BaseModel):
    schema_version: Literal[1] = Field(description="The payload format; 1 is the only one so far")
    title: str = Field(min_length=1, max_length=300)
    description: str = ""
    source_system: str | None = Field(
        default=None,
        description=(
            "Optional. The source is the one whose secret signed the call; if this is given it must "
            "name that source, or the call is refused"
        ),
    )
    source_reference: str | None = Field(
        default=None, max_length=200, description="The sending system's own event/alert ID, for correlation"
    )
    detected_at: datetime | None = Field(
        default=None, description="The sender's detection time, kept as its claim; not after receipt"
    )
    awareness_at: datetime | None = Field(
        default=None,
        description=(
            "The sender's claim of when the organization became aware. Kept as a claim: the awareness "
            "time starts at receipt until a named person confirms or moves it"
        ),
    )
    facts: IncidentFacts = IncidentFacts()

    @field_validator("source_system")
    @classmethod
    def _strip_system(cls, value: str | None) -> str | None:
        return (value or "").strip() or None

    @field_validator("detected_at", "awareness_at")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        # A time without an offset is read as UTC, as everywhere in Corvin.
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=UTC)
        return value

    @field_validator("source_reference")
    @classmethod
    def _blank_reference_is_none(cls, value: str | None) -> str | None:
        # A repeat delivery is matched on the reference, so " A-1 " and "A-1"
        # must be the same alert and an empty one must match nothing.
        return one_line(value or "") or None
