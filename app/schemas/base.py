"""What the JSON API's request bodies share."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, model_validator

# A time this far ahead of the server clock is a clock difference, not the future.
CLOCK_SKEW = timedelta(minutes=5)


class RequestBody(BaseModel):
    """JSON can hold half a character: a text cut in the middle of an emoji.
    No database, file or hash can."""

    @model_validator(mode="before")
    @classmethod
    def _whole_characters(cls, data: Any) -> Any:
        try:
            json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("a text holds half a character: it was cut in the middle of one") from None
        return data


def check_year(moment: datetime) -> datetime:
    """Refuses a year nobody means: a slip of a key, or what a program sends
    for a time it never set (0001-01-01 in .NET). ValueError says which."""
    if not 2000 <= moment.year < 9999:
        raise ValueError(f"is in the year {moment.year}: check the year")
    return moment


def _in_utc(moment: datetime) -> datetime:
    return check_year(moment) if moment.tzinfo else check_year(moment).replace(tzinfo=UTC)


# A time without an offset is read as UTC, as everywhere in Corvin.
Time = Annotated[datetime, AfterValidator(_in_utc)]
