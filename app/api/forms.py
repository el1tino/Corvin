"""Reading the dashboard's forms."""

from __future__ import annotations

from collections.abc import AsyncIterator, Mapping
from typing import Any

from fastapi import Request
from starlette.datastructures import FormData


async def posted_form(request: Request) -> AsyncIterator[FormData]:
    """Dependency: the submitted form. Files it carried are closed when the
    request is done, also the ones nobody asked for."""
    async with request.form() as form:
        yield form


def text(form: Mapping[str, Any], name: str) -> str:
    """The text of a field; "" when it is missing, or when someone sent a
    file under its name."""
    value = form.get(name)
    return value if isinstance(value, str) else ""
