"""The message a page shows after an action, carried in the link back to it.

The link says msg= or err=, and sig= proves that Corvin wrote it. Without
that, a link someone else made could have Corvin say anything as its own,
on the sign-in page too ("Your account moved, sign in at ..."). A message
without a valid signature is not shown.
"""

from __future__ import annotations

import hashlib
import hmac
from urllib.parse import quote, urlencode

from fastapi import Request
from fastapi.responses import RedirectResponse

from .config import get_settings


def _signature(kind: str, text: str) -> str:
    key = get_settings().jwt_secret_key.encode()
    # The label keeps this apart from the session tokens the key also signs.
    return hmac.new(key, f"corvin-page-message|{kind}|{text}".encode(), hashlib.sha256).hexdigest()[:32]


def redirect(url: str, *, msg: str | None = None, err: str | None = None, at: str = "") -> RedirectResponse:
    """Back to a page, with a message for it. `at` is the section to return to."""
    kind, text = ("msg", msg) if msg else ("err", err)
    if text:
        query = urlencode({kind: text, "sig": _signature(kind, text)}, quote_via=quote)
        url = f"{url}{'&' if '?' in url else '?'}{query}"
    return RedirectResponse(f"{url}#{at}" if at else url, status_code=303)


def shown(request: Request) -> tuple[str, str] | None:
    """("msg" or "err", text) of the message in this page's link, if Corvin wrote it."""
    for kind in ("msg", "err"):
        text = request.query_params.get(kind)
        if text and hmac.compare_digest(
            _signature(kind, text).encode(), request.query_params.get("sig", "").encode()
        ):
            return kind, text
    return None
