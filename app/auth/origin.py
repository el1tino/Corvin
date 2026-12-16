"""Cross-site request protection for cookie-authenticated requests.

The session cookie is already SameSite=Lax, which stops most cross-site
form posts. This is the second layer OWASP recommends: an unsafe request
(POST/PUT/PATCH/DELETE) that a browser marks as coming from another site is
refused before any handler runs. It covers the login form too, so another
site cannot sign a user into an account of its choosing.

Requests are exempt when they cannot be forged by another site:
- they carry an Authorization header (a browser cannot add one to a
  cross-site request without a CORS preflight, which Corvin never grants);
- they carry neither Origin nor Referer (scripts, the SIEM webhook, curl).
"""

from __future__ import annotations

from urllib.parse import urlsplit

from fastapi import Request
from fastapi.responses import JSONResponse

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _netloc(url: str) -> str | None:
    parts = urlsplit(url)
    return parts.netloc.lower() if parts.scheme in ("http", "https") and parts.netloc else None


def is_cross_site(request: Request, trusted_origins: list[str]) -> bool:
    if request.method not in UNSAFE_METHODS or "authorization" in request.headers:
        return False
    source = request.headers.get("origin") or request.headers.get("referer")
    if source is None:
        return False
    # "Origin: null" (sandboxed frames, some redirects) is treated as foreign.
    origin = _netloc(source)
    allowed = {request.headers.get("host", "").lower()} | {
        netloc for netloc in (_netloc(t) for t in trusted_origins) if netloc
    }
    return origin is None or origin not in allowed


def cross_site_refusal() -> JSONResponse:
    return JSONResponse(
        status_code=403,
        content={"detail": "Cross-site request refused. Submit the form from Corvin itself."},
    )
