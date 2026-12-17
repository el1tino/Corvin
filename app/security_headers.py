"""Security headers on every response.

- Content-Security-Policy: pages load scripts, styles, images and fonts
  from Corvin itself only; no inline scripts or style attributes, no
  plugins, and forms post only back to Corvin. `frame-ancestors 'none'`
  (with the legacy X-Frame-Options) stops another site showing Corvin in a
  hidden frame and tricking a signed-in user into clicking "Confirm
  classification" or "Record as submitted" (clickjacking).
- X-Content-Type-Options, Referrer-Policy, Permissions-Policy and
  Cross-Origin-Opener-Policy: the usual hardening. Referrer-Policy is
  same-origin so incident URLs never leak to another site.
- Cache-Control: no-store on everything but /static, so incident data is
  not kept in shared or browser caches after a user signs out.
- Strict-Transport-Security only in production, where Corvin is served
  over HTTPS (the session cookie is Secure there too).

FastAPI's interactive API docs (/docs, /redoc) are built from a CDN with
inline script, so they get their own, wider policy; they hold no incident
data and still cannot be framed.
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders

_COMMON = (
    "default-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
)

CONTENT_SECURITY_POLICY = "; ".join(
    (
        *_COMMON,
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "font-src 'self'",
        "connect-src 'self'",
    )
)

API_DOCS_CONTENT_SECURITY_POLICY = "; ".join(
    (
        *_COMMON,
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com",
        "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly",
        "font-src 'self' https://fonts.gstatic.com",
        "worker-src 'self' blob:",
        "connect-src 'self'",
    )
)

API_DOCS_PATHS = frozenset({"/docs", "/docs/oauth2-redirect", "/redoc"})

STATIC_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}

HSTS = "max-age=31536000"


def apply_security_headers(headers: MutableHeaders, path: str, *, production: bool) -> None:
    """Set the headers above; a value a route already set is left alone."""
    wanted = dict(STATIC_HEADERS)
    wanted["Content-Security-Policy"] = (
        API_DOCS_CONTENT_SECURITY_POLICY if path in API_DOCS_PATHS else CONTENT_SECURITY_POLICY
    )
    if not path.startswith("/static/"):
        wanted["Cache-Control"] = "no-store"
    if production:
        wanted["Strict-Transport-Security"] = HSTS
    for name, value in wanted.items():
        if name not in headers:
            headers[name] = value
