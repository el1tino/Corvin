"""Who sent a webhook call, from its signature or its key (brief item H2).

Each sending system has its own secret (two while one is being replaced)
and signs the Standard Webhooks way: HMAC-SHA256, keyed with the base64
bytes after "whsec_", over "{webhook-id}.{webhook-timestamp}.{body}", sent
as "v1,<base64>" in webhook-signature (several, space-separated, may be
sent). The source is whichever configured secret produced a matching
signature; nothing in the payload can name another. A timestamp more than
five minutes from Corvin's clock is refused, so a captured call cannot be
replayed later, and within that window the message ID catches a replay.

A source that can't sign (Elastic, Microsoft Sentinel) sends its name and an
API key as HTTP Basic sign-in instead. A call with any signature header is
judged by its signature alone.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from ..config import WebhookSource, get_settings, webhook_key

TOLERANCE = timedelta(minutes=5)
_SIGNATURE_HEADERS = ("webhook-id", "webhook-timestamp", "webhook-signature")
# A message ID goes into the signed text with a "." after it, so it may not
# hold one (Standard Webhooks); IDs are short tokens such as "msg_2KWP...".
_MESSAGE_ID = re.compile(r"^[A-Za-z0-9_\-:]{1,200}$")


class WebhookAuthError(Exception):
    """The call is not proven to come from a known source. `source` is set
    when the signature was good but the call is still refused (stale)."""

    def __init__(self, detail: str, *, source: str | None = None, message_id: str | None = None):
        super().__init__(detail)
        self.source = source
        self.message_id = message_id


@dataclass(frozen=True)
class Call:
    source: str
    message_id: str | None  # None for a call that came with a key, not signed


def _signature(key: bytes, message_id: str, timestamp: str, body: bytes) -> bytes:
    return hmac.new(key, f"{message_id}.{timestamp}.".encode() + body, hashlib.sha256).digest()


def _offered(header: str) -> list[bytes]:
    found = []
    for entry in header.split():
        version, _, value = entry.partition(",")
        if version == "v1" and value:
            try:
                found.append(base64.b64decode(value, validate=True))
            except ValueError:
                continue
    return found


def _with_key(authorization: str, sources: Mapping[str, WebhookSource]) -> Call:
    scheme, _, credentials = authorization.partition(" ")
    try:
        user, _, key = base64.b64decode(credentials, validate=True).decode().partition(":")
    except ValueError:
        scheme = ""
    if scheme.lower() != "basic":
        raise WebhookAuthError("Send the key as HTTP Basic sign-in: the source's name and its key")
    source = None
    for name, configured in sources.items():
        for expected in configured.api_keys:
            if hmac.compare_digest(expected.encode(), key.encode()) and name == user:
                source = name
    if source is None:
        raise WebhookAuthError("No configured source has this name and key")
    return Call(source, None)


def verify(
    headers: Mapping[str, str], body: bytes, sources: Mapping[str, WebhookSource], now: datetime
) -> Call:
    """The source of a call that proves it, or WebhookAuthError."""
    if any(name in headers for name in _SIGNATURE_HEADERS):
        return _signed(headers, body, sources, now)
    if "authorization" in headers:
        return _with_key(headers["authorization"], sources)
    raise WebhookAuthError(
        "Sign the call (webhook-id, webhook-timestamp and webhook-signature are required), or send "
        "the source's name and key as HTTP Basic sign-in"
    )


def _signed(
    headers: Mapping[str, str], body: bytes, sources: Mapping[str, WebhookSource], now: datetime
) -> Call:
    message_id = headers.get("webhook-id") or ""
    timestamp = headers.get("webhook-timestamp") or ""
    offered = _offered(headers.get("webhook-signature") or "")
    if not (message_id and timestamp and offered):
        raise WebhookAuthError(
            "Sign the call: webhook-id, webhook-timestamp and webhook-signature are required"
        )
    if not _MESSAGE_ID.match(message_id):
        raise WebhookAuthError("webhook-id must be 1 to 200 letters, digits, '_', '-' or ':'")
    if not timestamp.isdigit() or len(timestamp) > 10:
        raise WebhookAuthError(
            "webhook-timestamp must be whole seconds since 1970 (UTC)", message_id=message_id
        )

    source = None
    for name, configured in sources.items():
        for secret in configured.secrets:
            expected = _signature(webhook_key(secret), message_id, timestamp, body)
            # Every secret and offered signature is compared, in constant time.
            if any(hmac.compare_digest(expected, candidate) for candidate in offered):
                source = source or name
    if source is None:
        raise WebhookAuthError("No configured source's secret produced this signature", message_id=message_id)

    sent_at = datetime.fromtimestamp(int(timestamp), UTC)
    if abs(now - sent_at) > TOLERANCE:
        raise WebhookAuthError(
            "webhook-timestamp is more than 5 minutes from the server's clock; sign the call when sending it",
            source=source,
            message_id=message_id,
        )
    return Call(source, message_id)


def _limit_for(source: str) -> int:
    """Calls a minute the source may make (WEBHOOK_SOURCES)."""
    return get_settings().webhook_sources[source].rate_limit_per_minute
