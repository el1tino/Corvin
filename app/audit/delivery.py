"""Where audit evidence may be sent: the checkpoint webhook and the signer
(brief item M2) and the timestamp authority (M3), and where the daily check
collects it from (M6).

- HTTPS only; plain HTTP only to this machine (localhost, 127.0.0.0/8, ::1),
  where nothing crosses a network.
- Never to an address that cannot be a checkpoint store: link-local (cloud
  metadata services live there), multicast, unspecified or reserved. A
  literal address is checked when the setting is read; a name is resolved
  and checked before each send.
- No user name or password in the URL, and no redirects: a 3xx answer is a
  failed delivery, so a checkpoint never ends up somewhere else.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

LOOPBACK_NAMES = frozenset({"localhost"})


class DestinationError(ValueError):
    """A URL setting names a place audit evidence must not go."""


class DeliveryError(Exception):
    """Nothing was delivered: unreachable, a redirect, or a refused address."""


def _refusal(address: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return None  # this machine (Python counts ::1 as reserved)
    if ip.is_link_local:
        return "a link-local address (where cloud metadata services answer)"
    if ip.is_multicast:
        return "a multicast address"
    if ip.is_unspecified:
        return "the unspecified address"
    if ip.is_reserved:
        return "a reserved address"
    return None


def _is_loopback(host: str) -> bool:
    if host.lower() in LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url: str, name: str) -> str:
    """The URL if audit evidence may go there; DestinationError naming the
    setting otherwise."""
    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise DestinationError(f"{name} must be an https URL")
    if parts.username or parts.password:
        raise DestinationError(f"{name} must not carry a user name or password; send a token in a header")
    if parts.scheme == "http" and not _is_loopback(parts.hostname):
        raise DestinationError(f"{name} must use https: plain http goes only to this machine (localhost)")
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        literal = None
    if literal is not None and (why := _refusal(literal)):
        raise DestinationError(f"{name} points at {why}, which is never a place for audit evidence")
    return url


def _check_resolved(host: str) -> None:
    if _is_loopback(host):
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return  # unresolvable here (an egress proxy may resolve it): the send itself will tell
    for info in infos:
        why = _refusal(str(info[4][0]))
        if why:
            raise DeliveryError(f"{host} resolves to {why}; nothing was sent")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ARG002
        raise DeliveryError(f"answered with a redirect (HTTP {code}); redirects are not followed")


_OPENER = urllib.request.build_opener(_NoRedirect)


def post_json(
    url: str, body: dict[str, Any], *, headers: dict[str, str] | None = None, timeout: float = 10.0
) -> tuple[int, bytes]:
    """POST `body` as JSON to a URL that passed check_url. Returns the HTTP
    status and the answer's body, error statuses included; DeliveryError
    when nothing was delivered."""
    data = json.dumps(body, sort_keys=True).encode("utf-8")
    return post(url, data, headers={"Content-Type": "application/json", **(headers or {})}, timeout=timeout)


def post(url: str, data: bytes, *, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
    """post_json for a body that is not JSON; `headers` names its type."""
    return _send(urllib.request.Request(url, data=data, headers=headers, method="POST"), timeout)


def get(url: str, *, headers: dict[str, str], timeout: float) -> tuple[int, bytes]:
    """GET a URL that passed check_url, under the same rules."""
    return _send(urllib.request.Request(url, headers=headers), timeout)


def _send(request: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
    _check_resolved(urlsplit(request.full_url).hostname or "")
    try:
        with _OPENER.open(request, timeout=timeout) as response:  # noqa: S310 (scheme checked)
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        raise DeliveryError(f"unreachable: {getattr(exc, 'reason', exc)}") from exc
