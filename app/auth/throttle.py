"""Brute-force protection for sign-in.

Failed attempts are counted per account and per client IP in a sliding
window. When either count reaches its limit, sign-in for that account (or
from that IP) is refused until the oldest failure ages out, even with the
right password, so guessing cannot simply continue. Unknown email addresses
are counted like real ones, so the limit reveals nothing about which
accounts exist.

Like the webhook rate limit, this is in memory: the MVP runs as one process.
If it is ever scaled to several workers, move the counters to a shared store
(e.g. Redis) without changing the call sites.
"""

from __future__ import annotations

import logging
import math
import time
from collections import deque
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import User
from .security import authenticate_user

logger = logging.getLogger("corvin.auth")

# Above this many tracked keys, expired ones are swept, so a flood of
# made-up usernames cannot grow memory without bound.
_SWEEP_THRESHOLD = 10_000


class SignInThrottled(Exception):
    """Too many recent failures for this account or IP."""

    def __init__(self, retry_after_seconds: int) -> None:
        self.retry_after_seconds = retry_after_seconds
        minutes = max(1, math.ceil(retry_after_seconds / 60))
        super().__init__(
            f"Too many failed login attempts. Try again in {minutes} minute{'s' if minutes != 1 else ''}."
        )


@dataclass
class _Limit:
    key: str
    max_failures: int


class LoginThrottle:
    def __init__(self) -> None:
        self._failures: dict[str, deque[float]] = {}

    def clear(self) -> None:
        self._failures.clear()

    def _recent(self, key: str, now: float, window: float) -> deque[float]:
        log = self._failures.get(key)
        if log is None:
            return deque()
        while log and log[0] <= now - window:
            log.popleft()
        if not log:
            del self._failures[key]
        return log

    def retry_after(self, limits: list[_Limit], now: float, window: float) -> int | None:
        """Seconds until sign-in may be tried again, or None if not blocked."""
        waits = []
        for limit in limits:
            log = self._recent(limit.key, now, window)
            if len(log) >= limit.max_failures:
                # Blocked until enough failures age out to drop below the limit.
                waits.append(log[len(log) - limit.max_failures] + window - now)
        return math.ceil(max(waits)) if waits else None

    def record_failure(self, limits: list[_Limit], now: float, window: float) -> None:
        if len(self._failures) > _SWEEP_THRESHOLD:
            for key in list(self._failures):
                self._recent(key, now, window)
        for limit in limits:
            self._failures.setdefault(limit.key, deque()).append(now)

    def forget(self, key: str) -> None:
        self._failures.pop(key, None)


login_throttle = LoginThrottle()


def sign_in(db: Session, email: str, password: str, client_ip: str | None) -> User | None:
    """authenticate_user behind the throttle; the one entry point for both
    sign-in forms (the JSON token endpoint and the dashboard login page).

    Returns the user, or None for wrong credentials. Raises SignInThrottled
    while the account or IP is locked out.
    """
    settings = get_settings()
    window = settings.login_lockout_minutes * 60.0
    account_key = f"account:{email.strip().lower()}"
    limits = [
        _Limit(account_key, settings.login_max_failures_per_account),
        _Limit(f"ip:{client_ip or 'unknown'}", settings.login_max_failures_per_ip),
    ]
    now = time.monotonic()

    wait = login_throttle.retry_after(limits, now, window)
    if wait is not None:
        raise SignInThrottled(wait)

    user = authenticate_user(db, email, password)
    if user is None:
        login_throttle.record_failure(limits, now, window)
        if login_throttle.retry_after(limits, now, window) is not None:
            logger.warning("Sign-in locked for %s from %s after repeated failures", account_key, client_ip)
        return None

    # A successful sign-in clears the account's count, not the IP's: one
    # right password must not reset an attacker's budget for other accounts.
    login_throttle.forget(account_key)
    return user
