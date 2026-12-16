"""Brute-force protection on both sign-in forms."""

import pytest
from conftest import PASSWORD, USERS

from app.auth import throttle

ADMIN = USERS["admin"][0]
WINDOW = 15 * 60


@pytest.fixture()
def clock(monkeypatch):
    """A controllable monotonic clock for the throttle."""
    now = [1000.0]
    monkeypatch.setattr(throttle.time, "monotonic", lambda: now[0])
    return now


def token(client, email, password):
    return client.post("/auth/token", data={"username": email, "password": password})


def fail(client, email, times):
    for _ in range(times):
        assert token(client, email, "wrong-password").status_code == 401


def test_account_locks_after_five_failures_even_for_the_right_password(app_client, clock):
    fail(app_client, ADMIN, 5)
    resp = token(app_client, ADMIN, PASSWORD)
    assert resp.status_code == 429
    assert resp.json()["detail"] == "Too many failed login attempts. Try again in 15 minutes."
    assert resp.headers["Retry-After"] == str(WINDOW)
    # Other accounts are unaffected.
    assert token(app_client, USERS["analyst"][0], PASSWORD).status_code == 200


def test_lock_lifts_as_failures_age_out(app_client, clock):
    fail(app_client, ADMIN, 5)
    clock[0] += WINDOW - 60
    resp = token(app_client, ADMIN, PASSWORD)
    assert resp.status_code == 429 and resp.headers["Retry-After"] == "60"
    assert "1 minute." in resp.json()["detail"]
    clock[0] += 60
    assert token(app_client, ADMIN, PASSWORD).status_code == 200


def test_unknown_accounts_lock_the_same_way_so_nothing_is_revealed(app_client, clock):
    fail(app_client, "nobody@example.com", 5)
    known = token(app_client, ADMIN, "wrong-password")
    fail(app_client, ADMIN, 4)
    assert token(app_client, "nobody@example.com", "x").json() == token(app_client, ADMIN, "x").json()
    assert known.status_code == 401


def test_email_case_does_not_give_extra_attempts(app_client, clock):
    fail(app_client, ADMIN.upper(), 5)
    assert token(app_client, ADMIN, PASSWORD).status_code == 429


def test_a_successful_sign_in_resets_the_account_count(app_client, clock):
    fail(app_client, ADMIN, 4)
    assert token(app_client, ADMIN, PASSWORD).status_code == 200
    fail(app_client, ADMIN, 4)
    assert token(app_client, ADMIN, PASSWORD).status_code == 200


def test_one_ip_cannot_spray_guesses_across_accounts(app_client, clock, monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("LOGIN_MAX_FAILURES_PER_IP", "6")
    get_settings.cache_clear()
    for n in range(3):
        fail(app_client, f"guess{n}@example.com", 2)
    # Six failures from this IP, spread over accounts that are each under
    # their own limit, and even a right password from here now waits.
    resp = token(app_client, USERS["compliance"][0], PASSWORD)
    assert resp.status_code == 429
    # A success does not reset the IP's count.
    clock[0] += WINDOW
    assert token(app_client, USERS["compliance"][0], PASSWORD).status_code == 200
    fail(app_client, "guess9@example.com", 1)
    assert token(app_client, USERS["compliance"][0], PASSWORD).status_code == 200


def test_dashboard_login_is_throttled_too_and_sets_no_cookie(app_client, clock):
    for _ in range(5):
        resp = app_client.post("/login", data={"username": ADMIN, "password": "nope"}, follow_redirects=False)
        assert "Incorrect" in resp.headers["location"]
    resp = app_client.post("/login", data={"username": ADMIN, "password": PASSWORD}, follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"].startswith("/login?err=Too%20many%20failed")
    assert "corvin_session" not in resp.headers.get("set-cookie", "")
    # Failures on one form count on the other: they share one throttle.
    assert token(app_client, ADMIN, PASSWORD).status_code == 429


def test_tracked_keys_are_swept_so_memory_stays_bounded(monkeypatch):
    monkeypatch.setattr(throttle, "_SWEEP_THRESHOLD", 3)
    t = throttle.LoginThrottle()
    for n in range(4):
        t.record_failure([throttle._Limit(f"account:{n}", 5)], now=0.0, window=60.0)
    assert len(t._failures) == 4
    t.record_failure([throttle._Limit("account:new", 5)], now=61.0, window=60.0)
    assert list(t._failures) == ["account:new"]
