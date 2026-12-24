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
        t.begin([throttle._Limit(f"account:{n}", 5)], now=0.0, window=60.0)
    assert len(t._failures) == 4
    t.begin([throttle._Limit("account:new", 5)], now=61.0, window=60.0)
    assert list(t._failures) == ["account:new"]


def test_guesses_sent_at_once_are_counted_like_guesses_one_by_one(app_client, monkeypatch):
    """The count went up only after the password check, so 40 guesses sent
    together all got past a limit of 5."""
    import threading
    import time

    checked = []

    def slow_check(db, email, password):
        checked.append(password)
        time.sleep(0.2)
        return None

    monkeypatch.setattr(throttle, "authenticate_user", slow_check)
    barrier, results = threading.Barrier(20), []

    def guess(n):
        barrier.wait()
        try:
            throttle.sign_in(None, ADMIN, f"guess {n}", "203.0.113.9")
            results.append("wrong")
        except throttle.SignInThrottled:
            results.append("locked")

    threads = [threading.Thread(target=guess, args=(n,)) for n in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(checked) == 5 and sorted(results) == ["locked"] * 15 + ["wrong"] * 5


def test_an_attempt_that_never_got_an_answer_is_not_counted(app_client, monkeypatch):
    """The database going away is not the person's wrong password."""

    def broken(db, email, password):
        raise RuntimeError("no database")

    with monkeypatch.context() as patched:
        patched.setattr(throttle, "authenticate_user", broken)
        for _ in range(10):
            with pytest.raises(RuntimeError):
                throttle.sign_in(None, ADMIN, PASSWORD, "testclient")
    assert token(app_client, ADMIN, PASSWORD).status_code == 200


@pytest.mark.parametrize("email", [ADMIN, "nobody@example.com", "gone@example.com"])
def test_every_sign_in_does_the_same_password_work(app_client, monkeypatch, email):
    """Without it, the time an answer takes tells which accounts exist."""
    from conftest import bearer

    from app.auth import security

    admin = bearer(app_client, "admin")
    made = app_client.post(
        "/api/users",
        headers=admin,
        json={
            "email": "gone@example.com",
            "full_name": "Gone",
            "role": "analyst",
            "password": "Temporary!12345",
        },
    )
    assert made.status_code == 201, made.text
    resp = app_client.patch(f"/api/users/{made.json()['id']}", headers=admin, json={"is_active": False})
    assert resp.status_code == 200, resp.text

    costs = []
    real = security.bcrypt.checkpw

    def counted(password, hashed):
        costs.append(hashed.split(b"$")[2])
        return real(password, hashed)

    monkeypatch.setattr(security.bcrypt, "checkpw", counted)
    assert token(app_client, email, "wrong-password").status_code == 401
    assert costs == [security.hash_password("x").split("$")[2].encode()]


def test_a_typed_email_cannot_write_its_own_log_line(app_client, clock, caplog):
    email = "x@example.com\r\n2026-12-24 09:00 WARNING corvin.auth: made up"
    with caplog.at_level("WARNING", logger="corvin.auth"):
        fail(app_client, email, 5)
    [record] = [r for r in caplog.records if r.name == "corvin.auth"]
    assert "x@example.com" in record.getMessage() and len(record.getMessage().splitlines()) == 1


def test_a_huge_email_is_not_kept(app_client, clock):
    fail(app_client, "x" * 500_000, 1)
    assert sum(len(key) for key in throttle.login_throttle._failures) < 2_000
