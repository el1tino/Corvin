"""Signing out, a password change, a role change or a deactivation ends every
session the user has, browser cookies and API tokens alike. A copied token
must not outlive any of these."""

from conftest import PASSWORD, USERS, bearer

from app.auth.security import create_access_token

NEW_PASSWORD = "a-much-longer-passphrase"


def login(client, role):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303
    return client.cookies["corvin_session"]


def me(client, headers=None, cookie=None):
    client.cookies.clear()
    if cookie:
        client.cookies.set("corvin_session", cookie)
    return client.get("/auth/me", headers=headers or {}).status_code


def user_id(client, role):
    admin = bearer(client, "admin")
    return next(
        u["id"] for u in client.get("/api/users", headers=admin).json() if u["email"] == USERS[role][0]
    )


def test_api_logout_revokes_every_token_of_that_user(app_client):
    first = bearer(app_client, "analyst")
    second = bearer(app_client, "analyst")
    cookie = login(app_client, "analyst")
    other = bearer(app_client, "compliance")

    app_client.cookies.clear()
    assert app_client.post("/auth/logout", headers=first).json() == {"ok": True}

    assert me(app_client, headers=first) == 401
    assert me(app_client, headers=second) == 401
    assert me(app_client, cookie=cookie) == 401
    # Someone else's session is untouched, and signing in again works.
    assert me(app_client, headers=other) == 200
    assert me(app_client, headers=bearer(app_client, "analyst")) == 200


def test_dashboard_logout_revokes_a_copied_cookie(app_client):
    cookie = login(app_client, "analyst")
    resp = app_client.post("/logout", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"] == "/login"
    assert "corvin_session" not in app_client.cookies

    # The copied cookie no longer opens the dashboard...
    app_client.cookies.set("corvin_session", cookie)
    resp = app_client.get("/dashboard", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"].startswith("/login")
    # ...nor the API.
    assert me(app_client, cookie=cookie) == 401


def test_logout_with_a_dead_session_still_clears_the_cookie(app_client):
    for path, code in (("/auth/logout", 200), ("/logout", 303)):
        app_client.cookies.set("corvin_session", "not-a-token")
        resp = app_client.post(path, follow_redirects=False)
        assert resp.status_code == code
        cleared = resp.headers["set-cookie"]
        assert cleared.startswith('corvin_session=""') and "Max-Age=0" in cleared


def test_tokens_from_before_session_versions_still_work_until_a_logout(app_client):
    analyst = user_id(app_client, "analyst")
    legacy = {
        "Authorization": f"Bearer {create_access_token(subject=analyst, extra_claims={'role': 'analyst'})}"
    }
    assert me(app_client, headers=legacy) == 200
    app_client.post("/auth/logout", headers=bearer(app_client, "analyst"))
    assert me(app_client, headers=legacy) == 401


def test_changing_your_password_ends_other_sessions_but_keeps_you_signed_in(app_client):
    old = bearer(app_client, "analyst")
    cookie = login(app_client, "analyst")

    app_client.cookies.clear()
    resp = app_client.post(
        "/auth/password", headers=old, json={"current_password": PASSWORD, "new_password": NEW_PASSWORD}
    )
    assert resp.status_code == 200, resp.text
    fresh = {"Authorization": f"Bearer {resp.json()['access_token']}"}

    assert me(app_client, headers=old) == 401
    assert me(app_client, cookie=cookie) == 401
    assert me(app_client, headers=fresh) == 200
    assert (
        app_client.post(
            "/auth/token", data={"username": USERS["analyst"][0], "password": PASSWORD}
        ).status_code
        == 401
    )
    form = {"username": USERS["analyst"][0], "password": NEW_PASSWORD}
    assert app_client.post("/auth/token", data=form).status_code == 200


def test_password_change_needs_the_current_password_and_a_good_new_one(app_client):
    headers = bearer(app_client, "analyst")
    cases = [
        ({"current_password": "wrong", "new_password": NEW_PASSWORD}, "current password is not correct"),
        ({"current_password": PASSWORD, "new_password": "short"}, "at least 12 characters"),
        ({"current_password": PASSWORD, "new_password": USERS["analyst"][0]}, "email address"),
        ({"current_password": PASSWORD, "new_password": "é" * 40}, "at most 72 bytes"),
    ]
    for body, message in cases:
        resp = app_client.post("/auth/password", headers=headers, json=body)
        assert resp.status_code == 422 and message in resp.json()["detail"], body
    # Nothing changed, so the token still works.
    assert me(app_client, headers=headers) == 200


def test_account_page_password_change_reissues_this_browsers_cookie(app_client):
    old_cookie = login(app_client, "compliance")
    form = {"current_password": PASSWORD, "new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD}
    resp = app_client.post("/account/password", data=form, follow_redirects=False)
    assert resp.status_code == 303 and "Password%20changed" in resp.headers["location"]
    new_cookie = app_client.cookies["corvin_session"]
    assert new_cookie != old_cookie
    assert app_client.get("/account").status_code == 200
    assert me(app_client, cookie=old_cookie) == 401


def test_account_page_rejects_mismatched_or_wrong_passwords(app_client):
    login(app_client, "compliance")
    bad = [
        {
            "current_password": PASSWORD,
            "new_password": NEW_PASSWORD,
            "confirm_password": "something-else-entirely",
        },
        {"current_password": "wrong", "new_password": NEW_PASSWORD, "confirm_password": NEW_PASSWORD},
    ]
    for form in bad:
        resp = app_client.post("/account/password", data=form)
        assert resp.status_code == 422
        assert NEW_PASSWORD not in resp.text  # never echoed back
    assert "match" in app_client.post("/account/password", data=bad[0]).text


def test_admin_actions_end_the_targets_sessions(app_client):
    admin = bearer(app_client, "admin")
    target = user_id(app_client, "analyst")

    # A role change: the old token's role claim must not linger.
    token = bearer(app_client, "analyst")
    assert (
        app_client.patch(f"/api/users/{target}", headers=admin, json={"role": "compliance"}).status_code
        == 200
    )
    assert me(app_client, headers=token) == 401

    # A name-only change does not sign anyone out.
    token = bearer(app_client, "analyst")
    assert (
        app_client.patch(f"/api/users/{target}", headers=admin, json={"full_name": "Alice A."}).status_code
        == 200
    )
    assert me(app_client, headers=token) == 200

    # A password reset.
    resp = app_client.post(f"/api/users/{target}/password", headers=admin, json={"password": NEW_PASSWORD})
    assert resp.status_code == 204
    assert me(app_client, headers=token) == 401

    # A deactivation: neither old tokens nor the password work.
    form = {"username": USERS["analyst"][0], "password": NEW_PASSWORD}
    token = {"Authorization": f"Bearer {app_client.post('/auth/token', data=form).json()['access_token']}"}
    assert (
        app_client.patch(f"/api/users/{target}", headers=admin, json={"is_active": False}).status_code == 200
    )
    assert me(app_client, headers=token) == 401
    assert app_client.post("/auth/token", data=form).status_code == 401

    # Reactivating does not bring old tokens back.
    assert (
        app_client.patch(f"/api/users/{target}", headers=admin, json={"is_active": True}).status_code == 200
    )
    assert me(app_client, headers=token) == 401
    assert app_client.post("/auth/token", data=form).status_code == 200
