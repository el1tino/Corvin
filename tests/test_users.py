"""Managing accounts: the admin's Users pages and API, the rules that keep an
organisation from locking itself out, the audit trail, and the command
line for the first admin."""

import re

import pytest
from conftest import PASSWORD, USERS, bearer
from sqlalchemy import select

from app.audit.service import list_all_events, verify_full_trail
from app.models import AuditEvent, Role, User
from app.services import user_service
from app.services.user_service import UserError, UserExists

TEMP_PASSWORD = "temporary-pass-2026"
NEW_USER = {
    "email": "Dan@Example.com",
    "full_name": "Dan Developer",
    "role": "analyst",
    "password": TEMP_PASSWORD,
}


def login(client, role):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


def session():
    from app.database import get_session_factory

    return get_session_factory()()


def find(email):
    db = session()
    try:
        return db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    finally:
        db.close()


def events(prefix="user."):
    db = session()
    try:
        return [e for e in list_all_events(db) if e.event_type.startswith(prefix)]
    finally:
        db.close()


# --- API -----------------------------------------------------------------------


def test_only_admins_reach_the_users_api(app_client):
    for role in ("analyst", "compliance"):
        headers = bearer(app_client, role)
        assert app_client.get("/api/users", headers=headers).status_code == 403
        assert app_client.post("/api/users", headers=headers, json=NEW_USER).status_code == 403
    app_client.cookies.clear()
    assert app_client.get("/api/users").status_code == 401


def test_admin_creates_a_user_who_can_then_sign_in(app_client):
    admin = bearer(app_client, "admin")
    resp = app_client.post("/api/users", headers=admin, json=NEW_USER)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["email"] == "dan@example.com"  # stored lower-case
    assert body["role"] == "analyst" and body["is_active"] is True
    assert "password" not in body and "hashed_password" not in body

    # Any capitalisation of the address signs in.
    for email in ("dan@example.com", "DAN@example.COM", "  Dan@Example.com "):
        resp = app_client.post("/auth/token", data={"username": email, "password": TEMP_PASSWORD})
        assert resp.status_code == 200, email

    listed = [u["email"] for u in app_client.get("/api/users", headers=admin).json()]
    assert "dan@example.com" in listed and len(listed) == 4


def test_create_refuses_duplicates_and_weak_or_bad_input(app_client):
    admin = bearer(app_client, "admin")
    dup = app_client.post(
        "/api/users", headers=admin, json={**NEW_USER, "email": USERS["analyst"][0].upper()}
    )
    assert dup.status_code == 409 and "already exists" in dup.json()["detail"]

    bad = [
        ({"password": "short"}, "at least 12"),
        ({"password": "dan@example.com"}, "email address"),
        ({"email": "not-an-email"}, "valid email"),
        ({"full_name": "   "}, "name"),
    ]
    for change, message in bad:
        resp = app_client.post("/api/users", headers=admin, json={**NEW_USER, **change})
        assert resp.status_code == 422 and message in resp.json()["detail"], change
    assert app_client.post("/api/users", headers=admin, json={**NEW_USER, "role": "owner"}).status_code == 422
    assert find("dan@example.com") is None


def test_unknown_user_is_404(app_client):
    admin = bearer(app_client, "admin")
    assert app_client.patch("/api/users/nope", headers=admin, json={"full_name": "X"}).status_code == 404
    resp = app_client.post("/api/users/nope/password", headers=admin, json={"password": TEMP_PASSWORD})
    assert resp.status_code == 404


def test_the_last_active_admin_cannot_be_demoted_or_deactivated(app_client):
    admin = bearer(app_client, "admin")
    me_id = app_client.get("/auth/me", headers=admin).json()["id"]

    resp = app_client.patch(f"/api/users/{me_id}", headers=admin, json={"role": "analyst"})
    assert resp.status_code == 422 and "only active admin" in resp.json()["detail"]
    resp = app_client.patch(f"/api/users/{me_id}", headers=admin, json={"is_active": False})
    assert resp.status_code == 422 and "your own account" in resp.json()["detail"]

    # With a second admin, the first may step down.
    second = app_client.post("/api/users", headers=admin, json={**NEW_USER, "role": "admin"}).json()
    resp = app_client.patch(f"/api/users/{me_id}", headers=admin, json={"role": "compliance"})
    assert resp.status_code == 200 and resp.json()["role"] == "compliance"

    # The second, now the last admin, cannot step down in turn.
    form = {"username": second["email"], "password": TEMP_PASSWORD}
    second_headers = {
        "Authorization": f"Bearer {app_client.post('/auth/token', data=form).json()['access_token']}"
    }
    # (They choose their own password first: the admin set this one.)
    resp = app_client.post(
        "/auth/password",
        headers=second_headers,
        json={"current_password": TEMP_PASSWORD, "new_password": "second-admins-own-pass"},
    )
    second_headers = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    resp = app_client.patch(f"/api/users/{second['id']}", headers=second_headers, json={"role": "analyst"})
    assert resp.status_code == 422 and "only active admin" in resp.json()["detail"]


def test_a_refused_patch_saves_nothing(app_client):
    admin = bearer(app_client, "admin")
    me_id = app_client.get("/auth/me", headers=admin).json()["id"]
    resp = app_client.patch(
        f"/api/users/{me_id}", headers=admin, json={"full_name": "Renamed", "is_active": False}
    )
    assert resp.status_code == 422
    assert find(USERS["admin"][0]).full_name == "Ada Admin"
    assert events() == []
    # And the admin is still signed in.
    assert app_client.get("/auth/me", headers=admin).status_code == 200


def test_every_change_is_audited_without_passwords(app_client):
    admin = bearer(app_client, "admin")
    dan = app_client.post("/api/users", headers=admin, json=NEW_USER).json()
    app_client.patch(
        f"/api/users/{dan['id']}", headers=admin, json={"role": "compliance", "full_name": "Dan D."}
    )
    app_client.post(f"/api/users/{dan['id']}/password", headers=admin, json={"password": "another-temp-pass"})
    app_client.patch(f"/api/users/{dan['id']}", headers=admin, json={"is_active": False})
    app_client.patch(f"/api/users/{dan['id']}", headers=admin, json={"is_active": True})
    dan_headers = app_client.post(
        "/auth/token", data={"username": "dan@example.com", "password": "another-temp-pass"}
    )
    token = dan_headers.json()["access_token"]
    app_client.post(
        "/auth/password",
        headers={"Authorization": f"Bearer {token}"},
        json={"current_password": "another-temp-pass", "new_password": "dans-own-passphrase"},
    )

    trail = events()
    assert [e.event_type for e in trail] == [
        "user.created",
        "user.updated",
        "user.password_reset",
        "user.deactivated",
        "user.reactivated",
        "user.password_changed",
    ]
    assert trail[0].actor_label.startswith("Ada Admin")
    assert trail[1].payload["changes"]["role"] == {"from": "analyst", "to": "compliance"}
    assert trail[-1].actor_label.startswith("Dan D.")
    for event in trail:
        text = f"{event.summary} {event.payload}"
        for secret in (TEMP_PASSWORD, "another-temp-pass", "dans-own-passphrase"):
            assert secret not in text
        assert event.incident_id is None

    db = session()
    try:
        assert verify_full_trail(db).ok
    finally:
        db.close()


def test_a_no_op_update_writes_no_event(app_client):
    admin = bearer(app_client, "admin")
    target = find(USERS["analyst"][0])
    resp = app_client.patch(f"/api/users/{target.id}", headers=admin, json={"full_name": target.full_name})
    assert resp.status_code == 200
    assert (
        app_client.patch(f"/api/users/{target.id}", headers=admin, json={"is_active": True}).status_code
        == 200
    )
    assert events() == []


# --- pages -----------------------------------------------------------------------


def test_users_pages_are_admin_only(app_client):
    target = find(USERS["admin"][0])
    login(app_client, "compliance")
    for method, path in (
        ("get", "/users"),
        ("post", "/users"),
        ("get", f"/users/{target.id}"),
        ("post", f"/users/{target.id}"),
        ("post", f"/users/{target.id}/active"),
        ("post", f"/users/{target.id}/password"),
    ):
        resp = getattr(app_client, method)(path, follow_redirects=False)
        assert resp.status_code == 303, path
        assert resp.headers["location"].startswith("/dashboard?err=Only%20an%20admin"), path


def test_users_page_lists_accounts_and_adds_one(app_client):
    login(app_client, "admin")
    html = app_client.get("/users").text
    assert "<h1>Users</h1>" in html
    for email, name, _ in USERS.values():
        assert email in html and name in html
    assert "(you)" in html

    form = {k: v for k, v in NEW_USER.items()}
    resp = app_client.post("/users", data=form, follow_redirects=False)
    assert resp.status_code == 303 and "Added%20Dan%20Developer" in resp.headers["location"]
    assert find("dan@example.com").role is Role.ANALYST


def test_add_user_errors_keep_the_form_but_never_the_password(app_client):
    login(app_client, "admin")
    resp = app_client.post("/users", data={**NEW_USER, "password": "short-pass"})
    assert resp.status_code == 422
    assert "at least 12" in resp.text
    assert 'value="Dan@Example.com"' in resp.text and 'value="Dan Developer"' in resp.text
    assert "short-pass" not in resp.text

    resp = app_client.post("/users", data={**NEW_USER, "role": "owner"})
    assert resp.status_code == 422 and "Choose a role" in resp.text


def test_edit_page_changes_role_resets_password_and_deactivates(app_client):
    login(app_client, "admin")
    target = find(USERS["analyst"][0])
    page = app_client.get(f"/users/{target.id}").text
    assert "Alice Analyst" in page and "Deactivate Alice Analyst" in page

    resp = app_client.post(
        f"/users/{target.id}",
        data={"full_name": "Alice Analyst", "role": "compliance"},
        follow_redirects=False,
    )
    assert "sessions%20were%20ended" in resp.headers["location"]
    assert find(target.email).role is Role.COMPLIANCE
    resp = app_client.post(
        f"/users/{target.id}",
        data={"full_name": "Alice Analyst", "role": "compliance"},
        follow_redirects=False,
    )
    assert "No%20changes" in resp.headers["location"]

    resp = app_client.post(f"/users/{target.id}/password", data={"new_password": "x"})
    assert resp.status_code == 422 and "at least 12" in resp.text
    resp = app_client.post(
        f"/users/{target.id}/password", data={"new_password": TEMP_PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303 and "Password%20reset" in resp.headers["location"]

    resp = app_client.post(f"/users/{target.id}/active", data={"active": "false"}, follow_redirects=False)
    assert "Deactivated" in resp.headers["location"]
    assert find(target.email).is_active is False
    page = app_client.get(f"/users/{target.id}").text
    assert "Reactivate" in page
    assert "row-inactive" in app_client.get("/users").text

    resp = app_client.post(f"/users/{target.id}/active", data={"active": "true"}, follow_redirects=False)
    assert "Reactivated" in resp.headers["location"]
    assert find(target.email).is_active is True


def test_an_admin_cannot_deactivate_themselves_from_the_page(app_client):
    login(app_client, "admin")
    me = find(USERS["admin"][0])
    page = app_client.get(f"/users/{me.id}").text
    assert re.search(r'<button class="btn danger" type="submit" disabled', page)
    assert "You can't deactivate your own account." in page
    resp = app_client.post(f"/users/{me.id}/active", data={"active": "false"})
    assert resp.status_code == 422
    assert find(me.email).is_active is True


def test_stepping_down_as_admin_keeps_you_signed_in_with_the_new_role(app_client):
    admin = bearer(app_client, "admin")
    app_client.post("/api/users", headers=admin, json={**NEW_USER, "role": "admin"})
    login(app_client, "admin")
    me = find(USERS["admin"][0])
    resp = app_client.post(
        f"/users/{me.id}", data={"full_name": me.full_name, "role": "compliance"}, follow_redirects=False
    )
    assert resp.status_code == 303 and resp.headers["location"].startswith("/dashboard?msg=Your%20role")
    # Still signed in, now without the Users page.
    assert app_client.get("/dashboard").status_code == 200
    assert app_client.get("/users", follow_redirects=False).headers["location"].startswith("/dashboard?err=")


def test_unknown_user_page_redirects(app_client):
    login(app_client, "admin")
    resp = app_client.get("/users/nope", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"].startswith(
        "/users?err=User%20not%20found&sig="
    )


def test_every_role_has_an_account_page_and_chip_link(app_client):
    for role in USERS:
        login(app_client, role)
        html = app_client.get("/account").text
        assert "<h1>Your account</h1>" in html and USERS[role][0] in html
        assert 'class="user-chip" href="/account"' in app_client.get("/dashboard").text


# --- service ---------------------------------------------------------------------


def test_service_rules(db_session):
    admin = user_service.create_user(
        db_session,
        email="root@example.com",
        full_name="Root",
        role=Role.ADMIN,
        password=TEMP_PASSWORD,
        actor=None,
    )
    created = db_session.execute(select(AuditEvent)).scalar_one()
    assert created.actor_label == "system (command line)" and created.actor_id is None
    with pytest.raises(UserExists):
        user_service.create_user(
            db_session,
            email="ROOT@example.com",
            full_name="R",
            role=Role.ADMIN,
            password=TEMP_PASSWORD,
            actor=None,
        )
    with pytest.raises(UserError, match="only active admin"):
        user_service.update_user(db_session, admin, full_name="Root", role=Role.ANALYST, actor=admin)
    assert admin.session_version == 0
    assert user_service.set_active(db_session, admin, True, actor=admin) is False


# --- command line ----------------------------------------------------------------


def test_create_admin_command(app_client, monkeypatch, capsys):
    from scripts import create_admin

    monkeypatch.setenv("CORVIN_ADMIN_PASSWORD", TEMP_PASSWORD)
    assert create_admin.main(["--email", "Root@Example.eu", "--name", "Rita Root"]) == 0
    assert "Created admin root@example.eu" in capsys.readouterr().out
    user = find("root@example.eu")
    assert user.role is Role.ADMIN and user.is_active
    assert (
        app_client.post(
            "/auth/token", data={"username": "root@example.eu", "password": TEMP_PASSWORD}
        ).status_code
        == 200
    )

    assert create_admin.main(["--email", "root@example.eu", "--name", "Again"]) == 1
    assert "already exists" in capsys.readouterr().err

    monkeypatch.setenv("CORVIN_ADMIN_PASSWORD", "short")
    assert create_admin.main(["--email", "other@example.eu", "--name", "Other"]) == 1
    assert "at least 12" in capsys.readouterr().err


def test_create_admin_prompts_twice_without_the_env_var(app_client, monkeypatch, capsys):
    from scripts import create_admin

    monkeypatch.delenv("CORVIN_ADMIN_PASSWORD", raising=False)
    answers = iter([TEMP_PASSWORD, "something-different"])
    monkeypatch.setattr(create_admin.getpass, "getpass", lambda prompt: next(answers))
    assert create_admin.main(["--email", "root@example.eu", "--name", "Rita Root"]) == 1
    assert "don't match" in capsys.readouterr().err
    assert find("root@example.eu") is None

    answers = iter([TEMP_PASSWORD, TEMP_PASSWORD])
    assert create_admin.main(["--email", "root@example.eu", "--name", "Rita Root"]) == 0
