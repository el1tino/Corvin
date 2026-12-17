"""A password an admin chose is one-time: until its owner picks their own,
the API answers 403 and every dashboard page leads to the Account page."""

from conftest import PASSWORD, USERS, bearer
from sqlalchemy import select

from app.models import User

TEMP = "temporary-pass-2026"
OWN = "my-very-own-passphrase"
DAN = {"email": "dan@example.eu", "full_name": "Dan Developer", "role": "compliance", "password": TEMP}


def find(email):
    from app.database import get_session_factory

    db = get_session_factory()()
    try:
        return db.execute(select(User).where(User.email == email)).scalar_one()
    finally:
        db.close()


def add_dan(client):
    resp = client.post("/api/users", headers=bearer(client, "admin"), json=DAN)
    assert resp.status_code == 201
    client.cookies.clear()
    return resp.json()["id"]


def token(client, email, password):
    resp = client.post("/auth/token", data={"username": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_api_is_closed_until_the_user_picks_a_password(app_client):
    add_dan(app_client)
    issued = token(app_client, DAN["email"], TEMP)
    assert issued["must_change_password"] is True
    headers = {"Authorization": f"Bearer {issued['access_token']}"}
    app_client.cookies.clear()

    resp = app_client.get("/api/incidents", headers=headers)
    assert resp.status_code == 403 and "set by an admin" in resp.json()["detail"]
    assert app_client.get("/api/audit", headers=headers).status_code == 403
    me = app_client.get("/auth/me", headers=headers).json()
    assert me["must_change_password"] is True

    # The same password again doesn't count.
    same = app_client.post(
        "/auth/password", headers=headers, json={"current_password": TEMP, "new_password": TEMP}
    )
    assert same.status_code == 422 and "different" in same.json()["detail"]

    resp = app_client.post(
        "/auth/password", headers=headers, json={"current_password": TEMP, "new_password": OWN}
    )
    assert resp.status_code == 200
    fresh = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    assert app_client.get("/api/incidents", headers=fresh).status_code == 200
    assert app_client.get("/auth/me", headers=fresh).json()["must_change_password"] is False
    assert token(app_client, DAN["email"], OWN)["must_change_password"] is False
    assert find(DAN["email"]).must_change_password is False


def test_dashboard_leads_to_the_account_page_until_then(app_client):
    add_dan(app_client)
    resp = app_client.post(
        "/login", data={"username": DAN["email"], "password": TEMP}, follow_redirects=False
    )
    assert resp.headers["location"] == "/account"

    for path in ("/dashboard", "/audit", "/incidents/new", "/settings"):
        resp = app_client.get(path, follow_redirects=False)
        assert resp.status_code == 303 and resp.headers["location"] == "/account", path
    page = app_client.get("/account").text
    assert "An admin set your current password" in page
    assert "Choose your password" in page and "Temporary password" in page

    form = {"current_password": TEMP, "new_password": OWN, "confirm_password": OWN}
    assert app_client.post("/account/password", data=form, follow_redirects=False).status_code == 303
    assert app_client.get("/dashboard", follow_redirects=False).status_code == 200
    assert "An admin set your current password" not in app_client.get("/account").text

    # Logging out still works for someone who never changed it.
    add_dan_again = {**DAN, "email": "erin@example.eu", "full_name": "Erin Example"}
    app_client.post("/api/users", headers=bearer(app_client, "admin"), json=add_dan_again)
    app_client.cookies.clear()
    app_client.post("/login", data={"username": "erin@example.eu", "password": TEMP})
    assert app_client.post("/logout", follow_redirects=False).headers["location"] == "/login"


def test_admin_reset_makes_it_temporary_again_but_not_for_their_own(app_client):
    admin = bearer(app_client, "admin")
    analyst = find(USERS["analyst"][0])
    assert analyst.must_change_password is False  # existing accounts are unaffected

    resp = app_client.post(f"/api/users/{analyst.id}/password", headers=admin, json={"password": TEMP})
    assert resp.status_code == 204
    assert find(analyst.email).must_change_password is True
    assert token(app_client, analyst.email, TEMP)["must_change_password"] is True

    me = find(USERS["admin"][0])
    resp = app_client.post(
        f"/api/users/{me.id}/password", headers=admin, json={"password": "admins-own-new-pass"}
    )
    assert resp.status_code == 204
    assert find(me.email).must_change_password is False


def test_users_page_shows_who_still_has_a_temporary_password(app_client):
    add_dan(app_client)
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    html = app_client.get("/users").text
    row = html[html.index("Dan Developer") :].split("</tr>")[0]
    assert "temporary password" in row
    alice = html[html.index("Alice Analyst") :].split("</tr>")[0]
    assert "temporary password" not in alice


def test_command_line_admin_chose_their_own(app_client, monkeypatch):
    from scripts import create_admin

    monkeypatch.setenv("CORVIN_ADMIN_PASSWORD", TEMP)
    assert create_admin.main(["--email", "rita@example.eu", "--name", "Rita Root"]) == 0
    assert find("rita@example.eu").must_change_password is False
