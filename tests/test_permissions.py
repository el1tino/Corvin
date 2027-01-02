"""One permission policy for the JSON API and the dashboard (brief item C5).

The route walk below fails the build when a route declares no action from
app/services/permissions.py (unless it is on the short public list, with the
reason), and calls every route as every role to check that each is refused
exactly when the policy says so.
"""

from __future__ import annotations

import re
from urllib.parse import quote

import pytest
from conftest import PASSWORD, USERS, bearer, classify_and_confirm, post_webhook
from fastapi.routing import APIRoute

from app.auth.security import SESSION_COOKIE
from app.models import Role
from app.services import draft_service, permissions
from app.services.permissions import POLICY, Action, PermissionDenied

# Routes no user permission applies to, and why.
PUBLIC = {
    ("POST", "/auth/token"): "signing in",
    ("POST", "/auth/logout"): "signing out works without a valid session",
    ("POST", "/webhook/incidents"): "authenticated by its source's signature, not a user",
    ("GET", "/login"): "the sign-in page",
    ("POST", "/login"): "signing in",
    ("POST", "/logout"): "signing out works without a valid session",
    ("GET", "/"): "sends you to the dashboard or the sign-in page",
    ("GET", "/healthz"): "load balancer health check",
    ("GET", "/api/audit/verifier/export"): "authenticated by the independent verifier's token, not a user",
}
JSON_PREFIXES = ("/api/", "/auth/", "/webhook/")


def _all_routes():
    from app.main import app

    def walk(routes):
        for route in routes:
            if isinstance(route, APIRoute):
                yield route
            elif hasattr(route, "original_router"):  # an included router (FastAPI wraps them)
                yield from walk(route.original_router.routes)

    return [(method, r.path, r) for r in walk(app.routes) for method in sorted(r.methods - {"HEAD"})]


def _declared_actions(dependant) -> set[Action]:
    found = set()
    for dep in dependant.dependencies:
        action = getattr(dep.call, "corvin_action", None)
        if action is not None:
            found.add(action)
        found |= _declared_actions(dep)
    return found


def test_every_action_has_a_rule():
    assert set(POLICY) == set(Action)


def test_every_route_declares_one_action_or_is_public():
    routes = _all_routes()
    assert len(routes) > 50, "the route walk found too few routes; has FastAPI changed how routers nest?"
    undeclared = []
    for method, path, route in routes:
        actions = _declared_actions(route.dependant)
        if (method, path) in PUBLIC:
            assert not actions, f"{method} {path} is listed as public but declares {actions}"
        elif len(actions) != 1:
            undeclared.append(f"{method} {path}: {sorted(actions) or 'no action'}")
    assert not undeclared, "Routes without exactly one policy action:\n" + "\n".join(undeclared)
    assert set(PUBLIC) <= {(m, p) for m, p, _ in routes}, "a public entry names a route that no longer exists"


@pytest.fixture()
def world(app_client):
    """One incident with a confirmed classification and a draft, a user the
    admin routes can act on, and a token per role."""
    compliance = bearer(app_client, "compliance")
    incident_id = post_webhook(app_client)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    ).json()
    target = app_client.post(
        "/api/users",
        json={
            "email": "target@example.com",
            "full_name": "Target",
            "role": "analyst",
            "password": "Temporary-pass-1",
        },
        headers=bearer(app_client, "admin"),
    ).json()
    tokens = {role: bearer(app_client, role)["Authorization"].removeprefix("Bearer ") for role in USERS}
    # No check exists: an allowed role gets "not found", which is not a refusal.
    approval_id = "00000000-0000-0000-0000-000000000000"
    return {
        "incident_id": incident_id,
        "draft_id": draft["id"],
        "user_id": target["id"],
        "approval_id": approval_id,
        "tokens": tokens,
    }


def _refused(resp, path: str, action: Action) -> bool:
    message = permissions.denial_message(action)
    if path.startswith(JSON_PREFIXES):
        return resp.status_code == 403 and resp.json().get("detail") == message
    where = resp.headers.get("location", "")
    return resp.status_code == 303 and where.startswith(f"/dashboard?err={quote(message, safe='')}&sig=")


def test_every_route_answers_each_role_as_the_policy_says(app_client, world):
    app_client.cookies.clear()
    wrong = []
    for method, path, route in _all_routes():
        if (method, path) in PUBLIC:
            continue
        [action] = _declared_actions(route.dependant)
        url = path.format(**{k: world[k] for k in ("incident_id", "draft_id", "user_id", "approval_id")})
        for role, token in world["tokens"].items():
            if path.startswith(JSON_PREFIXES):
                auth = {"Authorization": f"Bearer {token}"}
            else:
                auth = {"Cookie": f"{SESSION_COOKIE}={token}"}
            resp = app_client.request(method, url, headers=auth, follow_redirects=False)
            expected = not permissions.allowed(Role(role), action)
            if _refused(resp, path, action) != expected:
                wrong.append(f"{method} {path} as {role}: {resp.status_code}, expected refused={expected}")
    assert not wrong, "\n".join(wrong)


def test_a_stranger_gets_the_same_answer_whether_or_not_an_id_exists(app_client, world):
    app_client.cookies.clear()
    names = ("incident_id", "draft_id", "user_id", "approval_id")
    nothing = "11111111-1111-1111-1111-111111111111"
    for method, path, _ in _all_routes():
        if (method, path) in PUBLIC or "{" not in path:
            continue
        answers = []
        for ids in ({k: world[k] for k in names}, dict.fromkeys(names, nothing)):
            resp = app_client.request(method, path.format(**ids), follow_redirects=False)
            where = resp.headers.get("location", "").split("?")[0]
            answers.append((resp.status_code, where))
        assert answers in ([(401, "")] * 2, [(303, "/login")] * 2), f"{method} {path}: {answers}"


def test_services_refuse_on_their_own(app_client, world):
    """The service checks too, so a script or job cannot skip the policy."""
    from app.database import get_session_factory
    from app.models import Draft, User

    with get_session_factory()() as db:
        analyst = db.query(User).filter_by(email=USERS["analyst"][0]).one()
        draft = db.get(Draft, world["draft_id"])
        with pytest.raises(PermissionDenied, match="Only compliance and admin users can record"):
            draft_service.mark_draft_submitted(db, draft, actor=analyst)
        assert draft.submitted_at is None


def test_messages_name_who_may_act():
    assert permissions.denial_message(Action.MANAGE_USERS) == "Only an admin can manage users"
    assert (
        permissions.denial_message(Action.VIEW_AUDIT_TRAIL)
        == "Only compliance and admin users can open the audit trail"
    )


def test_analyst_page_offers_no_drafting_buttons(app_client, world):
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{world['incident_id']}").text
    assert "Only a compliance or admin user can draft" in page
    drafts = f"/incidents/{world['incident_id']}/drafts"
    for action in ("/submitted", "/export", "/edit", "/approve", "/authority-answer"):
        assert re.search(re.escape(drafts) + r"/[^\"]+" + re.escape(action), page) is None, action
    assert f'action="{drafts}"' not in page
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{world['incident_id']}").text
    # Recording it as sent is offered once the text is approved (brief item H1).
    for action in ("/export", "/edit"):
        assert re.search(re.escape(drafts) + r"/[^\"]+" + re.escape(action), page), action
