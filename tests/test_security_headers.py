"""Every response carries the browser security headers (app/security_headers.py),
and the templates stay compatible with the strict Content-Security-Policy:
no inline scripts, event-handler attributes or style attributes."""

import re
from pathlib import Path

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, post_webhook
from starlette.datastructures import MutableHeaders

from app.security_headers import (
    API_DOCS_CONTENT_SECURITY_POLICY,
    CONTENT_SECURITY_POLICY,
    HSTS,
    apply_security_headers,
)

TEMPLATES = Path(__file__).resolve().parent.parent / "app" / "templates"


def assert_hardened(resp, *, policy=CONTENT_SECURITY_POLICY):
    h = resp.headers
    assert h["content-security-policy"] == policy
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "same-origin"
    assert h["cross-origin-opener-policy"] == "same-origin"
    assert "camera=()" in h["permissions-policy"]


def test_the_strict_policy_allows_only_corvin_itself():
    directives = dict(d.split(" ", 1) for d in CONTENT_SECURITY_POLICY.split("; "))
    for name in ("default-src", "script-src", "style-src", "img-src", "font-src", "connect-src"):
        assert directives[name] == "'self'", name
    assert directives["object-src"] == "'none'"
    assert directives["base-uri"] == "'none'"
    assert directives["form-action"] == "'self'"
    assert "unsafe-inline" not in CONTENT_SECURITY_POLICY


def test_pages_api_and_errors_all_carry_the_headers(app_client):
    incident_id = post_webhook(app_client, DEMO_WEBHOOK_PAYLOAD)["id"]

    for resp in (
        app_client.get("/login"),
        app_client.get("/dashboard", follow_redirects=False),  # 303 to /login
        app_client.get("/healthz"),
        app_client.get("/api/incidents"),  # 401
        app_client.post("/webhook/incidents", json={}),  # 401, wrong token
        app_client.post("/login", data={}, headers={"Origin": "https://evil.example"}),  # cross-site refusal
    ):
        assert_hardened(resp)
        assert resp.headers["cache-control"] == "no-store"

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    for path in ("/dashboard", f"/incidents/{incident_id}", "/incidents/new", "/audit", "/account"):
        resp = app_client.get(path)
        assert resp.status_code == 200, path
        assert_hardened(resp)
        assert resp.headers["cache-control"] == "no-store"


def test_static_files_stay_cacheable(app_client):
    resp = app_client.get("/static/style.css")
    assert resp.status_code == 200
    assert_hardened(resp)
    assert "no-store" not in resp.headers.get("cache-control", "")


@pytest.mark.parametrize("path", ["/docs", "/redoc"])
def test_api_docs_get_their_own_policy_and_still_cannot_be_framed(app_client, path):
    resp = app_client.get(path)
    assert resp.status_code == 200
    assert_hardened(resp, policy=API_DOCS_CONTENT_SECURITY_POLICY)


def test_hsts_only_in_production():
    headers = MutableHeaders()
    apply_security_headers(headers, "/dashboard", production=False)
    assert "strict-transport-security" not in headers

    headers = MutableHeaders()
    apply_security_headers(headers, "/dashboard", production=True)
    assert headers["strict-transport-security"] == HSTS


def test_a_header_a_route_set_itself_is_kept():
    headers = MutableHeaders({"Cache-Control": "private, max-age=60"})
    apply_security_headers(headers, "/x", production=False)
    assert headers["cache-control"] == "private, max-age=60"


@pytest.mark.parametrize("template", sorted(TEMPLATES.glob("*.html")), ids=lambda p: p.name)
def test_templates_have_no_inline_script_or_style(template):
    html = template.read_text()
    assert not re.search(r"\sstyle\s*=", html), 'use a class in style.css instead of style=""'
    assert not re.search(r"\son[a-z]+\s*=", html), 'use app.js instead of an on...="" attribute'
    for tag in re.findall(r"<script\b[^>]*>", html):
        assert "src=" in tag, f"inline <script> in {template.name}"
    assert "<style" not in html


def test_confirm_dialogs_come_from_the_static_script(app_client):
    script = app_client.get("/static/app.js")
    assert script.status_code == 200
    assert "data" in script.text and "confirm" in script.text
    base = (TEMPLATES / "base.html").read_text()
    assert '<script src="/static/app.js" defer></script>' in base
    detail = (TEMPLATES / "incident_detail.html").read_text()
    assert detail.count("data-confirm=") == 3  # close, close with an exception, record as submitted
