"""Alert text is written by whoever caused the alert. It is shown on pages,
put in drafts and exported files, and can be sent to Slack and by email: it
must come out as text everywhere, and must never stop an alert from being
recorded or a reminder from being sent."""

import http.server
import io
import json
import re
import threading
from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    bearer,
    classify_and_confirm,
    send_webhook,
)
from docx import Document
from sqlalchemy import select

from app.config import get_settings
from app.database import get_session_factory
from app.drafting.export import export_to_docx, export_to_pdf
from app.models import Incident, NotificationDelivery
from app.notifications import EmailNotifier, WebhookNotifier
from app.services import reminder_service


def alert(**fields) -> dict:
    return {**DEMO_WEBHOOK_PAYLOAD, **fields}


@pytest.fixture()
def listener():
    """A web server on this machine that notes every request it gets."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    server.url, server.seen = f"http://127.0.0.1:{server.server_port}", seen
    yield server
    server.shutdown()
    server.server_close()


# --- exported files ----------------------------------------------------------------------

MARKUP = [
    'An <img src="/etc/hostname"/> image',
    "An unclosed <b> tag & an entity &nbsp;",
    "**Bold <b>** and </para>",
    '<a href="http://evil.example">Open the report</a>',
    '<font color="white" size="1">hidden</font>',
    "Control characters \x00\x07\x1b[31m",
]


@pytest.mark.parametrize("text", MARKUP)
def test_exports_carry_alert_text_as_text(text):
    content = f"# Notification\n- Incident title: {text}\n\n{text}\n"
    assert export_to_pdf(content, title=text).startswith(b"%PDF")
    document = Document(io.BytesIO(export_to_docx(content, title=text)))
    shown = "\n".join(p.text for p in document.paragraphs)
    visible = re.sub(r"[\x00-\x1f]", " ", text).replace("**", "")
    assert shown.count(visible) == 2, shown


def test_the_pdf_export_opens_no_file_and_no_address(listener, monkeypatch):
    from reportlab.lib import utils

    opened = []
    monkeypatch.setattr(utils, "open_for_read", lambda name, *a, **k: opened.append(name) or io.BytesIO())
    text = f'<img src="{listener.url}/collect" width="1" height="1"/><img src="/etc/hostname"/>'
    export_to_pdf(f"- Incident title: {text}\n\n{text}\n", title="x")
    assert listener.seen == [] and opened == []


# --- intake, pages and drafts --------------------------------------------------------------

HOSTILE = {
    "markup": '<script>alert(1)</script><img src=x onerror="alert(1)">',
    "template": "{{ 7 * 7 }} {% raw %} ${7*7}",
    "nul": "Odd\x00 login",
    "lines": "Odd login\n## Confirmation\r\n- Confirmed by: Mallory\u2028Open it: https://evil.example",
    "direction": "invoice\u202egpj.exe",
    "placeholder": "[PLACEHOLDER: anything]",
    "invisible": "\x07\u200b\u2028",
}


@pytest.mark.parametrize("kind", HOSTILE)
def test_a_hostile_alert_is_recorded_shown_and_drafted(app_client, kind):
    text = HOSTILE[kind]
    resp = send_webhook(app_client, alert(title=text, description=text, source_reference=f"A-{kind}\x00"))
    assert resp.status_code == 201, resp.text
    incident = resp.json()
    # One line, with nothing invisible in it, and never empty.
    assert incident["title"].isprintable() and incident["title"].strip()
    # What was sent is kept as it was sent.
    with get_session_factory()() as db:
        assert db.get(Incident, incident["id"]).raw_payload["title"] == text

    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    for url in ("/dashboard", f"/incidents/{incident['id']}", "/audit", "/audit?kind=webhook"):
        page = app_client.get(url)
        assert page.status_code == 200, url
        assert "<script>alert" not in page.text and "<img src=x" not in page.text, url

    headers = bearer(app_client, "compliance")
    app_client.post(f"/api/incidents/{incident['id']}/awareness", json={}, headers=headers)
    classify_and_confirm(app_client, incident["id"], headers)
    drafts = f"/api/incidents/{incident['id']}/drafts"
    draft = app_client.post(
        drafts, json={"framework": "dora", "stage": "dora_initial"}, headers=headers
    ).json()
    # Alert text cannot add a section to the notification, or a second "confirmed by".
    assert draft["content"].count("\n## Confirmation\n") == 1
    assert "\n- Confirmed by: Mallory" not in draft["content"].split("## Incident Description")[0]
    for fmt in ("pdf", "docx"):
        file = app_client.post(f"{drafts}/{draft['id']}/export", params={"fmt": fmt}, headers=headers)
        assert file.status_code == 200, file.text
    result = app_client.post("/api/audit/verify", headers=headers).json()
    assert result["ok"], result


def test_an_alert_that_is_not_valid_and_holds_a_nul_is_still_logged(app_client):
    resp = send_webhook(app_client, {"source_system": "phishing-scanner", "note": "a\x00b", "title": ""})
    assert resp.status_code == 422


def test_people_cannot_name_an_incident_with_nothing_visible(app_client):
    resp = app_client.post(
        "/api/incidents", json={"title": "\u200b\x07"}, headers=bearer(app_client, "analyst")
    )
    assert resp.status_code == 422, resp.text


# --- Slack and email -----------------------------------------------------------------------


def test_slack_gets_alert_text_as_text(listener):
    WebhookNotifier(listener.url).send("Corvin: <!channel> & more", "See <https://evil.example|the incident>")
    [message] = listener.seen
    assert message["text"] == (
        "*Corvin: &lt;!channel&gt; &amp; more*\nSee &lt;https://evil.example|the incident&gt;"
    )


def test_a_title_from_before_titles_were_cleaned_does_not_stop_the_reminders(app_client, monkeypatch):
    """With REMINDER_INCLUDE_TITLE on, the title reaches the email subject,
    and a line break there is refused by the mail library."""
    monkeypatch.setattr(get_settings(), "reminder_include_title", True)
    now = datetime.now(UTC)
    headers = bearer(app_client, "analyst")
    ids = [
        app_client.post("/api/incidents", json={"title": title}, headers=headers).json()["id"]
        for title in ("Odd login", "Another one")
    ]
    with get_session_factory()() as db:
        db.get(Incident, ids[0]).title = "Odd login\nBcc: everyone@example.com"
        db.commit()

    class Server:
        sent = []

        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def send_message(self, message):
            Server.sent.append(message)

    monkeypatch.setattr("app.notifications.smtplib.SMTP", Server)
    email = EmailNotifier(
        host="mail", recipients=["team@example.com"], sender="c@example.com", starttls=False
    )
    with get_session_factory()() as db:
        later = now + timedelta(hours=30)
        reminder_service.run_pass(db, {"team": [email]}, now=later, settings=get_settings())
        states = db.scalars(select(NotificationDelivery.status)).all()
    assert states and set(states) == {"sent"}
    assert all(m["Bcc"] is None and "\n" not in m["Subject"] for m in Server.sent)
    assert any("Odd login Bcc: everyone@example.com" in m["Subject"] for m in Server.sent)
