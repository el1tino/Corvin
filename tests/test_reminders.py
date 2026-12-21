"""Deadline reminders: what is due, delivery, once-only, privacy, and the
channels themselves. tests/test_reliable_reminders.py covers retries,
dead letters, acknowledgement, escalation, leases and the heartbeat (H3)."""

import json
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import approve_checks, bearer, classify_and_confirm, post_webhook, send_draft, tamper
from sqlalchemy import delete

from app.config import Settings
from app.notifications import EmailNotifier, NotificationFailed, WebhookNotifier, build_notifiers
from app.services import clock_service, incident_service, reminder_service


class FakeChannel:
    def __init__(self, name="fake", fail=False):
        self.name, self.fail, self.sent = name, fail, []

    def send(self, subject, text):
        if self.fail:
            raise NotificationFailed("down")
        self.sent.append((subject, text))


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    session = get_session_factory()()
    yield session
    session.close()


@pytest.fixture()
def incident_id(app_client):
    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], bearer(app_client, "compliance"))
    return incident["id"]


def outstanding(db, incident_id):
    from app.models import Incident

    db.expire_all()
    incident = db.get(Incident, incident_id)
    clocks = clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident))
    return clock_service.outstanding_deadlines(incident, clocks)


def send(db, channels, now, **settings):
    return reminder_service.send_due_reminders(db, channels, now=now, settings=Settings(**settings))


def reminder_events(db):
    from app.audit.service import list_all_events

    return [e for e in list_all_events(db) if e.event_type == "reminder.sent"]


# --- what is due, and once only ------------------------------------------------------


def test_reminds_once_when_a_deadline_is_close(db, incident_id):
    deadlines = outstanding(db, incident_id)
    first_due = deadlines[0].deadline.due_at
    now = first_due - timedelta(hours=1)
    expected = [d for d in deadlines if now < d.deadline.due_at <= now + timedelta(hours=2)]
    channel = FakeChannel()

    sent = send(db, [channel], now)
    assert len(sent) == len(channel.sent) == len(expected) >= 1
    subject, text = channel.sent[0]
    first = deadlines[0]
    assert subject == f"Corvin: {first.framework.upper()} {first.deadline.label.lower()} due in 1h"
    assert f"/incidents/{incident_id}" in text

    events = reminder_events(db)
    assert len(events) == len(expected) and events[0].incident_id == incident_id
    assert events[0].payload["kind"] == "due_2h" and events[0].payload["channels"] == ["fake"]

    # The next pass, a minute later, sends nothing new.
    assert send(db, [channel], now + timedelta(minutes=1)) == []
    assert len(channel.sent) == len(expected)


def test_a_passed_deadline_gets_its_own_overdue_reminder(db, incident_id):
    first = outstanding(db, incident_id)[0]
    channel = FakeChannel()
    send(db, [channel], first.deadline.due_at - timedelta(minutes=30))
    send(db, [channel], first.deadline.due_at + timedelta(minutes=30))
    send(db, [channel], first.deadline.due_at + timedelta(hours=1))

    about_first = [
        s for s, _ in channel.sent if first.deadline.label.lower() in s and first.framework.upper() in s
    ]
    assert about_first == [
        f"Corvin: {first.framework.upper()} {first.deadline.label.lower()} due in 30m",
        f"Corvin: {first.framework.upper()} {first.deadline.label.lower()} overdue by 30m",
    ]


def test_nothing_is_sent_before_the_first_stage(db, incident_id):
    first_due = outstanding(db, incident_id)[0].deadline.due_at
    channel = FakeChannel()
    assert send(db, [channel], first_due - timedelta(hours=3), reminder_stages="2h,overdue") == []
    assert send(db, [channel], first_due - timedelta(hours=3), reminder_stages="4h,overdue") != []


def test_a_submitted_notification_is_never_reminded_about(app_client, db, incident_id):
    first = outstanding(db, incident_id)[0]
    headers = bearer(app_client, "compliance")
    url = f"/api/incidents/{incident_id}/drafts"
    draft = app_client.post(
        url, json={"framework": first.framework, "stage": first.stage}, headers=headers
    ).json()
    resp = send_draft(app_client, incident_id, draft["id"], headers)
    assert resp.status_code == 200, resp.text
    approve_checks(app_client, incident_id)  # a second person checks the submission (C6)

    channel = FakeChannel()
    send(db, [channel], first.deadline.due_at + timedelta(hours=1))
    assert not any(
        first.framework.upper() in s and first.deadline.label.lower() in s for s, _ in channel.sent
    )


def test_open_deadlines_survive_a_close_attempt_and_unconfirmed_incidents_get_none(
    app_client, db, incident_id
):
    far_future = outstanding(db, incident_id)[-1].deadline.due_at + timedelta(days=30)
    # Closing with deadlines open is refused (C4), so their reminders go on.
    closing = app_client.post(f"/api/incidents/{incident_id}/close", headers=bearer(app_client, "compliance"))
    assert closing.status_code == 409
    unconfirmed = post_webhook(app_client, {**_payload(), "source_reference": "PS-0002"})
    app_client.post(f"/api/incidents/{unconfirmed['id']}/classify", headers=bearer(app_client, "compliance"))

    channel = FakeChannel()
    send(db, [channel], far_future)
    # The unconfirmed one gets no deadline reminder, only "classification not
    # confirmed" (tests/test_signoff_reminders.py).
    about_unconfirmed = [s for s, text in channel.sent if unconfirmed["id"] in text]
    assert [s.split(",")[0] for s in about_unconfirmed] == ["Corvin: classification not confirmed"]
    about_confirmed = [s for s, text in channel.sent if incident_id in text]
    assert about_confirmed and all("overdue" in s for s in about_confirmed)


def _payload():
    from conftest import DEMO_WEBHOOK_PAYLOAD

    return dict(DEMO_WEBHOOK_PAYLOAD)


# --- delivery failures -------------------------------------------------------------


def test_a_failed_delivery_is_retried_after_a_backoff(db, incident_id):
    now = outstanding(db, incident_id)[0].deadline.due_at - timedelta(hours=1)
    assert send(db, [FakeChannel(fail=True)], now) == []
    assert reminder_events(db) == []

    working = FakeChannel()
    assert send(db, [working], now) == [] and not working.sent  # too soon to try again
    assert send(db, [working], now + timedelta(minutes=1)) and working.sent


def test_each_channel_is_recorded_on_its_own(db, incident_id):
    """A working channel no longer counts as sent for all (brief item H3):
    the failed one waits for its retry."""
    from app.models import NotificationDelivery

    now = outstanding(db, incident_id)[0].deadline.due_at - timedelta(hours=1)
    send(db, [FakeChannel("email", fail=True), FakeChannel("webhook")], now)
    assert {tuple(e.payload["channels"]) for e in reminder_events(db)} == {("webhook",)}
    statuses = {d.channel: d.status for d in db.query(NotificationDelivery)}
    assert statuses == {"email": "pending", "webhook": "sent"}


def test_no_channels_means_nothing_happens(db, incident_id):
    now = outstanding(db, incident_id)[0].deadline.due_at
    assert send(db, [], now) == [] and reminder_events(db) == []
    assert reminder_service.run_once(now) == 0


# --- message content ---------------------------------------------------------------


def test_the_title_stays_out_of_reminders_unless_allowed(db, incident_id):
    now = outstanding(db, incident_id)[0].deadline.due_at - timedelta(hours=1)
    private, public = FakeChannel(), FakeChannel()
    send(db, [private], now, app_base_url="https://corvin.example.eu/")
    title = _payload()["title"]
    _, text = private.sent[0]
    assert title not in text and f"#{incident_id[:8]}" in text
    assert f"Open it: https://corvin.example.eu/incidents/{incident_id}" in text

    from app.models import DeadlineReminder, NotificationDelivery

    tamper(db, delete(NotificationDelivery), delete(DeadlineReminder))  # as if nothing was sent yet
    send(db, [public], now, reminder_include_title=True)
    assert f'"{title}"' in public.sent[0][1]


# --- channels ------------------------------------------------------------------------


@pytest.fixture()
def webhook_server():
    """A real local HTTP endpoint standing in for Slack."""
    received, status = [], [200]

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received.append((self.headers["Content-Type"], json.loads(body)))
            self.send_response(status[0])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/hooks/secret-token", received, status
    server.shutdown()
    server.server_close()


def test_webhook_channel_posts_slack_style_json(webhook_server, monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    url, received, status = webhook_server
    WebhookNotifier(url).send("Subject line", "Body text")
    assert received == [("application/json", {"text": "*Subject line*\nBody text"})]

    status[0] = 500
    with pytest.raises(NotificationFailed) as exc:
        WebhookNotifier(url).send("s", "t")
    assert str(exc.value) == "webhook answered HTTP 500" and "secret-token" not in str(exc.value)


def test_webhook_channel_refuses_non_http_urls_and_reports_unreachable():
    with pytest.raises(ValueError):
        WebhookNotifier("file:///etc/passwd")
    with pytest.raises(NotificationFailed, match="unreachable"):
        WebhookNotifier("http://127.0.0.1:9/hook", timeout=2).send("s", "t")


def test_email_channel_uses_starttls_login_and_sends(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def starttls(self, context):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user))

        def send_message(self, message):
            calls.append(("send", message["Subject"], message["To"], message.get_content().strip()))

    monkeypatch.setattr("app.notifications.smtplib.SMTP", FakeSMTP)
    EmailNotifier(
        host="smtp.example.eu",
        recipients=["a@x.eu", "b@x.eu"],
        sender="corvin@x.eu",
        username="u",
        password="pw",
    ).send("Subject", "Body")
    assert calls == [
        ("connect", "smtp.example.eu", 587),
        ("starttls",),
        ("login", "u"),
        ("send", "Subject", "a@x.eu, b@x.eu", "Body"),
    ]
    assert "pw" not in repr(EmailNotifier(host="h", recipients=[], sender="s", password="pw"))


def test_email_channel_wraps_transport_errors(monkeypatch):
    def refuse(*args, **kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr("app.notifications.smtplib.SMTP", refuse)
    with pytest.raises(NotificationFailed, match="unreachable"):
        EmailNotifier(host="h", recipients=["a@x.eu"], sender="s").send("s", "t")


def test_channels_come_from_the_environment():
    assert build_notifiers(Settings()) == []
    assert build_notifiers(Settings(smtp_host="smtp.x.eu")) == []  # no recipient: off
    names = [
        n.name
        for n in build_notifiers(
            Settings(
                reminder_webhook_url="https://hooks.example/x",
                smtp_host="smtp.x.eu",
                reminder_email_to="a@x.eu",
            )
        )
    ]
    assert names == ["webhook", "email"]


# --- running it ------------------------------------------------------------------------


def test_the_app_runs_reminders_in_the_background_when_configured(
    app_client, incident_id, webhook_server, monkeypatch
):
    """End to end: start the app with a webhook configured and wait for the
    loop to deliver the (long overdue) demo deadlines."""
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import app

    url, received, _ = webhook_server
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("REMINDER_WEBHOOK_URL", url)
    monkeypatch.setenv("REMINDER_INTERVAL_SECONDS", "1")
    get_settings.cache_clear()

    with TestClient(app):
        deadline = time.monotonic() + 10
        while not received and time.monotonic() < deadline:
            time.sleep(0.05)
    assert received and "overdue by" in received[0][1]["text"]


def test_a_bad_webhook_url_stops_startup(app_client, monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import app

    monkeypatch.setenv("REMINDER_WEBHOOK_URL", "file:///etc/passwd")
    get_settings.cache_clear()
    with pytest.raises(ValueError, match="http"), TestClient(app):
        pass


def test_cli_explains_when_no_channel_is_configured(app_env, capsys):
    from scripts import send_reminders

    assert send_reminders.main([]) == 1
    assert "No reminder channel configured" in capsys.readouterr().err


def test_settings_page_shows_whether_reminders_are_on(app_client, monkeypatch):
    from conftest import PASSWORD, USERS

    from app.config import get_settings

    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    assert "Off. Set <code>REMINDER_WEBHOOK_URL</code>" in app_client.get("/settings").text

    monkeypatch.setenv("REMINDER_WEBHOOK_URL", "https://hooks.example/x")
    monkeypatch.setenv("REMINDER_STAGES", "half,90m,overdue")
    get_settings.cache_clear()
    html = app_client.get("/settings").text
    assert "<dt>Sent by</dt><dd>webhook</dd>" in html
    assert "halfway through the time limit, 90 minutes before and when it passes" in html
    assert "left out (only the framework, deadline and a link)" in html
    assert "hooks.example" not in html  # the webhook URL is a secret
