"""Reminders that cannot fail silently (brief item H3).

A due reminder is written as an intent with one delivery per channel. Each
channel is retried on its own with backoff until it works or counts as
failed for good, which tells the other channels and management and shows
on the dashboard. A reminder nobody acknowledges escalates to the deputy,
then management. A lease lets one process run the job at a time, a claim
lets one worker send a delivery, and a heartbeat tells an outside monitor
each run completed.

The world: aware at hour 0, classified as a major DORA incident at hour 1,
so the initial notification is due at hour 5 and its time limit runs from
hour 1 (halfway: hour 3).
"""

import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from conftest import (
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    password_hash,
    post_webhook,
    send_draft,
)
from pydantic import ValidationError
from sqlalchemy import select, update
from test_phase0_baseline import MAJOR, _classify_and_confirm_at, _world, hour
from test_reminders import FakeChannel, outstanding

from app.audit.service import list_all_events
from app.config import Settings
from app.models import DeadlineReminder, DeliveryStatus, NotificationDelivery, Role, User
from app.notifications import NotificationFailed
from app.services import lease_service, reminder_service

OVERDUE_AT = hour(6)  # the DORA initial notification is an hour overdue
SUBJECT = "Corvin: DORA initial notification overdue by 1h"


class Channel(FakeChannel):
    """A fake channel that also counts every try."""

    def __init__(self, name="fake", fail=False):
        super().__init__(name, fail)
        self.tries = 0

    def send(self, subject, text):
        self.tries += 1
        super().send(subject, text)


@pytest.fixture()
def world(db_session, monkeypatch):
    user, incident = _world(db_session, MAJOR)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    return user, incident


def run(db, team, now, *, deputy=(), management=(), **settings):
    return reminder_service.send_due_reminders(
        db, team, now=now, settings=Settings(**settings), deputy=deputy, management=management
    )


def deliveries(db):
    db.expire_all()
    return (
        db.execute(
            select(NotificationDelivery).order_by(
                NotificationDelivery.created_at, NotificationDelivery.audience, NotificationDelivery.channel
            )
        )
        .scalars()
        .all()
    )


def by_channel(db):
    return {(d.audience, d.channel): d for d in deliveries(db)}


def events(db, event_type):
    return [e for e in list_all_events(db) if e.event_type == event_type]


def subjects(channel):
    return [s for s, _ in channel.sent]


# --- a failed channel is not "sent" ---------------------------------------------------


def test_a_failed_channel_is_not_sent_and_is_retried_after_a_backoff(db_session, world):
    webhook, email = Channel("webhook"), Channel("email", fail=True)
    sent = run(db_session, [webhook, email], OVERDUE_AT)
    assert [d.channel for d in sent] == ["webhook"] and subjects(webhook) == [SUBJECT]

    rows = by_channel(db_session)
    assert rows["team", "webhook"].status == "sent" and rows["team", "webhook"].sent_at == OVERDUE_AT
    failed = rows["team", "email"]
    assert (failed.status, failed.attempts, failed.last_error) == ("pending", 1, "down")
    assert failed.next_attempt_at == OVERDUE_AT + timedelta(minutes=1)
    assert [e.payload["channels"] for e in events(db_session, "reminder.sent")] == [["webhook"]]

    email.fail = False
    run(db_session, [webhook, email], OVERDUE_AT + timedelta(seconds=30))
    assert email.tries == 1, "retried before its backoff"
    run(db_session, [webhook, email], OVERDUE_AT + timedelta(minutes=1))
    assert subjects(email) == [SUBJECT] and subjects(webhook) == [SUBJECT]
    assert by_channel(db_session)["team", "email"].status == "sent"
    assert sorted(e.payload["channels"][0] for e in events(db_session, "reminder.sent")) == [
        "email",
        "webhook",
    ]


def test_backoff_doubles_until_the_channel_fails_for_good_and_the_others_are_told(db_session, world):
    webhook, email, boss = Channel("webhook"), Channel("email", fail=True), Channel("email")
    now = OVERDUE_AT
    for wait in (0, 1, 2, 4):  # minutes after the try before
        now += timedelta(minutes=wait)
        run(db_session, [webhook, email], now, management=[boss], reminder_max_attempts=4)
    dead = by_channel(db_session)["team", "email"]
    assert email.tries == 4 and (dead.status, dead.attempts) == ("dead", 4)

    alert = "Corvin: a reminder could not be delivered"
    assert subjects(webhook) == [SUBJECT, alert] and subjects(boss) == [alert]
    text = webhook.sent[1][1]
    assert "tried 4 times" in text and "by email" in text and "Last error: down" in text
    failure = events(db_session, "reminder.delivery_failed")
    assert len(failure) == 1
    assert failure[0].payload["alerted"] == ["team webhook", "management email"]
    assert failure[0].payload["error"] == "down"

    run(db_session, [webhook, email], now + timedelta(hours=1), reminder_max_attempts=4)
    assert email.tries == 4, "a dead letter is not tried again"


def test_a_channel_no_longer_configured_fails_for_good_at_once(db_session, world):
    webhook, email = Channel("webhook"), Channel("email", fail=True)
    run(db_session, [webhook, email], OVERDUE_AT)
    run(db_session, [webhook], OVERDUE_AT + timedelta(minutes=5))
    dead = by_channel(db_session)["team", "email"]
    assert dead.status == "dead" and "no longer configured" in dead.last_error


# --- the intent to notify ------------------------------------------------------------------


def test_the_intent_survives_a_run_that_stops_before_sending(db_session, world):
    webhook = Channel("webhook")
    audiences = {"team": [webhook]}
    planned = reminder_service.plan_reminders(db_session, audiences, now=OVERDUE_AT, settings=Settings())
    assert [r.subject for r in planned] == [SUBJECT]
    db_session.close()  # the process stops here: nothing was sent

    assert [d.status for d in deliveries(db_session)] == ["pending"]
    assert reminder_service.plan_reminders(db_session, audiences, now=OVERDUE_AT, settings=Settings()) == []
    sent = reminder_service.deliver_pending(
        db_session, audiences, now=OVERDUE_AT + timedelta(minutes=1), settings=Settings()
    )
    assert len(sent) == 1 and subjects(webhook) == [SUBJECT]


def test_two_workers_cannot_send_the_same_delivery(db_session, world):
    webhook = Channel("webhook")
    reminder_service.plan_reminders(db_session, {"team": [webhook]}, now=OVERDUE_AT, settings=Settings())
    (delivery,) = deliveries(db_session)
    assert reminder_service._claim(db_session, delivery, OVERDUE_AT)  # the first worker is sending it
    assert not reminder_service._claim(db_session, delivery, OVERDUE_AT)

    assert run(db_session, [webhook], OVERDUE_AT + timedelta(minutes=1)) == []
    assert webhook.tries == 0
    # The first worker died: once its claim expires, the delivery is tried again.
    run(db_session, [webhook], OVERDUE_AT + reminder_service.CLAIM_FOR)
    assert subjects(webhook) == [SUBJECT]
    assert by_channel(db_session)["team", "webhook"].attempts == 2


# --- stages ---------------------------------------------------------------------------------


def kinds_at(db, now, stages=None):
    args = (reminder_service.DEFAULT_STAGES if stages is None else stages,)
    return {(r.framework, r.milestone): r.kind for r in reminder_service.find_due_reminders(db, now, *args)}


def test_default_stages_are_halfway_two_hours_thirty_minutes_and_overdue(db_session, world):
    assert Settings().reminder_stages == "half,2h,30m,overdue"
    initial = ("dora", "Initial notification")
    assert initial not in kinds_at(db_session, hour(2.9))
    assert kinds_at(db_session, hour(3))[initial] == "due_2h"  # halfway is also 2 hours before
    assert kinds_at(db_session, hour(4.5))[initial] == "due_30m"
    assert kinds_at(db_session, hour(5))[initial] == "overdue"
    # GDPR's 72 hours run from awareness: halfway is hour 36.
    gdpr = ("gdpr", "Supervisory authority notification")
    assert gdpr not in kinds_at(db_session, hour(35.9))
    assert kinds_at(db_session, hour(36))[gdpr] == "due_half"


def test_only_the_latest_stage_reached_is_sent(db_session, world):
    channel = Channel("webhook")
    run(db_session, [channel], hour(4.6))  # a late first run: halfway and 2 hours have passed
    run(db_session, [channel], hour(4.7))
    run(db_session, [channel], hour(5.1))
    assert subjects(channel) == [
        "Corvin: DORA initial notification due in 24m",
        "Corvin: DORA initial notification overdue by 6m",
    ]
    assert [r.kind for r in db_session.query(DeadlineReminder).order_by(DeadlineReminder.created_at)] == [
        "due_30m",
        "overdue",
    ]


def test_stages_are_configurable_and_checked(db_session, world, monkeypatch):
    stages = reminder_service.parse_reminder_stages("1h,overdue")
    assert ("dora", "Initial notification") not in kinds_at(db_session, hour(3.9), stages)
    assert kinds_at(db_session, hour(4), stages)["dora", "Initial notification"] == "due_1h"

    for bad in ("2h,30m", "soon,overdue", "half,half,overdue", "0m,overdue", "200h,overdue"):
        with pytest.raises(ValidationError):
            Settings(reminder_stages=bad)
    monkeypatch.setenv("REMINDER_LEAD_MINUTES", "90")
    with pytest.raises(ValidationError, match="replaced by REMINDER_STAGES"):
        Settings()


# --- acknowledgement and escalation ---------------------------------------------------------


def _analyst(db):
    user = User(email="ana@x.io", full_name="Ana", hashed_password=password_hash(), role=Role.ANALYST)
    db.add(user)
    db.commit()
    return user


def test_nobody_acknowledges_so_it_goes_to_the_deputy_then_management(db_session, world):
    team, deputy, boss = Channel("webhook"), Channel("email"), Channel("webhook")
    contacts = {"deputy": [deputy], "management": [boss]}
    for minutes in (0, 14, 15, 29, 30, 45):
        run(db_session, [team], OVERDUE_AT + timedelta(minutes=minutes), **contacts)

    assert subjects(team) == [SUBJECT]
    escalated = "Corvin: not acknowledged: DORA initial notification overdue by 1h"
    assert subjects(deputy) == [escalated] and subjects(boss) == [escalated]
    assert "as the deputy contact" in deputy.sent[0][1] and "as the management contact" in boss.sent[0][1]
    assert by_channel(db_session)["deputy", "email"].sent_at == OVERDUE_AT + timedelta(minutes=15)
    assert by_channel(db_session)["management", "webhook"].sent_at == OVERDUE_AT + timedelta(minutes=30)
    assert [e.payload["audience"] for e in events(db_session, "reminder.escalated")] == [
        "deputy",
        "management",
    ]


def test_acknowledging_stops_the_escalation(db_session, world):
    _, incident = world
    analyst = _analyst(db_session)
    team, deputy, boss = Channel("webhook"), Channel("email"), Channel("webhook")
    run(db_session, [team], OVERDUE_AT, deputy=[deputy], management=[boss])

    acked_at = OVERDUE_AT + timedelta(minutes=5)
    assert reminder_service.acknowledge(db_session, incident, actor=analyst, now=acked_at) == 1
    assert reminder_service.acknowledge(db_session, incident, actor=analyst, now=acked_at) == 0
    for minutes in (20, 40):
        run(db_session, [team], OVERDUE_AT + timedelta(minutes=minutes), deputy=[deputy], management=[boss])
    assert deputy.sent == [] and boss.sent == []

    row = db_session.query(DeadlineReminder).one()
    assert row.acknowledged_by_id == analyst.id and row.acknowledged_at == acked_at
    (event,) = events(db_session, "reminder.acknowledged")
    assert event.actor_id == analyst.id and event.summary == "Ana (analyst) acknowledged 1 reminder"


def test_acknowledging_cancels_deliveries_still_waiting(db_session, world):
    _, incident = world
    webhook, email = Channel("webhook"), Channel("email", fail=True)
    run(db_session, [webhook, email], OVERDUE_AT)
    reminder_service.acknowledge(db_session, incident, actor=_analyst(db_session), now=OVERDUE_AT)
    email.fail = False
    run(db_session, [webhook, email], OVERDUE_AT + timedelta(minutes=5))
    assert email.sent == [] and by_channel(db_session)["team", "email"].status == "cancelled"


def test_without_a_deputy_it_goes_straight_to_management(db_session, world):
    team, boss = Channel("webhook"), Channel("email")
    for minutes in (0, 15):
        run(db_session, [team], OVERDUE_AT + timedelta(minutes=minutes), management=[boss])
    assert len(boss.sent) == 1


def test_later_reminders_on_an_escalated_incident_reach_the_contacts_already_told(db_session, world):
    team, deputy = Channel("webhook"), Channel("email")
    run(db_session, [team], hour(4.6), deputy=[deputy])  # "due in 24m"
    run(db_session, [team], hour(4.6) + timedelta(minutes=15), deputy=[deputy])  # escalated
    run(db_session, [team], hour(5.1), deputy=[deputy])  # the overdue reminder goes to both at once
    assert subjects(deputy) == [
        "Corvin: not acknowledged: DORA initial notification due in 24m",
        "Corvin: not acknowledged: DORA initial notification overdue by 6m",
    ]
    assert subjects(team)[-1] == "Corvin: DORA initial notification overdue by 6m"


def test_a_settled_reminder_is_not_escalated(app_client, incident_id):
    from app.database import get_session_factory

    db = get_session_factory()()
    first = outstanding(db, incident_id)[0]
    team, deputy = Channel("webhook"), Channel("email")
    now = first.deadline.due_at + timedelta(hours=1)
    run(db, [team], now, deputy=[deputy])
    assert team.sent

    headers = bearer(app_client, "compliance")
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": first.framework, "stage": first.stage},
        headers=headers,
    ).json()
    assert send_draft(app_client, incident_id, draft["id"], headers).status_code == 200
    approve_checks(app_client, incident_id)

    run(db, [team], now + timedelta(minutes=20), deputy=[deputy])
    assert deputy.sent == []
    db.expire_all()
    row = db.query(DeadlineReminder).filter_by(milestone=first.deadline.label).one()
    assert row.resolved_at == now + timedelta(minutes=20) and not row.is_open
    db.close()


# --- leases, runs and the heartbeat ---------------------------------------------------------


def test_a_lease_has_one_holder_at_a_time(db_session):
    ttl = timedelta(minutes=5)
    assert lease_service.acquire(db_session, "job", ttl, holder="a")
    assert not lease_service.acquire(db_session, "job", ttl, holder="b")
    assert lease_service.acquire(db_session, "job", ttl, holder="a")  # renewing your own
    lease_service.release(db_session, "job", completed=True, holder="a")
    assert lease_service.last_completed(db_session, "job") is not None
    assert lease_service.acquire(db_session, "job", ttl, holder="b")
    later = datetime.now(UTC) + ttl + timedelta(seconds=1)
    assert lease_service.acquire(db_session, "job", ttl, holder="a", now=later), "an expired lease is free"


@pytest.fixture()
def incident_id(app_client):
    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], bearer(app_client, "compliance"))
    return incident["id"]


@pytest.fixture()
def channels(monkeypatch):
    """run_once with fake channels in place of the configured ones."""
    team = Channel("webhook")
    monkeypatch.setattr(
        reminder_service, "build_audiences", lambda settings: {"team": [team], "deputy": [], "management": []}
    )
    return team


def test_only_one_process_runs_a_pass_at_a_time(app_client, incident_id, channels):
    from app.database import get_session_factory

    db = get_session_factory()()
    assert lease_service.acquire(db, lease_service.REMINDERS, timedelta(minutes=5), holder="other-worker")
    assert reminder_service.run_once() == 0 and channels.tries == 0
    assert lease_service.last_completed(db, lease_service.REMINDERS) is None

    expired = datetime.now(UTC) - timedelta(minutes=10)
    lease_service.acquire(
        db, lease_service.REMINDERS, timedelta(minutes=5), holder="other-worker", now=expired
    )
    assert reminder_service.run_once() > 0 and channels.sent
    assert lease_service.last_completed(db, lease_service.REMINDERS) is not None
    db.close()


@pytest.fixture()
def heartbeat_server():
    hits, status = [], [200]

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(status[0])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}/ping/token", hits, status
    server.shutdown()
    server.server_close()


def test_a_completed_run_pings_the_heartbeat_and_a_failed_ping_is_only_logged(
    app_client, channels, heartbeat_server, monkeypatch, caplog
):
    from app.config import get_settings

    url, hits, status = heartbeat_server
    for var in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("REMINDER_HEARTBEAT_URL", url)
    get_settings.cache_clear()

    reminder_service.run_once()
    assert hits == ["/ping/token"]
    status[0] = 500
    reminder_service.run_once()
    assert len(hits) == 2
    assert "heartbeat answered HTTP 500" in caplog.text and "token" not in caplog.text


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"REMINDER_HEARTBEAT_URL": "file:///etc/passwd"}, "REMINDER_HEARTBEAT_URL"),
        ({"REMINDER_DEPUTY_EMAIL": "deputy@x.eu"}, "REMINDER_DEPUTY_EMAIL needs SMTP_HOST"),
        ({"REMINDER_MANAGEMENT_WEBHOOK_URL": "ftp://x"}, "http"),
    ],
)
def test_reminder_settings_that_cannot_work_stop_startup(app_client, monkeypatch, env, message):
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import app

    monkeypatch.setenv("REMINDER_WEBHOOK_URL", "https://hooks.example/x")
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    with pytest.raises(ValueError, match=message), TestClient(app):
        pass


def test_the_checkpoint_job_runs_in_one_process_at_a_time(app_client):
    from app.database import get_session_factory
    from app.main import _checkpoint_pass

    class Job:
        runs = 0

        def run_once(self, db, settings):
            Job.runs += 1

    db = get_session_factory()()
    lease_service.acquire(db, lease_service.AUDIT_CHECKPOINT, timedelta(minutes=5), holder="other-instance")
    _checkpoint_pass(Job())
    assert Job.runs == 0

    expired = datetime.now(UTC) - timedelta(hours=1)
    lease_service.acquire(
        db, lease_service.AUDIT_CHECKPOINT, timedelta(minutes=5), holder="other-instance", now=expired
    )
    _checkpoint_pass(Job())
    assert Job.runs == 1
    db.close()


def test_the_worker_keeps_running_when_a_pass_fails(monkeypatch, caplog):
    from scripts import send_reminders

    calls = []

    def run_once():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database away")
        return 0

    monkeypatch.setattr(send_reminders, "run_once", run_once)
    send_reminders.loop(every=0, passes=3)
    assert len(calls) == 3 and "Reminder pass failed" in caplog.text


# --- the screens ----------------------------------------------------------------------------


def _raise_reminders(email_fails=True, **settings):
    """Reminders for the overdue NIS2 milestones of the demo incident, the
    webhook delivered and the email failing."""
    from app.database import get_session_factory

    db = get_session_factory()()
    run(db, [Channel("webhook"), Channel("email", fail=email_fails)], datetime.now(UTC), **settings)
    count = db.query(DeadlineReminder).count()
    db.close()
    return count


def _login(client, role):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_incident_page_shows_each_delivery_and_anyone_can_acknowledge(app_client, incident_id):
    count = _raise_reminders()
    assert count >= 1
    _login(app_client, "analyst")
    html = app_client.get(f"/incidents/{incident_id}").text
    assert 'class="card reminders-card"' in html
    assert "webhook: sent" in html and "email: will try again" in html
    assert "Not acknowledged" in html and "Acknowledge the reminders" in html

    resp = app_client.post(f"/incidents/{incident_id}/reminders/acknowledge", follow_redirects=False)
    assert resp.status_code == 303
    html = app_client.get(resp.headers["location"]).text
    assert "Acknowledged by Alice Analyst (analyst)" in html
    assert "Acknowledge the reminders" not in html
    assert "email: cancelled" in html


def test_the_api_lists_and_acknowledges_reminders(app_client, incident_id):
    count = _raise_reminders()
    headers = bearer(app_client, "analyst")
    listed = app_client.get(f"/api/incidents/{incident_id}/reminders", headers=headers).json()["reminders"]
    assert len(listed) == count and all(r["open"] for r in listed)
    assert {d["channel"]: d["status"] for d in listed[0]["deliveries"]} == {
        "webhook": "sent",
        "email": "pending",
    }
    url = f"/api/incidents/{incident_id}/reminders/acknowledge"
    assert app_client.post(url, headers=headers).json() == {"acknowledged": count}
    assert app_client.post(url, headers=headers).json() == {"acknowledged": 0}
    listed = app_client.get(f"/api/incidents/{incident_id}/reminders", headers=headers).json()["reminders"]
    assert listed[0]["acknowledged_by"] == "Alice Analyst (analyst)" and not listed[0]["open"]


def test_the_dashboard_warns_about_reminders_unacknowledged_failed_or_not_running(
    app_client, incident_id, monkeypatch
):
    from app.config import get_settings
    from app.database import get_session_factory

    _login(app_client, "analyst")
    assert "reminder-health" not in app_client.get("/dashboard").text  # reminders are off

    monkeypatch.setenv("REMINDER_WEBHOOK_URL", "https://hooks.example/x")
    get_settings.cache_clear()
    html = app_client.get("/dashboard").text
    assert "Deadline reminders have not run yet" in html

    _raise_reminders(reminder_max_attempts=1)
    db = get_session_factory()()
    lease_service.acquire(db, lease_service.REMINDERS, timedelta(minutes=1))
    lease_service.release(db, lease_service.REMINDERS, completed=True)
    db.close()
    html = app_client.get("/dashboard").text
    assert "have not run" not in html
    assert "could not be delivered by email" in html
    assert "waiting for acknowledgement" in html and f"/incidents/{incident_id}" in html

    app_client.post(f"/incidents/{incident_id}/reminders/acknowledge")
    html = app_client.get("/dashboard").text
    assert "could not be delivered" not in html and "waiting for acknowledgement" not in html

    db = get_session_factory()()
    db.execute(
        update(lease_service.JobLease).values(last_completed_at=datetime.now(UTC) - timedelta(hours=1))
    )
    db.commit()
    db.close()
    assert "Deadline reminders have not run since" in app_client.get("/dashboard").text


def test_the_settings_page_shows_stages_retries_contacts_and_heartbeat(app_client, monkeypatch):
    from app.config import get_settings

    _login(app_client, "admin")
    monkeypatch.setenv("REMINDER_WEBHOOK_URL", "https://hooks.example/x")
    monkeypatch.setenv("REMINDER_MANAGEMENT_WEBHOOK_URL", "https://hooks.example/boss")
    monkeypatch.setenv("REMINDER_HEARTBEAT_URL", "https://hc.example/ping/abc")
    get_settings.cache_clear()
    html = app_client.get("/settings").text
    assert "halfway through the time limit, 2 hours before, 30 minutes before and when it passes" in html
    assert "up to 6 tries per channel" in html
    assert "<dt>Deputy</dt><dd>none set: escalation skips this step</dd>" in html
    assert "<dt>Management</dt><dd>webhook, after 15 minutes</dd>" in html  # no deputy: first step
    assert "<dt>Heartbeat</dt><dd>called after every run</dd>" in html
    assert "hooks.example" not in html and "hc.example" not in html  # URLs are secrets


def test_delivery_states_are_named_for_people():
    names = {status.value for status in DeliveryStatus}
    assert names == {"pending", "sending", "sent", "dead", "cancelled"}
    assert NotificationFailed  # the channel error every retry path catches
    assert json  # used by the API assertions above
