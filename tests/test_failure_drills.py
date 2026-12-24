"""Failure drills (brief, section 9): what happens when something Corvin
needs breaks at the worst moment. Each drill breaks one thing around a
deadline and checks three things: nothing is lost or wrongly called done,
somebody can tell, and the work catches up once the thing is back.

The world is the one in test_reliable_reminders.py: aware at hour 0,
classified as a major DORA incident at hour 1, so the initial notification
is due at hour 5.
"""

from __future__ import annotations

import html
import json
import re
import threading
from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    OTHER_SOURCE_SECRET,
    PASSWORD,
    USERS,
    WEBHOOK_SECRET,
    bearer,
    classify_and_confirm,
    post_webhook,
    sign,
)
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker
from test_checkpoint_signer import _signer_settings, signer  # noqa: F401 (a fixture)
from test_phase0_baseline import MAJOR, _classify_and_confirm_at, _world, hour
from test_reliable_reminders import (
    OVERDUE_AT,
    SUBJECT,
    Channel,
    by_channel,
    channels,  # noqa: F401 (a fixture)
    deliveries,
    events,
    incident_id,  # noqa: F401 (a fixture)
    run,
    subjects,
    world,  # noqa: F401 (a fixture)
)

from app import database
from app.audit.service import verify_full_trail
from app.config import Settings, get_settings
from app.models import AuditEvent, DeliveryStatus, Incident, NotificationDelivery
from app.services import audit_log_service, clock_service, incident_service, lease_service, reminder_service
from app.services.checkpoint_job import CheckpointJob, build_checkpoint_sinks


@pytest.fixture()
def heartbeat(monkeypatch):
    """The pings to the outside monitor, without a network."""
    pings = []
    monkeypatch.setenv("REMINDER_HEARTBEAT_URL", "https://monitor.example/ping")
    get_settings.cache_clear()
    monkeypatch.setattr(reminder_service, "ping_heartbeat", pings.append)
    return pings


@pytest.fixture()
def no_database(tmp_path):
    """Sessions on a database that cannot be opened."""
    engine = create_engine(f"sqlite:///{tmp_path / 'missing' / 'db.sqlite'}")
    yield sessionmaker(bind=engine)
    engine.dispose()


def text_of(page: str) -> str:
    """What a page says, without its markup."""
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", page)).split())


def _log_in(client, role="compliance"):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


# --- the database is down at a deadline -----------------------------------------------


def test_reminders_due_while_the_database_was_down_go_out_when_it_is_back(
    app_client,
    incident_id,  # noqa: F811
    channels,  # noqa: F811
    heartbeat,
    no_database,
    monkeypatch,
    caplog,
):
    from scripts import send_reminders

    working = reminder_service.get_session_factory
    passes = []

    def factory():
        passes.append(1)
        return no_database if len(passes) <= 2 else working()

    monkeypatch.setattr(reminder_service, "get_session_factory", factory)
    send_reminders.loop(every=0, passes=2)
    assert channels.sent == [] and caplog.text.count("Reminder pass failed") == 2
    assert heartbeat == []  # which is how somebody finds out: the monitor alerts by its own channel

    send_reminders.loop(every=0, passes=1)
    assert channels.sent and len(heartbeat) == 1


@pytest.mark.parametrize("breaks", ["planning", "sending"])
def test_one_incident_corvin_cannot_handle_does_not_stop_the_reminders_of_the_others(
    app_client,
    incident_id,  # noqa: F811
    channels,  # noqa: F811
    heartbeat,
    monkeypatch,
    caplog,
    breaks,
):
    """It used to stop every reminder, on this pass and on all later ones."""
    other = post_webhook(app_client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": "another-alert"})["id"]
    classify_and_confirm(app_client, other, bearer(app_client, "compliance"))
    later = datetime.now(UTC) + timedelta(days=2)
    reminder_service.run_once(now=later)
    before = app_client.get(f"/api/incidents/{incident_id}/reminders", headers=bearer(app_client, "analyst"))
    assert any(r["resolved_at"] is None for r in before.json()["reminders"])
    channels.sent.clear()
    heartbeat.clear()

    if breaks == "planning":
        broken, target = clock_service.compute_incident_clocks, (clock_service, "compute_incident_clocks")

        def fails(incident, run):
            if incident.id == incident_id:
                raise ValueError("a fact nobody expected")
            return broken(incident, run)
    else:
        broken, target = reminder_service.append_event, (reminder_service, "append_event")

        def fails(db, **event):
            if event["incident_id"] == incident_id:
                raise ValueError("nothing can be written about it")
            return broken(db, **event)

    monkeypatch.setattr(*target, fails)
    later += timedelta(days=4)  # the next report of both is due too
    with pytest.raises(ValueError):
        reminder_service.run_once(now=later)
    assert any(other in text for _, text in channels.sent)
    assert f"The reminders of incident {incident_id} failed" in caplog.text
    assert heartbeat == []  # the outside monitor still raises the alarm

    monkeypatch.setattr(*target, broken)
    channels.sent.clear()
    reminder_service.run_once(now=later + timedelta(minutes=30))
    assert any(incident_id in text for _, text in channels.sent) and len(heartbeat) == 1


def test_pages_and_senders_are_told_when_the_database_is_down(app_client, no_database, caplog):
    from app.database import get_db
    from app.main import app

    def broken():
        with no_database() as db:
            yield db

    _log_in(app_client)
    app.dependency_overrides[get_db] = broken
    try:
        page = app_client.get("/dashboard")
        body = json.dumps(DEMO_WEBHOOK_PAYLOAD).encode()
        alert = app_client.post(
            "/webhook/incidents",
            content=body,
            headers={"Content-Type": "application/json", **sign(body, WEBHOOK_SECRET)},
        )
    finally:
        app.dependency_overrides.pop(get_db)

    assert page.status_code == 503 and "text/html" in page.headers["content-type"]
    text = text_of(page.text)
    assert "can't reach its database" in text and "Deadlines keep running" in text
    # A sender is told to try again, so the alert is not lost.
    assert alert.status_code == 503 and alert.headers["Retry-After"] == "60"
    assert "unable to open" not in page.text + alert.text and "unable to open" in caplog.text


# --- email and Slack are both down -----------------------------------------------------


def test_with_every_channel_down_the_heartbeat_stops_and_the_dashboard_warns(
    app_client,
    incident_id,  # noqa: F811
    heartbeat,
    monkeypatch,
):
    """A dead letter tells the other channels. With all of them down, the
    outside monitor is the only thing left that can reach anybody."""
    slack, email = Channel("webhook", fail=True), Channel("email", fail=True)
    monkeypatch.setattr(
        reminder_service,
        "build_audiences",
        lambda settings: {"team": [slack, email], "deputy": [], "management": []},
    )
    start = datetime.now(UTC)
    for minute in range(0, 70):
        reminder_service.run_once(start + timedelta(minutes=minute))
    from app.database import get_session_factory

    with get_session_factory()() as db:
        dead = list(db.scalars(select(NotificationDelivery)))
        assert dead and {d.status for d in dead} == {DeliveryStatus.DEAD.value}
        assert not events(db, "reminder.sent")
    assert heartbeat == []

    _log_in(app_client)
    assert "could not be delivered by email" in text_of(app_client.get("/dashboard").text)

    # A person who sees it and acknowledges is what the reminder was for.
    app_client.post(f"/incidents/{incident_id}/reminders/acknowledge")
    reminder_service.run_once(start + timedelta(minutes=71))
    assert len(heartbeat) == 1


def test_one_working_channel_keeps_the_heartbeat_going(app_client, incident_id, heartbeat, monkeypatch):  # noqa: F811
    slack, email = Channel("webhook", fail=True), Channel("email")
    monkeypatch.setattr(
        reminder_service,
        "build_audiences",
        lambda settings: {"team": [slack, email], "deputy": [], "management": []},
    )
    reminder_service.run_once()
    assert email.sent and slack.tries and len(heartbeat) == 1


def test_a_channel_that_breaks_in_an_unknown_way_does_not_stop_the_others(db_session, world):  # noqa: F811
    class Broken(Channel):
        def send(self, subject, text):
            self.tries += 1
            raise ValueError("nobody expected this")

    slack, email = Broken("webhook"), Channel("email")
    for minute in (0, 1, 3, 7, 15, 31):
        run(db_session, [slack, email], OVERDUE_AT + timedelta(minutes=minute), management=[Broken("email")])
    assert subjects(email)[0] == SUBJECT
    assert by_channel(db_session)[("team", "webhook")].status == DeliveryStatus.DEAD.value
    assert "Corvin: a reminder could not be delivered" in subjects(email)


# --- the clock was wrong ----------------------------------------------------------------


def test_a_lease_taken_while_the_clock_was_ahead_does_not_block_the_job(db_session):
    """A worker whose clock ran three hours ahead takes the lease and is
    restarted once the clock is corrected."""
    now = datetime.now(UTC)
    ttl = timedelta(minutes=5)
    ahead = now + timedelta(hours=3)
    assert lease_service.acquire(db_session, "job", ttl, holder="before", now=ahead)
    assert lease_service.acquire(db_session, "job", ttl, holder="after", now=now)
    # Two hosts a few seconds apart still take turns.
    assert not lease_service.acquire(db_session, "job", ttl, holder="other", now=now - timedelta(seconds=20))


def test_a_reminder_tried_while_the_clock_was_ahead_is_not_left_waiting(db_session, world):  # noqa: F811
    email = Channel("email", fail=True)
    run(db_session, [email], OVERDUE_AT + timedelta(hours=3))
    assert email.tries == 1
    email.fail = False
    run(db_session, [email], OVERDUE_AT)
    assert subjects(email)


def test_a_last_run_in_the_future_counts_as_no_run(db_session):
    settings = Settings(reminder_webhook_url="https://hooks.example/x")
    now = datetime.now(UTC)
    ahead = now + timedelta(hours=3)
    lease_service.acquire(db_session, lease_service.REMINDERS, timedelta(minutes=5), now=ahead)
    lease_service.release(db_session, lease_service.REMINDERS, completed=True, now=ahead)
    assert reminder_service.health(db_session, settings, now=now).stale
    assert not reminder_service.health(db_session, settings, now=ahead).stale


def test_events_recorded_as_the_clock_steps_back_still_verify(db_session, monkeypatch):
    """The order of the trail is its sequence, not its clock."""
    user, incident = _world(db_session, MAJOR)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(3))
    incident_service.update_facts(db_session, incident, facts={"clients_affected_count": 5}, actor=user)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(2))
    result = verify_full_trail(db_session)
    assert result.ok and result.events_checked == db_session.query(AuditEvent).count()


# --- the clocks change inside a 24-hour window ---------------------------------------------


@pytest.mark.parametrize(
    ("aware", "due_local"),
    [
        # 29 March 2026 has 23 hours in Helsinki, 25 October 2026 has 25.
        ("2026-03-28T12:00:00+00:00", ("2026-03-28 14:00 EET", "2026-03-29 15:00 EEST")),
        ("2026-10-24T12:00:00+00:00", ("2026-10-24 15:00 EEST", "2026-10-25 14:00 EET")),
        # The hour that happens twice: the zone says which one is meant.
        ("2026-10-24T00:30:00+00:00", ("2026-10-24 03:30 EEST", "2026-10-25 03:30 EEST")),
        ("2026-10-24T01:30:00+00:00", ("2026-10-24 04:30 EEST", "2026-10-25 03:30 EET")),
    ],
)
def test_24_hours_stay_24_hours_when_the_clocks_change(db_session, monkeypatch, aware, due_local):
    """The DORA cap of 24 hours from awareness, late in the window: 24 real
    hours, shown in local time with its zone, and overdue at the same instant."""
    from app.api.routes_dashboard import _localtime

    aware = datetime.fromisoformat(aware)
    user, incident = _world(db_session, MAJOR, aware=aware, default_timezone="Europe/Helsinki")
    confirmed = _classify_and_confirm_at(db_session, monkeypatch, incident, user, aware + timedelta(hours=23))
    due = clock_service.compute_incident_clocks(incident, confirmed)["dora"].deadlines[0].due_at
    assert due - aware == timedelta(hours=24)
    assert (_localtime(aware, "Europe/Helsinki"), _localtime(due, "Europe/Helsinki")) == due_local

    email = Channel("email")
    run(db_session, [email], due - timedelta(minutes=1))
    assert "overdue" not in subjects(email)[0] and due_local[1] in email.sent[0][1]
    run(db_session, [email], due + timedelta(minutes=1))
    assert "overdue" in subjects(email)[-1]


# --- a storm of alerts --------------------------------------------------------------------


def test_a_storm_from_one_source_loses_nothing_and_blocks_nobody(app_client, monkeypatch):
    """Sixty calls at once from one source, for twelve alerts, over a limit
    of forty a minute, while another source sends one."""
    from app.api import webhook_auth

    monkeypatch.setattr(webhook_auth, "_limit_for", lambda source: 40)
    answers = []

    def send(n):
        reference = f"storm-{n % 12}"
        body = json.dumps({**DEMO_WEBHOOK_PAYLOAD, "source_reference": reference}).encode()
        headers = {"Content-Type": "application/json", **sign(body, WEBHOOK_SECRET)}
        answers.append((n, app_client.post("/webhook/incidents", content=body, headers=headers).status_code))

    def deliver(numbers):
        for n in numbers:
            send(n)

    threads = [threading.Thread(target=deliver, args=(range(i, 60, 6),)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    codes = [code for _, code in answers]
    # Calls being handled at the same moment can't see each other yet, so a
    # few more than the limit may pass; the flood does not.
    assert set(codes) <= {200, 201, 429} and 20 - len(threads) < codes.count(429) <= 20

    # Another source gets through in the middle of it.
    body = json.dumps({**DEMO_WEBHOOK_PAYLOAD, "source_reference": "quiet", "source_system": "siem"}).encode()
    other = app_client.post(
        "/webhook/incidents",
        content=body,
        headers={"Content-Type": "application/json", **sign(body, OTHER_SOURCE_SECRET)},
    )
    assert other.status_code == 201

    def stored():
        with database.get_session_factory()() as db:
            assert verify_full_trail(db).ok
            return sorted(i.source_reference for i in db.scalars(select(Incident)))

    # Every alert that was accepted is there once. One whose every call was
    # refused is not there yet: its sender was told to try again, and does.
    accepted = {f"storm-{n % 12}" for n, code in answers if code != 429}
    assert stored() == sorted({"quiet", *accepted})
    monkeypatch.setattr(webhook_auth, "_limit_for", lambda source: 1000)  # the minute is over
    deliver([n for n, code in answers if code == 429])
    assert stored() == sorted({"quiet", *(f"storm-{n}" for n in range(12))})


def test_a_dead_channel_does_not_hold_up_a_pass_with_many_reminders(db_session, monkeypatch):
    """Each try of an unreachable channel can take its whole timeout. After
    a few in a row the rest wait for the next pass, and the other channel's
    messages go out now."""
    user, incident = _world(db_session, MAJOR)
    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    for n in range(11):
        extra = incident_service.create_incident(
            db_session,
            title=f"Outage {n}",
            source=incident.source,
            facts=MAJOR,
            detected_at=None,
            awareness_at=incident.awareness_at,
            created_by=user,
        )
        _classify_and_confirm_at(db_session, monkeypatch, extra, user, hour(1))

    slack, email = Channel("webhook", fail=True), Channel("email")
    run(db_session, [slack, email], OVERDUE_AT)
    assert len(email.sent) >= 12 and slack.tries == 3
    waiting = [d for d in deliveries(db_session) if d.channel == "webhook" and d.attempts == 0]
    assert len(waiting) >= 9 and {d.status for d in waiting} == {DeliveryStatus.PENDING.value}

    # Back again: everything that waited goes out, once each.
    slack.fail = False
    run(db_session, [slack, email], OVERDUE_AT + timedelta(minutes=5))
    assert sorted(subjects(slack)) == sorted(subjects(email))


# --- the signer is down -------------------------------------------------------------------


def test_decisions_go_on_while_the_signer_is_down_and_are_signed_afterwards(
    db_session,
    signer,  # noqa: F811
    monkeypatch,
):
    up = _signer_settings(signer)
    down = _signer_settings(signer, audit_signer_url="http://127.0.0.1:9")
    user, incident = _world(db_session, MAJOR)
    job = CheckpointJob(build_checkpoint_sinks(up))
    first = job.run_once(db_session, up)

    _classify_and_confirm_at(db_session, monkeypatch, incident, user, hour(1))
    assert clock_service.compute_incident_clocks(incident, incident_service.latest_confirmed_run(incident))
    with pytest.raises(audit_log_service.CheckpointRefused):
        job.run_once(db_session, down)
    status = audit_log_service.checkpoint_status(db_session, up)
    assert status.last["seq"] == first["seq"] and status.unsigned > 0

    signed = job.run_once(db_session, up)
    decided = events(db_session, "classification.confirmed")[-1]
    assert signed["seq"] >= decided.seq
    assert audit_log_service.checkpoint_status(db_session, up).unsigned == 0


def test_the_audit_page_says_when_signing_has_stopped(app_client, signer, monkeypatch):  # noqa: F811
    from app.database import get_session_factory

    settings = _signer_settings(signer)
    for name in ("audit_signer_url", "audit_signer_token", "audit_signer_public_key"):
        monkeypatch.setenv(name.upper(), getattr(settings, name))
    get_settings.cache_clear()
    with get_session_factory()() as db:
        CheckpointJob(build_checkpoint_sinks(settings)).run_once(db, settings)
    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], bearer(app_client, "compliance"))
    _log_in(app_client)
    warning = "Signing has stopped"
    page = text_of(app_client.get("/audit").text)
    assert "not signed yet" in page and warning not in page

    later = datetime.now(UTC) + timedelta(hours=2)
    with get_session_factory()() as db:
        assert audit_log_service.checkpoint_status(db, settings, now=later).stopped
        assert not audit_log_service.checkpoint_status(db, settings).stopped


# --- pages that are not there -----------------------------------------------------------------


def test_a_person_gets_a_page_and_a_program_gets_json(app_client):
    browser = {"Accept": "text/html,application/xhtml+xml"}
    page = app_client.get("/incident/mistyped", headers=browser)
    assert page.status_code == 404 and "Page not found" in text_of(page.text)
    assert "default-src 'self'" in page.headers["Content-Security-Policy"]
    assert app_client.get("/incident/mistyped").json() == {"detail": "Not Found"}
    assert app_client.get("/api/nothing", headers=browser).json() == {"detail": "Not Found"}


def test_a_database_error_does_not_carry_incident_content_into_the_log(monkeypatch):
    """The error text goes to the server's log, which is kept, copied and
    read by people who may not see incidents, and erasing does not reach it."""
    monkeypatch.setattr(database, "get_settings", lambda: Settings(database_url="sqlite://"))
    engine = database.get_engine.__wrapped__()  # as the app makes it, past the cache
    with engine.connect() as db, pytest.raises(DBAPIError) as failed:
        db.execute(text("SELECT :title FROM no_such_table"), {"title": "Maija Meikäläinen's payslip"})
    assert "no_such_table" in str(failed.value)
    assert "Maija" not in str(failed.value)
    engine.dispose()
