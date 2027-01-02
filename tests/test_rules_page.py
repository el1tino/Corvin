"""The Rules page: which laws Corvin works with and from when, who last
compared them with the law in force, and warnings about them.

Corvin downloads no rules. What it can do is remind a person after three
months and let them warn everyone while an update is on its way.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta

import pytest
from conftest import PASSWORD, USERS, bearer, post_webhook
from sqlalchemy import select
from test_reminders import FakeChannel

from app.audit.service import verify_full_trail
from app.config import get_settings
from app.models import AuditEvent, CustomerConfig, Incident, User
from app.models.customer_config import SINGLETON_ID
from app.services import permissions, reminder_service, rules_service

CHECKED = datetime(2026, 11, 30, 10, 0, tzinfo=UTC)
NOTICE = "due a check against the law in force"


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    with get_session_factory()() as session:
        config = session.get(CustomerConfig, SINGLETON_ID) or CustomerConfig(id=SINGLETON_ID)
        config.entity_type, config.member_state = "credit_institution", "FI"
        config.regimes = ["dora", "gdpr"]
        session.add(config)
        session.commit()
        yield session


def _user(db, role="compliance") -> User:
    return db.scalars(select(User).where(User.email == USERS[role][0])).one()


def _login(client, role="compliance") -> None:
    resp = client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    assert resp.status_code == 200, resp.text


def _page(client, path="/rules") -> str:
    resp = client.get(path)
    assert resp.status_code == 200, resp.text
    return " ".join(resp.text.split())


def _events(db, kind: str) -> list[AuditEvent]:
    db.expire_all()
    return list(db.scalars(select(AuditEvent).where(AuditEvent.event_type == kind).order_by(AuditEvent.seq)))


def _due(db, now: datetime) -> list[str]:
    config = db.get(CustomerConfig, SINGLETON_ID)
    return [law.regime for law in rules_service.due_checks(db, config, now=now)]


# --- the page -------------------------------------------------------------------


def test_it_lists_each_law_with_its_version_and_start_date(app_client, db):
    _login(app_client, "analyst")
    page = _page(app_client)
    for text in (
        "Delegated Regulation 2024/1772",
        "Delegated Regulation 2025/301",
        "17 January 2025",
        "12 March 2025",
        "25 May 2018",
        "72 hours from awareness",
        "Corrected by version 2",
        "Nobody has checked these yet",
    ):
        assert text in page, text
    assert "Does not apply here" in page  # NIS2, for a bank under DORA
    assert 'href="/rules"' in _page(app_client, "/dashboard")
    # An analyst reads the page; checking and warning are not theirs.
    assert 'action="/rules/check"' not in page and 'action="/rules/warning"' not in page


def test_nis2_shows_the_law_of_the_entitys_country(app_client, db):
    config = db.get(CustomerConfig, SINGLETON_ID)
    config.entity_type, config.regimes = "nis2_entity", ["nis2"]
    db.commit()
    _login(app_client)
    page = _page(app_client)
    assert "Cybersecurity Act 124/2025" in page and "8 April 2025" in page
    config.member_state = "DE"
    db.commit()
    page = _page(app_client)
    assert "Cybersecurity Act 124/2025" not in page
    assert "National law for DE is not in Corvin" in page


def test_a_version_installed_early_says_when_it_starts(app_client, db, monkeypatch):
    *_, current = rules_service.RULESETS["gdpr"]
    later = date(datetime.now(UTC).year + 1, 6, 1)
    coming = replace(current, version=2, applies_from=later)
    monkeypatch.setitem(rules_service.RULESETS, "gdpr", (current, coming))
    _login(app_client)
    assert f"Starts 1 June {later.year}" in _page(app_client)


# --- checking -------------------------------------------------------------------


def test_a_check_is_recorded_with_who_when_and_which_versions(app_client, db):
    _login(app_client)
    resp = app_client.post("/rules/check", data={"regime": "dora", "note": "EUR-Lex,\nboth regulations"})
    assert "DORA rules recorded as checked" in resp.text
    (event,) = _events(db, "rules.checked")
    assert event.actor_id == _user(db).id and "DORA" in event.summary
    assert event.payload["note"] == "EUR-Lex, both regulations"
    assert {"law": "Delegated Regulation 2025/301", "version": 1, "applies_from": "2025-03-12"} in [
        {k: v[k] for k in ("law", "version", "applies_from")} for v in event.payload["versions"]
    ]
    page = _page(app_client)
    assert f"by {_user(db).display_label()}" in page and "EUR-Lex, both regulations" in page
    assert page.count("Nobody has checked these yet") == 1  # GDPR; NIS2 does not apply
    assert verify_full_trail(db).ok


def test_only_compliance_and_admins_check_and_warn(app_client, db):
    analyst = _user(db, "analyst")
    for act in (
        lambda: rules_service.record_check(db, "dora", actor=analyst),
        lambda: rules_service.post_warning(db, "dora", "The limits changed.", actor=analyst),
        lambda: rules_service.remove_warning(db, "dora", actor=analyst),
    ):
        with pytest.raises(permissions.PermissionDenied):
            act()
    assert rules_service.record_check(db, "dora", actor=_user(db, "admin"))


def test_an_unknown_law_is_refused(app_client, db):
    _login(app_client)
    for path in ("/rules/check", "/rules/warning", "/rules/warning/remove"):
        resp = app_client.post(path, data={"regime": "hipaa", "text": "Something changed."})
        assert "Unknown law" in resp.text, path
    assert not _events(db, "rules.checked")


def test_a_check_is_due_after_three_calendar_months(db):
    for regime in ("dora", "gdpr"):
        rules_service.record_check(db, regime, actor=_user(db), now=CHECKED)
    assert _due(db, datetime(2027, 2, 28, 9, 59, tzinfo=UTC)) == []
    assert _due(db, datetime(2027, 2, 28, 10, 0, tzinfo=UTC)) == ["dora", "gdpr"]
    rules_service.record_check(db, "gdpr", actor=_user(db), now=datetime(2027, 3, 1, tzinfo=UTC))
    assert _due(db, datetime(2027, 3, 2, tzinfo=UTC)) == ["dora"]


def test_never_checked_counts_from_when_corvin_was_first_used(app_client, db):
    assert _due(db, datetime(2030, 1, 1, tzinfo=UTC)) == []  # nothing recorded at all
    post_webhook(app_client)
    now = datetime.now(UTC)
    assert _due(db, now + timedelta(days=80)) == []
    assert _due(db, now + timedelta(days=100)) == ["dora", "gdpr"]  # not NIS2, which does not apply


def test_new_rules_make_a_check_due_at_once(app_client, db, monkeypatch):
    now = datetime.now(UTC)
    for regime in ("dora", "gdpr"):
        rules_service.record_check(db, regime, actor=_user(db), now=now)
    *_, current = rules_service.RULESETS["gdpr"]
    coming = replace(current, version=2, applies_from=date(2099, 1, 1))
    monkeypatch.setitem(rules_service.RULESETS, "gdpr", (current, coming))
    assert _due(db, now) == ["gdpr"]
    _login(app_client)
    assert "have changed since" in _page(app_client)


def test_the_dashboard_reminds_those_who_can_check(app_client, db, monkeypatch):
    long_ago = datetime.now(UTC) - timedelta(days=120)
    rules_service.record_check(db, "dora", actor=_user(db), now=long_ago)
    rules_service.record_check(db, "gdpr", actor=_user(db), now=datetime.now(UTC))
    _login(app_client)
    page = _page(app_client, "/dashboard")
    assert "DORA rules" in page and NOTICE in page and "GDPR rules" not in page
    _login(app_client, "analyst")
    assert NOTICE not in _page(app_client, "/dashboard")


def test_the_team_is_reminded_once_a_month(db):
    rules_service.record_check(db, "dora", actor=_user(db), now=CHECKED)
    rules_service.record_check(db, "gdpr", actor=_user(db), now=CHECKED)
    channel = FakeChannel()

    def remind(now: datetime) -> int:
        reminder_service.remind_rule_checks(db, [channel], now=now, settings=get_settings())
        return len(channel.sent)

    assert remind(CHECKED + timedelta(days=60)) == 0
    march = datetime(2027, 3, 1, 9, 0, tzinfo=UTC)
    assert remind(march) == 1
    subject, text = channel.sent[0]
    assert "DORA and GDPR" in subject and "/rules" in text
    assert remind(march + timedelta(days=20)) == 1
    assert remind(march + timedelta(days=32)) == 2
    assert len(_events(db, "rules.check_reminded")) == 2
    rules_service.record_check(db, "dora", actor=_user(db), now=march + timedelta(days=33))
    rules_service.record_check(db, "gdpr", actor=_user(db), now=march + timedelta(days=33))
    assert remind(march + timedelta(days=70)) == 2


def test_a_reminder_no_channel_took_is_tried_again(db):
    rules_service.record_check(db, "dora", actor=_user(db), now=CHECKED)
    rules_service.record_check(db, "gdpr", actor=_user(db), now=CHECKED)
    march = datetime(2027, 3, 1, 9, 0, tzinfo=UTC)
    broken, working = FakeChannel(fail=True), FakeChannel()
    reminder_service.remind_rule_checks(db, [broken], now=march, settings=get_settings())
    assert not _events(db, "rules.check_reminded")
    reminder_service.remind_rule_checks(db, [working], now=march, settings=get_settings())
    assert len(working.sent) == 1


# --- warnings -------------------------------------------------------------------

WARNING = "The <b>72 hours</b> become 96 on 1 June. Corvin's update is on its way."


def test_a_warning_shows_on_every_affected_incident_until_removed(app_client, db):
    incident = post_webhook(app_client)
    _login(app_client)
    resp = app_client.post("/rules/warning", data={"regime": "gdpr", "text": WARNING})
    assert "Warning posted" in resp.text

    path = f"/incidents/{incident['id']}"
    page = _page(app_client, path)
    assert "Warning about the GDPR rules" in page and "become 96 on 1 June" in page
    assert "<b>72 hours</b>" not in page  # shown as text
    assert _user(db).display_label() in page
    body = app_client.get(f"/api/incidents/{incident['id']}", headers=bearer(app_client, "analyst")).json()
    (warning,) = body["rule_warnings"]
    assert warning["regime"] == "gdpr" and warning["text"] == WARNING
    assert warning["posted_by"] == _user(db).display_label() and warning["posted_at"]

    # Counted together under DORA alone, so GDPR is not its concern.
    db.expire_all()
    stored = db.get(Incident, incident["id"])
    stored.regulatory_profile = {
        "entity_type": "credit_institution",
        "member_state": "FI",
        "regimes": ["dora"],
    }
    db.commit()
    assert "Warning about the GDPR rules" not in _page(app_client, path)
    stored.regulatory_profile = None
    db.commit()

    # Asking for the analyst's token above also signed the analyst in.
    resp = app_client.post("/rules/warning/remove", data={"regime": "gdpr"})
    assert permissions.denial_message(permissions.Action.CHECK_RULES) in resp.text
    _login(app_client)
    resp = app_client.post("/rules/warning/remove", data={"regime": "gdpr"})
    assert "Warning removed" in resp.text
    assert "Warning about the GDPR rules" not in _page(app_client, path)
    (posted,), (removed,) = _events(db, "rules.warning_posted"), _events(db, "rules.warning_removed")
    assert posted.payload == {"regime": "gdpr", "text": WARNING, "replaces": None}
    assert removed.payload == {"regime": "gdpr", "text": WARNING}
    assert posted.actor_id == removed.actor_id == _user(db).id
    assert verify_full_trail(db).ok


def test_a_new_warning_replaces_the_old_one_and_the_trail_keeps_both(app_client, db):
    rules_service.post_warning(db, "dora", "The first text of it.", actor=_user(db))
    rules_service.post_warning(db, "gdpr", "About something else.", actor=_user(db))
    rules_service.post_warning(db, "dora", "The second text of it.", actor=_user(db))
    db.expire_all()
    config = db.get(CustomerConfig, SINGLETON_ID)
    assert {k: v["text"] for k, v in config.rule_warnings.items()} == {
        "dora": "The second text of it.",
        "gdpr": "About something else.",
    }
    assert _events(db, "rules.warning_posted")[-1].payload["replaces"] == "The first text of it."


@pytest.mark.parametrize("text", ["", "   ", "Short", "x" * 501])
def test_a_warning_says_something_and_not_too_much(app_client, db, text):
    _login(app_client)
    resp = app_client.post("/rules/warning", data={"regime": "dora", "text": text})
    assert "between 10 and 500 characters" in resp.text
    db.expire_all()
    assert db.get(CustomerConfig, SINGLETON_ID).rule_warnings == {}


def test_removing_a_warning_twice_records_it_once(db):
    rules_service.post_warning(db, "dora", "The limits changed.", actor=_user(db))
    assert rules_service.remove_warning(db, "dora", actor=_user(db)) is True
    assert rules_service.remove_warning(db, "dora", actor=_user(db)) is False
    assert len(_events(db, "rules.warning_removed")) == 1
