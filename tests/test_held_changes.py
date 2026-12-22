"""Brief item C6, part three: a second person checks clock overrides and
applicability exclusions.

A change that would make a deadline still to be met fall later, or no
longer be due, or that would stop a regime applying, is held: it needs a
reason and does not apply until a second person checks it. Until then the
earlier deadlines keep running, so the check can never be what causes a
late filing. A change that only brings deadlines forward applies at once.
The emergency path applies a held change at once, flagged for review; a
disagreement after that undoes it.

The held changes are profile corrections and detection or awareness time
edits on a confirmed incident, and Settings changes that stop a regime
applying once applicability has been set up.
"""

from __future__ import annotations

from datetime import UTC, datetime
from urllib.parse import unquote

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    bearer,
    classify_and_confirm,
    post_webhook,
    readable,
)
from test_reminders import FakeChannel, send

REASON = "The alert time was the scanner's, the team only saw it in the evening."
DISAGREE = "The SOC ticket shows the team saw it at 08:15, keep the earlier time."
ALONE = "Nobody else is on duty this weekend and the change cannot wait."
LATER_AWARENESS = "2026-03-10T20:00:00+00:00"
FINNISH_BANK = {"member_state": "FI", "entity_type": "credit_institution", "regimes": ["dora", "gdpr"]}
SECOND_ADMIN = ("ada2@corvin.test", "Aino Admin")


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    session = get_session_factory()()
    yield session
    session.close()


def _get(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()


def _confirmed(client, ref="C6C-1"):
    incident_id = post_webhook(client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": ref})["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _due(body, framework, label):
    clock = body["clocks"]["frameworks"][framework]
    return next(d["due_at"] for d in clock["deadlines"] if d["label"] == label)


def _move_awareness(client, incident_id, awareness, reason=None, role="analyst"):
    body = {"facts": DEMO_WEBHOOK_PAYLOAD["facts"], "awareness_at": awareness}
    if reason is not None:
        body["reason"] = reason
    return client.patch(f"/api/incidents/{incident_id}/facts", json=body, headers=bearer(client, role))


def _act(client, check_id, verb, role, text=None, headers=None):
    body = {"note": text} if verb != "emergency" else {"reason": text}
    return client.post(
        f"/api/approvals/{check_id}/{verb}", json=body, headers=headers or bearer(client, role)
    )


def _setup_finnish_bank(client):
    resp = client.patch("/api/config", json=FINNISH_BANK, headers=bearer(client, "admin"))
    assert resp.status_code == 200, resp.text


def _second_admin(client):
    from app.auth.security import hash_password
    from app.database import get_session_factory
    from app.models import Role, User

    with get_session_factory()() as session:
        email, name = SECOND_ADMIN
        session.add(
            User(email=email, full_name=name, role=Role.ADMIN, hashed_password=hash_password(PASSWORD))
        )
        session.commit()
    resp = client.post("/auth/token", data={"username": SECOND_ADMIN[0], "password": PASSWORD})
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _facts_form():
    """The demo facts as the facts form posts them."""
    return {
        name: ("yes" if value else "no") if isinstance(value, bool) else str(value)
        for name, value in DEMO_WEBHOOK_PAYLOAD["facts"].items()
    }


def _held(body, kind):
    return [c for c in body["approvals"] if c["kind"] == kind and c["status"] == "pending"]


# --- detection and awareness times ---------------------------------------------------


def test_a_later_awareness_time_needs_a_reason_and_changes_nothing_without_one(app_client):
    incident_id = _confirmed(app_client)
    before = _get(app_client, incident_id)
    facts = {**DEMO_WEBHOOK_PAYLOAD["facts"], "downtime_minutes": 50}
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": facts, "awareness_at": LATER_AWARENESS},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 422
    assert "second person" in resp.json()["detail"] and "reason" in resp.json()["detail"]
    after = _get(app_client, incident_id)
    assert after["awareness_at"] == before["awareness_at"]
    assert after["facts"]["downtime_minutes"] == before["facts"]["downtime_minutes"]


def test_a_later_awareness_time_is_held_and_the_earlier_deadlines_keep_running(app_client):
    incident_id = _confirmed(app_client)
    gdpr_before = _due(_get(app_client, incident_id), "gdpr", "Supervisory authority notification")

    resp = _move_awareness(app_client, incident_id, LATER_AWARENESS, REASON)
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["awareness_at"].startswith("2026-03-10T08:15")  # not applied
    assert _due(body, "gdpr", "Supervisory authority notification") == gdpr_before
    (check,) = _held(body, "timestamps")
    assert check["requested_by"] == "Alice Analyst (analyst)" and check["reason"] == REASON
    assert check["from"] == {"awareness_at": "2026-03-10T08:15:00+00:00"}
    assert check["to"] == {"awareness_at": LATER_AWARENESS}
    assert (
        "GDPR supervisory authority notification: due 2026-03-13 08:15 UTC, would be 2026-03-13 20:00 UTC"
        in check["effects"]
    )
    assert "gdpr" in check["frameworks"]


def test_an_earlier_awareness_time_applies_at_once(app_client):
    incident_id = _confirmed(app_client)
    resp = _move_awareness(app_client, incident_id, "2026-03-10T07:00:00+00:00")
    assert resp.status_code == 200, resp.text
    assert resp.json()["awareness_at"].startswith("2026-03-10T07:00")
    assert resp.json()["approvals"] == []


def test_times_on_an_unconfirmed_incident_apply_at_once(app_client):
    incident_id = post_webhook(app_client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": "C6C-UNC"})["id"]
    resp = _move_awareness(app_client, incident_id, LATER_AWARENESS)
    assert resp.status_code == 200, resp.text
    assert resp.json()["awareness_at"].startswith("2026-03-10T20:00")


def test_a_second_person_applies_the_held_time(app_client):
    incident_id = _confirmed(app_client)
    (check,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")

    # Not the person who asked, nor the person who confirmed the classification.
    assert _act(app_client, check["id"], "approve", "analyst").status_code == 403
    refused = _act(app_client, check["id"], "approve", "compliance")
    assert refused.status_code == 403 and "confirmed the classification" in refused.json()["detail"]

    resp = _act(app_client, check["id"], "approve", "admin", "Checked against the SOC ticket.")
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "approved"
    body = _get(app_client, incident_id)
    assert body["awareness_at"].startswith("2026-03-10T20:00")
    assert _due(body, "gdpr", "Supervisory authority notification").startswith("2026-03-13T20:00")

    trail = app_client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(app_client, "admin"))
    events = readable(trail.json()["events"])
    # The last change of time; the first is the analyst confirming the sender's claim.
    changed = [e for e in events if e["event_type"] == "incident.timestamps_changed"][-1]
    assert "Ada Admin" in changed["summary"] and "Alice Analyst" in changed["summary"]
    assert [e for e in events if e["event_type"] == "deadlines.calculated"][-1]["payload"]["version"] == 2


def test_disagreeing_discards_a_held_change(app_client):
    incident_id = _confirmed(app_client)
    (check,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")
    assert _act(app_client, check["id"], "reject", "admin", "short").status_code == 422
    resp = _act(app_client, check["id"], "reject", "admin", DISAGREE)
    assert resp.status_code == 200 and resp.json()["status"] == "rejected"
    body = _get(app_client, incident_id)
    assert body["awareness_at"].startswith("2026-03-10T08:15")
    assert body["status"] == "confirmed" and body["review"] is None  # nothing to re-decide


def test_the_emergency_path_applies_at_once_and_a_later_disagreement_undoes_it(app_client):
    incident_id = _confirmed(app_client)
    (check,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")

    resp = _act(app_client, check["id"], "emergency", "analyst", ALONE)
    assert resp.status_code == 200, resp.text
    assert resp.json()["emergency"] is True and resp.json()["status"] == "pending"
    assert _get(app_client, incident_id)["awareness_at"].startswith("2026-03-10T20:00")

    resp = _act(app_client, check["id"], "reject", "admin", DISAGREE)
    assert resp.status_code == 200 and resp.json()["status"] == "rejected"
    body = _get(app_client, incident_id)
    assert body["awareness_at"].startswith("2026-03-10T08:15")  # undone: the earlier deadlines are back
    assert _due(body, "gdpr", "Supervisory authority notification").startswith("2026-03-13T08:15")


def test_a_reviewed_emergency_change_stays(app_client):
    incident_id = _confirmed(app_client)
    (check,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")
    _act(app_client, check["id"], "emergency", "analyst", ALONE)
    resp = _act(app_client, check["id"], "approve", "admin")
    assert resp.status_code == 200 and resp.json()["status"] == "approved"
    assert _get(app_client, incident_id)["awareness_at"].startswith("2026-03-10T20:00")


def test_a_held_change_that_went_stale_lapses(app_client):
    incident_id = _confirmed(app_client)
    (check,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")
    # Meanwhile someone sets an earlier time, which applies at once.
    assert _move_awareness(app_client, incident_id, "2026-03-10T08:05:00+00:00").status_code == 200

    resp = _act(app_client, check["id"], "approve", "admin")
    assert resp.status_code == 409 and "changed since" in resp.json()["detail"]
    assert (
        app_client.get(f"/api/approvals/{check['id']}", headers=bearer(app_client, "admin")).json()["status"]
        == "lapsed"
    )
    assert _get(app_client, incident_id)["awareness_at"].startswith("2026-03-10T08:05")


def test_a_newer_request_replaces_an_older_one(app_client):
    incident_id = _confirmed(app_client)
    (first,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")
    body = _move_awareness(app_client, incident_id, "2026-03-10T21:00:00+00:00", REASON).json()
    (second,) = _held(body, "timestamps")
    assert second["id"] != first["id"]
    statuses = {c["id"]: c["status"] for c in body["approvals"]}
    assert statuses[first["id"]] == "lapsed"


def test_a_held_change_blocks_closing_until_decided(app_client):
    incident_id = _confirmed(app_client)
    _move_awareness(app_client, incident_id, LATER_AWARENESS, REASON)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/close",
        json={
            "root_cause": "outside_attack",
            "exception": "reported_outside_corvin",
            "justification": "Reported by phone to the FIN-FSA duty desk.",
        },
        headers=bearer(app_client, "compliance"),
    )
    assert resp.status_code == 409 and "second person" in resp.text


# --- profile corrections ---------------------------------------------------------


def test_a_correction_that_drops_a_regime_is_held(app_client):
    _setup_finnish_bank(app_client)
    incident_id = _confirmed(app_client)
    url = f"/api/incidents/{incident_id}/profile"
    resp = app_client.post(
        url, json={"regimes": ["dora"], "reason": REASON}, headers=bearer(app_client, "compliance")
    )
    assert resp.status_code == 202, resp.text
    body = resp.json()
    assert body["regulatory_profile"]["version"] == 1 and body["regulatory_profile"]["regimes"] == [
        "dora",
        "gdpr",
    ]
    (check,) = _held(body, "profile_correction")
    assert check["frameworks"] == ["gdpr"]
    assert "GDPR would no longer apply to this incident" in check["effects"]
    assert check["to"]["regimes"] == ["dora"] and check["from"]["regimes"] == ["dora", "gdpr"]

    # The checker needs the right to correct a profile: not an analyst.
    assert _act(app_client, check["id"], "approve", "analyst").status_code == 403
    assert _act(app_client, check["id"], "approve", "compliance").status_code == 403  # who asked
    assert _act(app_client, check["id"], "approve", "admin").status_code == 200
    profile = _get(app_client, incident_id)["regulatory_profile"]
    assert (profile["version"], profile["regimes"], profile["reason"]) == (2, ["dora"], REASON)


def test_a_correction_that_moves_nothing_later_applies_at_once(app_client):
    _setup_finnish_bank(app_client)
    incident_id = _confirmed(app_client)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/profile",
        json={"nis2_identified_entity": True, "reason": REASON},
        headers=bearer(app_client, "compliance"),
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["regulatory_profile"]["version"] == 2
    assert resp.json()["approvals"] == []


def test_a_correction_that_moves_a_deadline_later_is_held(app_client):
    """Aware and found major on a Saturday: an investment firm gets weekend
    relief, a credit institution does not (2025/301 Article 5(4)-(6))."""
    admin, compliance = bearer(app_client, "admin"), bearer(app_client, "compliance")
    app_client.patch(
        "/api/config",
        json={"member_state": "NL", "entity_type": "credit_institution", "regimes": ["dora", "gdpr"]},
        headers=admin,
    )
    payload = {
        **DEMO_WEBHOOK_PAYLOAD,
        "source_reference": "C6C-WEEKEND",
        "detected_at": "2026-03-14T08:00:00Z",
        "awareness_at": "2026-03-14T08:15:00Z",
    }
    incident_id = post_webhook(app_client, payload)["id"]
    classify_and_confirm(app_client, incident_id, compliance)
    from app.database import get_session_factory
    from app.models import Incident

    with get_session_factory()() as session:
        (run,) = [r for r in session.get(Incident, incident_id).classification_runs if r.is_confirmed]
        run.confirmed_at = datetime(2026, 3, 14, 9, 0, tzinfo=UTC)
        session.commit()
    assert _due(_get(app_client, incident_id), "dora", "Initial notification") == "2026-03-14T13:00:00+00:00"

    resp = app_client.post(
        f"/api/incidents/{incident_id}/profile",
        json={"entity_type": "investment_firm", "reason": REASON},
        headers=compliance,
    )
    assert resp.status_code == 202, resp.text
    (check,) = _held(resp.json(), "profile_correction")
    assert (
        "DORA initial notification: due 2026-03-14 13:00 UTC, would be 2026-03-16 11:00 UTC"
        in check["effects"]
    )
    assert _due(resp.json(), "dora", "Initial notification") == "2026-03-14T13:00:00+00:00"


# --- Settings ------------------------------------------------------------------------


def test_the_first_setup_of_applicability_is_not_held(app_client):
    _setup_finnish_bank(app_client)
    config = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()
    assert config["regimes"] == ["dora", "gdpr"] and config["held_changes"] == []


def test_a_settings_change_that_stops_a_regime_applying_is_held(app_client):
    _setup_finnish_bank(app_client)
    admin = bearer(app_client, "admin")
    change = {"regimes": ["dora"], "entity_name": "Korppi Demo Bank"}
    refused = app_client.patch("/api/config", json=change, headers=admin)
    assert refused.status_code == 422 and "second person" in refused.json()["detail"]
    assert app_client.get("/api/config", headers=admin).json()["entity_name"] != "Korppi Demo Bank"

    resp = app_client.patch("/api/config", json={**change, "reason": REASON}, headers=admin)
    assert resp.status_code == 202, resp.text
    config = resp.json()
    assert config["regimes"] == ["dora", "gdpr"]  # held
    assert config["entity_name"] == "Korppi Demo Bank"  # the rest applies at once
    (check,) = config["held_changes"]
    assert check["kind"] == "settings_exclusion" and check["frameworks"] == ["gdpr"]
    assert check["to"] == {"regimes": ["dora"]}
    assert any("GDPR would stop applying" in e for e in check["effects"])

    # Another admin must check it: not the one who asked, not compliance.
    assert _act(app_client, check["id"], "approve", "admin").status_code == 403
    assert _act(app_client, check["id"], "approve", "compliance").status_code == 403
    resp = _act(app_client, check["id"], "approve", None, headers=_second_admin(app_client))
    assert resp.status_code == 200, resp.text
    config = app_client.get("/api/config", headers=admin).json()
    assert config["regimes"] == ["dora"] and config["held_changes"] == []


def test_one_admin_settles_a_settings_exclusion_alone(app_client):
    _setup_finnish_bank(app_client)
    admin = bearer(app_client, "admin")
    resp = app_client.patch("/api/config", json={"regimes": ["dora"], "reason": REASON}, headers=admin)
    (check,) = resp.json()["held_changes"]
    resp = _act(app_client, check["id"], "emergency", "admin", ALONE)
    assert resp.status_code == 200 and resp.json()["emergency"] is True
    config = app_client.get("/api/config", headers=admin).json()
    assert config["regimes"] == ["dora"]
    (flagged,) = config["held_changes"]  # still listed until someone reviews it
    assert flagged["emergency"] is True


def test_the_settings_page_shows_and_decides_a_held_change(app_client):
    _setup_finnish_bank(app_client)
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    form = {
        "entity_name": "Korppi Demo Bank",
        "member_state": "FI",
        "default_timezone": "Europe/Helsinki",
        "entity_type": "credit_institution",
        "regimes": ["dora"],
    }
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 422 and "second person" in resp.text  # no reason given
    resp = app_client.post("/settings", data={**form, "reason": REASON}, follow_redirects=False)
    assert "held for a second person" in unquote(resp.headers["location"]).lower()

    page = app_client.get("/settings").text
    assert "Waiting for a second person" in page and "GDPR would stop applying" in page
    assert "the team only saw it in the evening" in page and 'name="reason"' in page
    dashboard = app_client.get("/dashboard").text
    assert "A change to Settings waits for a second person" in dashboard

    config = app_client.get("/api/config", headers=bearer(app_client, "admin")).json()
    (check,) = config["held_changes"]
    assert f'action="/settings/approvals/{check["id"]}/emergency"' in page
    resp = app_client.post(
        f"/settings/approvals/{check['id']}/emergency", data={"reason": ALONE}, follow_redirects=False
    )
    assert resp.headers["location"].startswith("/settings")
    assert "emergency path" in unquote(resp.headers["location"])
    assert app_client.get("/api/config", headers=bearer(app_client, "admin")).json()["regimes"] == ["dora"]


# --- the incident page and alerts -------------------------------------------------


def test_the_incident_page_shows_and_decides_a_held_change(app_client):
    incident_id = _confirmed(app_client)
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert 'name="change_reason"' in page  # on the facts form

    form = {**_facts_form(), "awareness_at": "2026-03-10T20:00", "change_reason": ""}
    resp = app_client.post(f"/incidents/{incident_id}/facts", data=form, follow_redirects=False)
    assert "second person" in unquote(resp.headers["location"])
    assert _get(app_client, incident_id)["awareness_at"].startswith("2026-03-10T08:15")

    form["change_reason"] = REASON
    resp = app_client.post(f"/incidents/{incident_id}/facts", data=form, follow_redirects=False)
    assert "held for a second person" in unquote(resp.headers["location"]).lower()
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Awareness time" in page and "would be 2026-03-13 20:00 UTC" in page

    (check,) = _held(_get(app_client, incident_id), "timestamps")  # before logging in: it signs in too
    app_client.cookies.clear()
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    resp = app_client.post(
        f"/incidents/{incident_id}/approvals/{check['id']}/approve", data={"note": ""}, follow_redirects=False
    )
    assert "applied" in unquote(resp.headers["location"]).lower()
    assert _get(app_client, incident_id)["awareness_at"].startswith("2026-03-10T20:00")


def test_a_held_change_alerts_without_the_reason(app_client, db):
    incident_id = _confirmed(app_client)
    _move_awareness(app_client, incident_id, LATER_AWARENESS, REASON)
    channel = FakeChannel()
    send(db, [channel], datetime.now(UTC))
    subject = f"Corvin: a change on incident #{incident_id[:8]} waits for a second person"
    sent = dict(channel.sent)
    assert subject in sent
    assert "Alice Analyst" in sent[subject] and "not applied" in sent[subject]
    assert REASON not in sent[subject] and DEMO_WEBHOOK_PAYLOAD["title"] not in sent[subject]


def test_disagreeing_after_the_emergency_path_restores_the_regime(app_client):
    _setup_finnish_bank(app_client)
    admin = bearer(app_client, "admin")
    resp = app_client.patch("/api/config", json={"regimes": ["dora"], "reason": REASON}, headers=admin)
    (check,) = resp.json()["held_changes"]
    _act(app_client, check["id"], "emergency", "admin", ALONE)
    assert app_client.get("/api/config", headers=admin).json()["regimes"] == ["dora"]

    resp = _act(app_client, check["id"], "reject", None, DISAGREE, headers=_second_admin(app_client))
    assert resp.status_code == 200 and resp.json()["status"] == "rejected"
    config = app_client.get("/api/config", headers=admin).json()
    assert config["regimes"] == ["dora", "gdpr"] and config["held_changes"] == []


def test_a_profile_correction_applied_alone_is_undone_as_a_new_version(app_client):
    _setup_finnish_bank(app_client)
    incident_id = _confirmed(app_client)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/profile",
        json={"regimes": ["dora"], "reason": REASON},
        headers=bearer(app_client, "compliance"),
    )
    (check,) = _held(resp.json(), "profile_correction")
    _act(app_client, check["id"], "emergency", "compliance", ALONE)
    profile = _get(app_client, incident_id)["regulatory_profile"]
    assert (profile["version"], profile["regimes"], profile["set_by"]) == (
        2,
        ["dora"],
        "Cara Compliance (compliance)",
    )

    _act(app_client, check["id"], "reject", "admin", DISAGREE)
    profile = _get(app_client, incident_id)["regulatory_profile"]
    assert (profile["version"], profile["regimes"]) == (3, ["dora", "gdpr"])
    assert profile["set_by"] == "Ada Admin (admin)" and DISAGREE in profile["reason"]


def test_a_change_edited_again_since_is_not_undone(app_client):
    incident_id = _confirmed(app_client)
    (check,) = _held(_move_awareness(app_client, incident_id, LATER_AWARENESS, REASON).json(), "timestamps")
    _act(app_client, check["id"], "emergency", "analyst", ALONE)
    assert _move_awareness(app_client, incident_id, "2026-03-10T19:00:00+00:00").status_code == 200

    resp = _act(app_client, check["id"], "reject", "admin", DISAGREE)
    assert resp.status_code == 200 and resp.json()["status"] == "rejected"
    assert _get(app_client, incident_id)["awareness_at"].startswith("2026-03-10T19:00")  # left alone
    events = app_client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(app_client, "admin"))
    [kept] = [e for e in readable(events.json()["events"]) if e["event_type"] == "approval.not_undone"]
    assert "changed again" in kept["summary"]


def test_a_change_held_on_a_closed_incident_waits_for_it_to_be_reopened(app_client):
    """Corvin once let a change be asked for on a closed incident. Agreeing
    to one does not apply it there, and disagreeing leaves it closed."""
    from app.database import get_session_factory
    from app.models import Incident, IncidentStatus

    _setup_finnish_bank(app_client)
    incident_id = _confirmed(app_client)
    resp = app_client.post(
        f"/api/incidents/{incident_id}/profile",
        json={"regimes": ["dora"], "reason": REASON},
        headers=bearer(app_client, "compliance"),
    )
    (check,) = _held(resp.json(), "profile_correction")
    with get_session_factory()() as db:
        db.get(Incident, incident_id).status = IncidentStatus.CLOSED
        db.commit()

    agreed = _act(app_client, check["id"], "approve", "admin")
    assert agreed.status_code == 409 and "is closed" in agreed.json()["detail"]
    body = _get(app_client, incident_id)
    assert body["regulatory_profile"]["regimes"] != ["dora"]
    assert _held(body, "profile_correction")  # still waiting

    assert _act(app_client, check["id"], "reject", "admin", DISAGREE).status_code == 200
    assert _get(app_client, incident_id)["status"] == "closed"
