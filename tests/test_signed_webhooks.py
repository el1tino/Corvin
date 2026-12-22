"""Brief item H2: webhook senders are trusted only as far as their credential.

Each source has its own secret (two during a rotation) and signs the
message ID, timestamp and body the Standard Webhooks way. The source is the
one whose secret verified the signature, never the payload's claim. The
sender's detection and awareness times are kept as claims next to the
receipt time; awareness starts at receipt and only a named person confirms
or moves it. Every attempt is logged with its source, time and body hash;
an invalid payload from a known source is quarantined. Per-source limits
count in the database, so they hold across a restart and across workers.
"""

from __future__ import annotations

import json
import time
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    OTHER_SOURCE_SECRET,
    WEBHOOK_SECRET,
    bearer,
    post_webhook,
    readable,
    sign,
)

URL = "/webhook/incidents"


def _payload(**changes) -> dict:
    return {**DEMO_WEBHOOK_PAYLOAD, "source_reference": uuid.uuid4().hex, **changes}


def _post(client, payload: dict | bytes, *, secret=WEBHOOK_SECRET, msg_id=None, ts=None, headers=None):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    signed = sign(body, secret, msg_id=msg_id, ts=ts)
    return client.post(
        URL, content=body, headers={"Content-Type": "application/json", **signed, **(headers or {})}
    )


def _deliveries(client, **params) -> list[dict]:
    resp = client.get("/api/webhook-deliveries", params=params, headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()["deliveries"]


# --- signatures ------------------------------------------------------------------------


def test_a_signed_call_from_a_known_source_creates_the_incident(app_client):
    resp = _post(app_client, _payload())
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["source_system"] == "phishing-scanner"
    [delivery] = _deliveries(app_client)
    assert delivery["outcome"] == "accepted" and delivery["source"] == "phishing-scanner"
    assert delivery["incident_id"] == body["id"] and len(delivery["body_sha256"]) == 64


def test_the_old_shared_token_is_refused(app_client):
    resp = app_client.post(URL, json=_payload(), headers={"X-Webhook-Token": "test-webhook-token"})
    assert resp.status_code == 401


def test_a_wrong_signature_or_unknown_secret_is_refused_and_logged(app_client):
    payload = _payload()
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json", **sign(body, WEBHOOK_SECRET)}
    tampered = app_client.post(URL, content=body.replace(b"Phishing", b"Fishing"), headers=headers)
    assert tampered.status_code == 401
    unknown = _post(app_client, _payload(), secret="whsec_" + "QUJD" * 8)
    assert unknown.status_code == 401
    logged = _deliveries(app_client, outcome="unauthorized")
    assert len(logged) == 2 and all(d["source"] is None and d["quarantined_body"] is None for d in logged)


def test_an_old_timestamp_is_refused(app_client):
    resp = _post(app_client, _payload(), ts=int(time.time()) - 600)
    assert resp.status_code == 401 and "timestamp" in resp.json()["detail"]


def test_a_replayed_message_creates_nothing_new(app_client):
    payload = _payload()
    first = _post(app_client, payload, msg_id="msg_replay_1")
    again = _post(app_client, payload, msg_id="msg_replay_1")
    assert first.status_code == 201 and again.status_code == 200
    assert again.json()["id"] == first.json()["id"] and again.json()["repeat_delivery"] is True
    assert [d["outcome"] for d in _deliveries(app_client)] == ["duplicate", "accepted"]


def test_two_secrets_are_valid_during_a_rotation(app_client, monkeypatch):
    from conftest import ROTATED_SECRET

    assert _post(app_client, _payload(), secret=WEBHOOK_SECRET).status_code == 201
    assert _post(app_client, _payload(), secret=ROTATED_SECRET).status_code == 201


# --- identity from the credential -----------------------------------------------------


def test_the_source_comes_from_the_credential_not_the_payload(app_client):
    spoofed = _post(app_client, _payload(source_system="wazuh"))
    assert spoofed.status_code == 422 and "wazuh" in spoofed.json()["detail"]
    unnamed = {k: v for k, v in _payload().items() if k != "source_system"}
    resp = _post(app_client, unnamed, secret=OTHER_SOURCE_SECRET)
    assert resp.status_code == 201 and resp.json()["source_system"] == "siem"


def test_an_invalid_payload_from_a_known_source_is_quarantined(app_client):
    resp = _post(app_client, {"title": "No schema version"})
    assert resp.status_code == 422
    [delivery] = _deliveries(app_client, outcome="invalid")
    assert delivery["source"] == "phishing-scanner"
    assert json.loads(delivery["quarantined_body"]) == {"title": "No schema version"}


def test_a_body_over_the_size_limit_is_refused_and_logged(app_client):
    resp = _post(app_client, _payload(description="x" * 300_000))
    assert resp.status_code == 413
    [delivery] = _deliveries(app_client, outcome="too_large")
    assert delivery["quarantined_body"] is None


# --- times ---------------------------------------------------------------------------------


def test_awareness_starts_at_receipt_and_the_claims_are_kept(app_client):
    before = datetime.now(UTC)
    body = _post(app_client, _payload()).json()
    received = datetime.fromisoformat(body["received_at"])
    assert before - timedelta(seconds=1) <= received <= datetime.now(UTC)
    assert datetime.fromisoformat(body["awareness_at"]) == received
    assert body["claimed_awareness_at"].startswith("2026-03-10T08:15")
    assert body["claimed_detected_at"].startswith("2026-03-10T08:00")
    assert body["detected_at"].startswith("2026-03-10T08:00")
    assert body["awareness_confirmed_by"] is None


def test_a_named_person_confirms_or_moves_the_awareness_time(app_client):
    incident_id = _post(app_client, _payload()).json()["id"]
    analyst = bearer(app_client, "analyst")
    resp = app_client.post(
        f"/api/incidents/{incident_id}/awareness",
        json={"awareness_at": "2026-03-10T08:15:00+00:00"},
        headers=analyst,
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["awareness_at"].startswith("2026-03-10T08:15")
    assert body["awareness_confirmed_by"] == "Alice Analyst (analyst)" and body["awareness_confirmed_at"]


def test_a_detection_claimed_in_the_future_is_invalid(app_client):
    future = (datetime.now(UTC) + timedelta(hours=2)).isoformat()
    resp = _post(app_client, _payload(detected_at=future))
    assert resp.status_code == 422


# --- limits ----------------------------------------------------------------------------------


def test_limits_are_per_source_and_counted_in_the_database(app_client, monkeypatch):
    from app.api import webhook_auth

    monkeypatch.setattr(webhook_auth, "_limit_for", lambda source: 2)
    assert _post(app_client, _payload()).status_code == 201
    assert _post(app_client, _payload()).status_code == 201
    limited = _post(app_client, _payload())
    assert limited.status_code == 429
    # Another source has its own budget.
    assert _post(app_client, _payload(source_system="siem"), secret=OTHER_SOURCE_SECRET).status_code == 201
    assert _deliveries(app_client, outcome="rate_limited")[0]["source"] == "phishing-scanner"


@pytest.mark.parametrize(
    ("headers", "detail"),
    [
        ({}, "required"),
        ({"webhook-id": "has.a.dot", "webhook-timestamp": "1", "webhook-signature": "v1,AAAA"}, "webhook-id"),
        ({"webhook-id": "m1", "webhook-timestamp": "soon", "webhook-signature": "v1,AAAA"}, "whole seconds"),
        (
            {"webhook-id": "m1", "webhook-timestamp": "9" * 11, "webhook-signature": "v1,AAAA"},
            "whole seconds",
        ),
        ({"webhook-id": "m1", "webhook-timestamp": "1", "webhook-signature": "v2,AAAA v1,***"}, "required"),
    ],
)
def test_malformed_signature_headers_are_refused(app_client, headers, detail):
    resp = app_client.post(URL, content=json.dumps(_payload()).encode(), headers=headers)
    assert resp.status_code == 401 and detail in resp.json()["detail"]


def test_a_stale_call_with_a_good_signature_is_logged_under_its_source(app_client):
    _post(app_client, _payload(), ts=int(time.time()) + 600)
    [delivery] = _deliveries(app_client, outcome="unauthorized")
    assert delivery["source"] == "phishing-scanner" and delivery["message_id"]


def test_one_of_several_signatures_is_enough(app_client):
    body = json.dumps(_payload()).encode()
    signed = sign(body, WEBHOOK_SECRET)
    signed["webhook-signature"] = "v1,bm90IGl0 " + signed["webhook-signature"]
    resp = app_client.post(URL, content=body, headers={"Content-Type": "application/json", **signed})
    assert resp.status_code == 201


def test_a_rate_limited_message_goes_through_when_sent_again(app_client, monkeypatch):
    from app.api import webhook_auth

    monkeypatch.setattr(webhook_auth, "_limit_for", lambda source: 1)
    assert _post(app_client, _payload()).status_code == 201
    payload = _payload()
    assert _post(app_client, payload, msg_id="msg_retry").status_code == 429
    monkeypatch.setattr(webhook_auth, "_limit_for", lambda source: 5)
    assert _post(app_client, payload, msg_id="msg_retry").status_code == 201


def test_two_copies_of_a_message_at_once_are_processed_once(app_client, monkeypatch):
    """The second copy passes the replay check before the first is stored;
    the unique key on accepted deliveries stops it."""
    from app.services import webhook_service

    payload = _payload(source_reference=None)
    first = _post(app_client, payload, msg_id="msg_twice")
    real = webhook_service.accepted_delivery
    calls = []

    def missed_once(db, source, message_id):
        calls.append(message_id)
        return None if len(calls) == 1 else real(db, source, message_id)

    monkeypatch.setattr(webhook_service, "accepted_delivery", missed_once)
    again = _post(app_client, payload, msg_id="msg_twice")
    assert again.status_code == 200 and again.json()["id"] == first.json()["id"]
    assert [d["outcome"] for d in _deliveries(app_client)] == ["duplicate", "accepted"]


def test_a_delivery_that_loses_the_race_for_its_alert_is_still_logged(app_client, monkeypatch):
    from app.services import incident_service

    payload = _payload()
    first = _post(app_client, payload).json()
    real = incident_service._find_by_source_key
    calls = []

    def stale(db, key):
        calls.append(key)
        return None if len(calls) == 1 else real(db, key)

    monkeypatch.setattr(incident_service, "_find_by_source_key", stale)
    again = _post(app_client, payload)
    assert again.status_code == 200 and again.json()["id"] == first["id"]
    accepted = _deliveries(app_client, outcome="accepted")
    assert len(accepted) == 2 and accepted[0]["status_code"] == 200
    assert "repeat of alert" in accepted[0]["detail"]


def test_a_time_without_an_offset_is_read_as_utc(app_client):
    body = _post(app_client, _payload(detected_at="2026-03-10T08:00:00", awareness_at=None)).json()
    assert body["claimed_detected_at"] == "2026-03-10T08:00:00+00:00"
    assert body["claimed_awareness_at"] is None


def test_only_compliance_and_admin_see_the_delivery_log(app_client):
    analyst = bearer(app_client, "analyst")
    assert app_client.get("/api/webhook-deliveries", headers=analyst).status_code == 403
    admin = bearer(app_client, "admin")
    assert app_client.get("/api/webhook-deliveries", headers=admin).status_code == 200


def test_the_demo_sender_signs_calls_the_server_accepts():
    from app.api import webhook_auth
    from app.config import DEMO_WEBHOOK_SECRET, Settings
    from app.schemas.webhook import WebhookIncidentIn
    from scripts import phishing_scanner_webhook_client as sender

    assert sender.DEMO_SECRET == DEMO_WEBHOOK_SECRET
    body = json.dumps(sender.build_payload(affected_mailboxes=1, records_exfiltrated=4300)).encode()
    defaults = Settings.model_fields["webhook_sources"].default
    call = webhook_auth.verify(
        sender.signed_headers(body, DEMO_WEBHOOK_SECRET), body, defaults, datetime.now(UTC)
    )
    assert call.source == "phishing-scanner"
    assert WebhookIncidentIn.model_validate_json(body).awareness_at is not None


# --- confirming the awareness time ------------------------------------------------------


def _awareness(client, incident_id, role="analyst", **body):
    return client.post(f"/api/incidents/{incident_id}/awareness", json=body, headers=bearer(client, role))


def test_confirming_the_time_as_it_stands_names_the_person(app_client):
    incident = _post(app_client, _payload()).json()
    resp = _awareness(app_client, incident["id"], role="compliance")
    assert resp.status_code == 200
    body = resp.json()
    assert body["awareness_at"] == incident["awareness_at"]
    assert body["awareness_confirmed_by"] == "Cara Compliance (compliance)"
    trail = app_client.get(
        f"/api/incidents/{incident['id']}/audit", headers=bearer(app_client, "compliance")
    ).json()["events"]
    [confirmed] = [e for e in readable(trail) if e["event_type"] == "incident.awareness_confirmed"]
    assert confirmed["payload"]["claimed_awareness_at"].startswith("2026-03-10T08:15")


def test_a_later_awareness_time_on_a_confirmed_incident_waits_for_a_second_person(app_client):
    from conftest import CONFIRM_REASON, classify_and_confirm

    incident = post_webhook(app_client, _payload())  # confirmed at the claimed 08:15
    classify_and_confirm(app_client, incident["id"], bearer(app_client, "compliance"), reason=CONFIRM_REASON)
    later = "2026-03-10T11:00:00+00:00"
    assert _awareness(app_client, incident["id"], awareness_at=later).status_code == 422  # no reason
    held = _awareness(
        app_client, incident["id"], awareness_at=later, reason="The SOC only escalated at eleven o'clock."
    )
    assert held.status_code == 202
    body = held.json()
    assert body["awareness_at"].startswith("2026-03-10T08:15")
    assert any(a["status"] == "pending" for a in body["approvals"])


def test_awareness_cannot_be_in_the_future_or_on_a_closed_incident(app_client):
    incident_id = post_webhook(app_client, _payload())["id"]
    future = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
    assert _awareness(app_client, incident_id, awareness_at=future).status_code == 422

    from app.database import get_session_factory
    from app.models import Incident, IncidentStatus

    with get_session_factory()() as db:
        db.get(Incident, incident_id).status = IncidentStatus.CLOSED
        db.commit()
    assert _awareness(app_client, incident_id).status_code == 409


def test_a_manual_incident_is_confirmed_by_its_creator(app_client):
    resp = app_client.post(
        "/api/incidents",
        json={"title": "Outage", "awareness_at": "2026-03-10T08:15:00Z", "facts": {}},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["awareness_confirmed_by"] == "Alice Analyst (analyst)"
    assert resp.json()["received_at"] is None


# --- the incident page -----------------------------------------------------------------


def _login(client, role="analyst"):
    from conftest import PASSWORD, USERS

    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_page_asks_a_person_to_confirm_and_can_take_the_senders_time(app_client):
    incident_id = _post(app_client, _payload()).json()["id"]
    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "The awareness time has not been confirmed by a person" in page
    assert "Alert received" in page and "from phishing-scanner" in page
    assert 'name="use" value="claim"' in page

    done = app_client.post(f"/incidents/{incident_id}/awareness", data={"use": "claim"})
    assert done.status_code == 200 and "Awareness time confirmed by Alice Analyst" in done.text
    assert "confirmed by Alice Analyst (analyst)" in done.text
    assert "Confirm or change the awareness time" in done.text
    assert 'name="use" value="claim"' not in done.text  # it is the time now


def test_the_page_form_explains_what_it_refused(app_client):
    from conftest import CONFIRM_REASON, classify_and_confirm

    incident_id = post_webhook(app_client, _payload())["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"), reason=CONFIRM_REASON)
    _login(app_client)
    garbled = app_client.post(f"/incidents/{incident_id}/awareness", data={"awareness_at": "yesterday"})
    assert "Nothing saved. The awareness time is not a date and time" in garbled.text
    later = {"awareness_at": "2026-03-10T11:00"}
    no_reason = app_client.post(f"/incidents/{incident_id}/awareness", data=later)
    assert "Nothing saved." in no_reason.text
    held = app_client.post(
        f"/incidents/{incident_id}/awareness",
        data={**later, "change_reason": "The SOC only escalated at eleven o'clock."},
    )
    assert "held for a second person" in held.text


def test_the_audit_page_lists_webhook_calls_with_quarantined_payloads(app_client):
    _post(app_client, {"title": "No schema version"})
    _post(app_client, _payload())
    _login(app_client, "compliance")
    page = app_client.get("/audit").text
    assert "Webhook calls" in page and "phishing-scanner" in page
    assert "Quarantined payload" in page and "No schema version" in page
    assert "badge-delivery-accepted" in page and "badge-delivery-invalid" in page


def test_an_alert_from_before_the_claims_were_kept_says_the_sender_set_its_time(app_client):
    """Migration 0016 leaves such an alert's awareness time as the sender set it, unconfirmed."""
    from app.database import get_session_factory
    from app.models import Incident

    incident_id = _post(app_client, _payload()).json()["id"]
    with get_session_factory()() as db:
        incident = db.get(Incident, incident_id)
        incident.awareness_at = incident.claimed_awareness_at
        db.commit()
    _login(app_client)
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "The sending system set it, before Corvin kept senders" in page
    assert "It is the time the alert arrived" not in page
