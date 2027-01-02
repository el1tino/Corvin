"""Brief item H5, part two: erasing an incident, and retention periods.

Owner answers 15 to 18 (docs/decisions.md):

- A compliance user asks for an incident to be erased, with one of three
  legal bases and a written note. A different person checks it, as with the
  other second-person checks; there is no emergency path for erasure. Only
  a closed incident can be erased.
- Erasing destroys the incident's audit keys, deletes the encrypted content
  of its audit events and clears the personal text from its records. It is
  itself an audit event, readable in the chain, with its legal basis. Staff
  names stay. The chain and every other incident still verify.
- Nothing may be left hanging: open second-person checks come first, and the
  reminders about an erased incident end with it.
- Each record type has a retention period in Settings, unset until the
  owner fills it in. Records past it are listed for a person to erase;
  nothing is erased automatically.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import (
    DORA_V2_NOT_MET,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    owner_engine,
    post_webhook,
    send_draft,
    send_webhook,
)
from sqlalchemy import JSON, String, text
from test_reliable_reminders import Channel

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_audit_export.py"
PERSONAL = "Mailbox of Jane Example compromised"
NOTE = "Closed for longer than the retention period; nothing pending with the authority."
DISAGREE = "The authority asked us to keep this one for an ongoing review."


def _engine():
    return owner_engine()


def _rows(statement: str, **params):
    with _engine().connect() as conn:
        return conn.execute(text(statement), params).all()


def _verify(client) -> dict:
    resp = client.post("/api/audit/verify", headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _run_script(tmp_path: Path, export: dict) -> subprocess.CompletedProcess:
    path = tmp_path / "export.json"
    path.write_text(json.dumps(export))
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(path)], capture_output=True, text=True)


def _incident(client, title: str = PERSONAL) -> str:
    return post_webhook(client, {"title": title, "description": f"{title}: forwarding rule found"})["id"]


def _closed(client, title: str = PERSONAL) -> str:
    incident_id = _incident(client, title)
    resp = client.post(
        f"/api/incidents/{incident_id}/close",
        json={"root_cause": "software_fault"},
        headers=bearer(client, "compliance"),
    )
    assert resp.status_code == 200, resp.text
    return incident_id


def _ask(client, incident_id, basis="retention_ended", note=NOTE, role="compliance"):
    return client.post(
        f"/api/incidents/{incident_id}/erasure",
        json={"basis": basis, "note": note},
        headers=bearer(client, role),
    )


def _erasure_check(resp) -> dict:
    [check] = [
        c for c in resp.json()["approvals"] if c["kind"] == "incident_erasure" and c["status"] == "pending"
    ]
    return check


def _everything_stored() -> str:
    """Every table that can hold an incident's text, as one string."""
    parts = []
    for table in (
        "incidents",
        "classification_runs",
        "drafts",
        "approvals",
        "audit_events",
        "audit_content",
        "deadline_reminders",
        "webhook_deliveries",
    ):
        parts += [repr(tuple(row)) for row in _rows(f"SELECT * FROM {table}")]
    return "\n".join(parts)


def login(client, role):
    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


# --- the erasure flow --------------------------------------------------------------------


def test_compliance_asks_a_second_person_checks_and_the_incident_is_erased(app_client, tmp_path):
    other = _incident(app_client, "Lost laptop in Tampere")
    incident_id = _closed(app_client)
    # A person can be named on an official report form too.
    from app.database import get_session_factory
    from app.models import Incident

    with get_session_factory()() as db:
        db.get(Incident, incident_id).dora_form = {"2.4": "Jane's mailbox was opened."}
        db.get(Incident, incident_id).uk_form = {"description": "Jane's mailbox was opened."}
        db.get(Incident, incident_id).mas_form = {"description": "Jane's mailbox was opened."}
        db.get(Incident, incident_id).post_incident_review = {"escalation": "Jane called the duty manager."}
        db.commit()
    resp = _ask(app_client, incident_id)
    assert resp.status_code == 202, resp.text
    check = _erasure_check(resp)

    # Nothing is erased while the check waits; the asker cannot check it, nor settle it alone.
    assert _rows("SELECT COUNT(*) FROM incident_keys WHERE incident_id = :i", i=incident_id)[0][0] == 1
    compliance = bearer(app_client, "compliance")
    own = app_client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=compliance)
    assert own.status_code == 403
    alone = app_client.post(
        f"/api/approvals/{check['id']}/emergency",
        json={"reason": "Nobody else is here and it must go today."},
        headers=compliance,
    )
    assert alone.status_code == 403 and "emergency" in alone.json()["detail"]

    resp = app_client.post(
        f"/api/approvals/{check['id']}/approve", json={}, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 200, resp.text

    body = app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()
    assert body["erased_at"] and body["title"] == "Erased incident" and body["description"] == ""
    assert _rows("SELECT COUNT(*) FROM incident_keys WHERE incident_id = :i", i=incident_id)[0][0] == 0
    assert _rows("SELECT COUNT(*) FROM audit_content WHERE incident_id = :i", i=incident_id)[0][0] == 0
    # No trace of the personal text anywhere in the database.
    assert "Jane" not in _everything_stored()

    # The erasure is in the trail, readable, with its legal basis; staff names stay.
    export = app_client.get(f"/api/incidents/{incident_id}/audit/export", headers=compliance).json()
    [erased] = [e for e in export["events"] if e["event_type"] == "incident.erased"]
    assert erased["payload"]["basis"] == "retention_ended"
    assert "Art. 5(1)(e)" in erased["payload"]["legal_basis"]
    assert erased["payload"]["note"] == NOTE
    assert erased["payload"]["requested_by"] == "Cara Compliance (compliance)"
    assert erased["payload"]["approved_by"] == "Ada Admin (admin)"
    assert "Jane" not in json.dumps(export)
    others = [e for e in export["timeline"] if e["event_type"] != "incident.erased"]
    assert others and all(e["summary"] == "(erased with the incident)" for e in others)

    # The chain, the other incident and both exports still verify.
    assert _verify(app_client)["ok"]
    assert "Tampere" in app_client.get(f"/api/incidents/{other}", headers=compliance).json()["title"]
    result = _run_script(tmp_path, export)
    assert result.returncode == 0 and f"Incident {incident_id} was erased" in result.stdout, result.stdout
    full = app_client.get("/api/audit/export", headers=compliance).json()
    assert _run_script(tmp_path, full).returncode == 0
    # Nobody can write something back into an erased event afterwards.
    invented = next(e for e in export["events"] if e.get("content_mac"))
    assert invented["content"] is None
    invented["content"] = {"summary": "Nothing happened", "payload": {}}
    result = _run_script(tmp_path, export)
    assert result.returncode == 1 and "erased with its incident" in result.stdout, result.stdout


@pytest.mark.parametrize(
    ("basis", "note", "role", "status"),
    [
        ("retention_ended", NOTE, "analyst", 403),
        ("because", NOTE, "compliance", 422),
        ("retention_ended", "", "compliance", 422),
        ("retention_ended", "too short", "compliance", 422),
    ],
)
def test_an_erasure_needs_compliance_a_known_basis_and_a_note(app_client, basis, note, role, status):
    incident_id = _closed(app_client)
    assert _ask(app_client, incident_id, basis, note, role).status_code == status


def test_an_open_incident_cannot_be_erased(app_client):
    incident_id = _incident(app_client)
    resp = _ask(app_client, incident_id)
    assert resp.status_code == 409 and "closed" in resp.json()["detail"]


@pytest.mark.parametrize("basis", ["erasure_request", "entered_by_mistake"])
def test_each_basis_names_its_article(app_client, basis):
    incident_id = _closed(app_client)
    check = _erasure_check(_ask(app_client, incident_id, basis))
    app_client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=bearer(app_client, "admin"))
    article = {"erasure_request": "Art. 17(1)", "entered_by_mistake": "Art. 5(1)(c)"}[basis]
    [(payload,)] = _rows("SELECT payload FROM audit_events WHERE event_type = 'incident.erased'")
    payload = json.loads(payload) if isinstance(payload, str) else payload
    assert article in payload["legal_basis"]


def test_a_second_person_who_disagrees_keeps_the_incident(app_client):
    incident_id = _closed(app_client)
    check = _erasure_check(_ask(app_client, incident_id))
    resp = app_client.post(
        f"/api/approvals/{check['id']}/reject", json={"note": DISAGREE}, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 200, resp.text
    body = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "compliance")).json()
    assert body["erased_at"] is None and body["title"] == PERSONAL and body["status"] == "closed"
    assert _verify(app_client)["ok"]


def test_an_erased_incident_cannot_be_changed_or_erased_again(app_client):
    incident_id = _closed(app_client)
    check = _erasure_check(_ask(app_client, incident_id))
    app_client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=bearer(app_client, "admin"))
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": {"downtime_minutes": 5}},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 409 and "erased" in resp.json()["detail"]
    assert _ask(app_client, incident_id).status_code == 409
    assert _verify(app_client)["ok"]


def test_the_incident_page_offers_erasure_and_shows_it_afterwards(app_client):
    incident_id = _closed(app_client)
    login(app_client, "analyst")
    assert "Erase this incident" not in app_client.get(f"/incidents/{incident_id}").text
    login(app_client, "compliance")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Erase this incident" in page and "GDPR Art. 17(1)" in page
    resp = app_client.post(
        f"/incidents/{incident_id}/erasure",
        data={"basis": "entered_by_mistake", "note": NOTE},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "Erasure of this incident" in page and "Nothing is erased until a second person agrees" in page

    login(app_client, "admin")
    [(check_id,)] = _rows("SELECT id FROM approvals WHERE kind = 'incident_erasure'")
    resp = app_client.post(
        f"/incidents/{incident_id}/approvals/{check_id}/approve", data={}, follow_redirects=False
    )
    assert resp.status_code == 303, resp.text
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "This incident was erased" in page and "Jane" not in page


# --- what an erasure ends ----------------------------------------------------------------


def _erase(client, incident_id) -> None:
    asked = _ask(client, incident_id)
    assert asked.status_code == 202, asked.text
    check = _erasure_check(asked)
    done = client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=bearer(client, "admin"))
    assert done.status_code == 200, done.text


def _major(client, title: str, hours_ago: int = 30) -> str:
    """A confirmed major DORA incident whose first report is overdue."""
    made = client.post(
        "/api/incidents",
        headers=bearer(client, "analyst"),
        json={
            "title": title,
            "awareness_at": (datetime.now(UTC) - timedelta(hours=hours_ago)).isoformat(),
            "facts": {
                **DORA_V2_NOT_MET,
                "critical_services_affected": True,
                "malicious_unauthorised_access": True,
                "personal_data_involved": False,
            },
        },
    )
    assert made.status_code == 201, made.text
    classify_and_confirm(client, made.json()["id"], bearer(client, "compliance"))
    return made.json()["id"]


def _close_with_deadlines_open(client, incident_id) -> None:
    closed = client.post(
        f"/api/incidents/{incident_id}/close",
        json={
            "root_cause": "software_fault",
            "exception": "reported_outside_corvin",
            "justification": "Reported by phone on the same day; the authority has it on file.",
        },
        headers=bearer(client, "compliance"),
    )
    assert closed.status_code == 200, closed.text


def _pass(minutes: int, team: Channel, deputy: Channel):
    """A reminder run this long after the first DORA report was due."""
    from app.config import Settings
    from app.database import get_session_factory
    from app.services import reminder_service

    with get_session_factory()() as db:
        return reminder_service.send_due_reminders(
            db,
            [team],
            now=datetime.now(UTC) + timedelta(hours=5, minutes=minutes),
            settings=Settings(),
            deputy=[deputy],
        )


@pytest.mark.parametrize("reminded_before", [True, False])
def test_erasing_an_incident_ends_its_reminders_and_nobody_elses(app_client, reminded_before):
    erased = _major(app_client, "Erased later")
    _close_with_deadlines_open(app_client, erased)
    team, deputy = Channel("webhook"), Channel("webhook")
    if reminded_before:
        assert _pass(0, team, deputy)
    _erase(app_client, erased)
    live = _major(app_client, "Still running")
    team.sent.clear()
    deputy.sent.clear()
    for minutes in (20, 60, 120, 1440):  # past the escalation to the deputy
        _pass(minutes, team, deputy)
    about = [subject + body for subject, body in team.sent + deputy.sent]
    assert about and all(live in message for message in about)
    assert deputy.sent
    assert _rows(
        "SELECT COUNT(*) FROM deadline_reminders WHERE resolved_at IS NULL AND incident_id = :i", i=erased
    ) == [(0,)]
    assert _verify(app_client)["ok"]


def test_a_reminder_left_open_by_an_earlier_erasure_does_not_stop_the_others(app_client):
    """Incidents erased before Corvin ended their reminders."""
    erased = _major(app_client, "Erased by an older version")
    _close_with_deadlines_open(app_client, erased)
    team, deputy = Channel("webhook"), Channel("webhook")
    _pass(0, team, deputy)
    _erase(app_client, erased)
    with _engine().begin() as conn:
        conn.execute(text("UPDATE deadline_reminders SET resolved_at = NULL"))
        conn.execute(text("UPDATE notification_deliveries SET status = 'pending'"))
    live = _major(app_client, "Still running")
    team.sent.clear()
    _pass(20, team, deputy)
    assert team.sent and all(live in subject + body for subject, body in team.sent)


def test_open_checks_come_before_an_erasure(app_client):
    """An erased incident takes no more decisions, so a check still open on
    it could never be answered, and the second look would never happen."""
    incident_id = _major(app_client, "Submission nobody checked")
    compliance = bearer(app_client, "compliance")
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    ).json()

    send_draft(app_client, incident_id, draft["id"], compliance)
    [check] = [
        c
        for c in app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["approvals"]
        if c["status"] == "pending"
    ]
    alone = app_client.post(
        f"/api/approvals/{check['id']}/emergency",
        json={"reason": "Nobody else is here tonight and it has to be settled."},
        headers=compliance,
    )
    assert alone.status_code == 200, alone.text
    _close_with_deadlines_open(app_client, incident_id)

    refused = _ask(app_client, incident_id)
    assert refused.status_code == 409 and "Recorded submission" in refused.json()["detail"]

    admin = bearer(app_client, "admin")
    assert app_client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=admin).status_code == 200
    _erase(app_client, incident_id)


# Text an erasure leaves, and why. A new text column must be cleared in
# erasure_service or explained here.
KEPT = {
    "incidents": {
        "source_system": "the sending system",
        "closure_exception": "a fixed choice",
        "root_cause": "a fixed choice",
        "facts": "numbers and choices only (_schema_facts)",
        "regulatory_profile": "the entity's settings; its written reason is cleared",
        "combines": "IDs of incidents",
    },
    "classification_runs": {
        "ruleset_versions": "Corvin's rules",
        "results": "the decision, from numbers and choices",
        "facts_snapshot": "numbers and choices only (_schema_facts)",
        "applicability": "which laws apply",
        "profile": "the entity's settings",
    },
    "drafts": {
        "framework": "a fixed choice",
        "model_used": "how the text was made",
        "exported_format": "a fixed choice",
        "sent_file_sha256": "proof of what was sent",
        "receipt_sha256": "proof of the authority's receipt",
        "authority_reference": "proof that it was reported (owner's decision, docs/decisions.md)",
        "polish_review": "a fixed choice",
    },
    "approvals": {
        "kind": "a fixed choice",
        "status": "a fixed choice",
        "subject_id": "an ID",
        "summary": "what was checked, with the authority's reference",
        "payload": "what was checked, with the authority's reference",
    },
    "deadline_reminders": {
        "framework": "a fixed choice",
        "milestone": "a fixed choice or an ID",
        "kind": "a fixed choice",
        "channels": "Corvin's channels",
    },
    "webhook_deliveries": {
        "source": "the sending system",
        "message_id": "stops a replay",
        "accepted_key": "stops a replay",
        "body_sha256": "a hash",
    },
}
CLEARED = {
    "incidents": {
        "title", "description", "source_reference", "source_key", "raw_payload", "review_reasons",
        "fact_proposal", "closure_justification", "dora_form", "uk_form", "mas_form", "post_incident_review",
    },
    "classification_runs": set(),
    "drafts": {
        "content", "placeholders", "prompt", "sent_file_name", "authority_note", "deterministic_content",
    },
    "approvals": {"reason", "emergency_reason", "decision_note"},
    "deadline_reminders": {"subject", "body"},
    "webhook_deliveries": {"detail", "quarantined_body"},
}  # fmt: skip


def test_every_text_column_is_cleared_or_kept_for_a_reason():
    from sqlalchemy import Enum

    from app.database import Base

    for table, kept in KEPT.items():
        columns = {
            c.name
            for c in Base.metadata.tables[table].columns
            if isinstance(c.type, String | JSON)
            and not isinstance(c.type, Enum)
            and not c.foreign_keys
            and not c.primary_key
        }
        assert columns == kept.keys() | CLEARED[table], table


def test_an_erasure_clears_every_text_it_should(app_client):
    """The marker goes into every column that must be cleared, however it got
    there, and into the written reason of a profile correction."""
    from app.database import get_session_factory
    from app.models import DeadlineReminder, Incident, WebhookDelivery

    marker = "Jane Marker"
    incident_id = _major(app_client, marker)
    compliance = bearer(app_client, "compliance")
    app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    )
    corrected = app_client.post(
        f"/api/incidents/{incident_id}/profile",
        json={"nis2_identified_entity": True, "reason": f"{marker} said the entity was identified."},
        headers=compliance,
    )
    assert corrected.status_code == 200, corrected.text
    _close_with_deadlines_open(app_client, incident_id)
    now = datetime.now(UTC)
    with get_session_factory()() as db:
        incident = db.get(Incident, incident_id)
        db.add(
            DeadlineReminder(
                incident_id=incident_id, framework="dora", milestone="x", kind="overdue", due_at=now,
                channels=[], subject=marker, body=marker, created_at=now,
            )
        )  # fmt: skip
        db.add(WebhookDelivery(received_at=now, outcome="accepted", status_code=201, incident_id=incident_id))
        db.commit()
    asked = _erasure_check(_ask(app_client, incident_id))
    with get_session_factory()() as db:
        incident = db.get(Incident, incident_id)
        rows = {
            "incidents": [incident],
            "drafts": incident.drafts,
            "approvals": incident.approvals,
            "deadline_reminders": db.query(DeadlineReminder).all(),
            "webhook_deliveries": db.query(WebhookDelivery).all(),
        }
        for table, objects in rows.items():
            assert objects, table
            for obj in objects:
                for column in CLEARED[table]:
                    is_json = isinstance(obj.__table__.columns[column].type, JSON)
                    if (table, column) != ("approvals", "reason"):  # the erasure's own note is kept readable
                        setattr(obj, column, [marker] if is_json else marker)
        db.commit()
    assert _everything_stored().count(marker) > 20
    done = app_client.post(
        f"/api/approvals/{asked['id']}/approve", json={}, headers=bearer(app_client, "admin")
    )
    assert done.status_code == 200, done.text
    assert marker not in _everything_stored()


def test_the_authoritys_reference_stays_as_proof_of_reporting(app_client):
    """Owner's decision: it shows that the incident was reported, and names
    nobody. The guides say that it stays."""

    incident_id = _major(app_client, "Reported, then erased")
    compliance = bearer(app_client, "compliance")
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    ).json()
    send_draft(app_client, incident_id, draft["id"], compliance, authority_reference="FIN-FSA 2026-0042")
    approve_checks(app_client, incident_id)
    before = _rows("SELECT authority_reference FROM drafts")
    _close_with_deadlines_open(app_client, incident_id)
    _erase(app_client, incident_id)
    assert _rows("SELECT authority_reference FROM drafts") == before == [("FIN-FSA 2026-0042",)]


def test_the_same_alert_opens_a_new_incident_after_an_erasure(app_client):
    """It used to be refused for ever, and the calls were missing from the
    webhook log."""
    first = post_webhook(app_client, {"title": PERSONAL, "source_reference": "jane:rule-7"})["id"]
    app_client.post(
        f"/api/incidents/{first}/close",
        json={"root_cause": "software_fault"},
        headers=bearer(app_client, "compliance"),
    )
    _erase(app_client, first)
    assert "jane:rule-7" not in _everything_stored()
    again = send_webhook(app_client, {"title": "It happened again", "source_reference": "jane:rule-7"})
    assert again.status_code == 201, again.text
    assert again.json()["id"] != first
    assert _rows("SELECT outcome, status_code FROM webhook_deliveries ORDER BY received_at DESC LIMIT 1") == [
        ("ACCEPTED", 201)
    ]


def test_the_alert_of_an_incident_erased_by_an_older_corvin_opens_a_new_one(app_client):
    """Until this was fixed, an erasure left the alert's reference on the
    incident. Nothing can be recorded about it any more."""
    alert = {"title": PERSONAL, "source_reference": "jane:rule-8"}
    first = post_webhook(app_client, alert)["id"]
    [(key,)] = _rows("SELECT source_key FROM incidents")
    app_client.post(
        f"/api/incidents/{first}/close",
        json={"root_cause": "software_fault"},
        headers=bearer(app_client, "compliance"),
    )
    _erase(app_client, first)
    with owner_engine().begin() as conn:
        conn.execute(
            text("UPDATE incidents SET source_reference = 'jane:rule-8', source_key = :key"), {"key": key}
        )
    again = send_webhook(app_client, {**alert, "title": "It happened again"})
    assert again.status_code == 201 and again.json()["id"] != first
    repeat = send_webhook(app_client, {**alert, "title": "And again"}, msg_id="msg_third")
    assert repeat.status_code == 200 and repeat.json()["id"] == again.json()["id"]
    verified = app_client.post("/api/audit/verify", headers=bearer(app_client, "compliance"))
    assert verified.status_code == 200 and verified.json()["ok"], verified.text


# --- retention periods -------------------------------------------------------------------


def test_retention_periods_are_unset_until_someone_sets_them(app_client):
    admin = bearer(app_client, "admin")
    assert app_client.get("/api/config", headers=admin).json()["retention_days"] == {}
    resp = app_client.patch("/api/config", json={"retention_days": {"incidents": 3650}}, headers=admin)
    assert resp.status_code == 200, resp.text
    assert app_client.get("/api/config", headers=admin).json()["retention_days"] == {"incidents": 3650}


@pytest.mark.parametrize("value", [{"incidents": 0}, {"incidents": -5}, {"users": 30}, {"incidents": "ten"}])
def test_a_retention_period_is_a_whole_number_of_days_for_a_known_record_type(app_client, value):
    resp = app_client.patch(
        "/api/config", json={"retention_days": value}, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 422


def _later(monkeypatch, days: int) -> None:
    from app.services import retention_service

    moment = datetime.now(UTC) + timedelta(days=days)
    monkeypatch.setattr(retention_service, "_now", lambda: moment)


def test_records_past_their_period_are_listed_and_nothing_is_erased(app_client, monkeypatch):
    incident_id = _closed(app_client)
    _incident(app_client, "Still open")
    compliance = bearer(app_client, "compliance")
    assert app_client.get("/api/audit/retention", headers=compliance).json()["incidents"]["due"] == []

    app_client.patch(
        "/api/config", json={"retention_days": {"incidents": 30}}, headers=bearer(app_client, "admin")
    )
    _later(monkeypatch, 10)
    assert app_client.get("/api/audit/retention", headers=compliance).json()["incidents"]["due"] == []
    _later(monkeypatch, 31)
    listing = app_client.get("/api/audit/retention", headers=compliance).json()
    assert [i["id"] for i in listing["incidents"]["due"]] == [incident_id]
    assert listing["incidents"]["days"] == 30
    # Listed only: still there, still readable.
    assert app_client.get(f"/api/incidents/{incident_id}", headers=compliance).json()["title"] == PERSONAL

    login(app_client, "compliance")
    page = app_client.get("/audit").text
    assert "Past their retention period" in page and PERSONAL in page


def test_quarantined_webhook_payloads_are_erased_with_a_second_persons_check(app_client, monkeypatch):
    resp = send_webhook(app_client, {"title": "", "description": "jane.example@bank.fi"})
    assert resp.status_code == 422
    assert "jane.example" in _everything_stored()
    compliance = bearer(app_client, "compliance")
    app_client.patch(
        "/api/config", json={"retention_days": {"webhook_payloads": 7}}, headers=bearer(app_client, "admin")
    )
    _later(monkeypatch, 8)
    listing = app_client.get("/api/audit/retention", headers=compliance).json()
    assert listing["webhook_payloads"]["due"] == 1

    resp = app_client.post("/api/audit/retention/webhook-payloads", json={"note": NOTE}, headers=compliance)
    assert resp.status_code == 202, resp.text
    check = resp.json()
    assert check["kind"] == "webhook_payload_erasure" and check["status"] == "pending"
    assert "jane.example" in _everything_stored()
    resp = app_client.post(
        f"/api/approvals/{check['id']}/approve", json={}, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 200, resp.text
    assert "jane.example" not in _everything_stored()
    [(payload,)] = _rows(
        "SELECT payload FROM audit_events WHERE event_type = 'retention.webhook_payloads_erased'"
    )
    payload = json.loads(payload) if isinstance(payload, str) else payload
    assert payload["count"] == 1 and "Art. 5(1)(e)" in payload["legal_basis"]
    assert _verify(app_client)["ok"]


def test_nothing_to_erase_or_no_period_is_refused(app_client):
    compliance = bearer(app_client, "compliance")
    resp = app_client.post("/api/audit/retention/webhook-payloads", json={"note": NOTE}, headers=compliance)
    assert resp.status_code == 409 and "period" in resp.json()["detail"]
    app_client.patch(
        "/api/config", json={"retention_days": {"webhook_payloads": 7}}, headers=bearer(app_client, "admin")
    )
    resp = app_client.post("/api/audit/retention/webhook-payloads", json={"note": NOTE}, headers=compliance)
    assert resp.status_code == 409 and "nothing" in resp.json()["detail"].lower()


def test_settings_page_sets_and_clears_retention_periods(app_client):
    login(app_client, "admin")
    page = app_client.get("/settings").text
    assert "Retention periods" in page and 'name="retention_incidents"' in page
    form = {"entity_name": "Demo Pankki Oyj", "default_timezone": "Europe/Helsinki"}

    resp = app_client.post(
        "/settings", data={**form, "retention_incidents": "3650", "retention_webhook_payloads": ""}
    )
    assert resp.status_code == 200
    admin = bearer(app_client, "admin")
    assert app_client.get("/api/config", headers=admin).json()["retention_days"] == {"incidents": 3650}
    assert 'value="3650"' in app_client.get("/settings").text

    resp = app_client.post("/settings", data={**form, "retention_incidents": "ten"})
    assert resp.status_code == 422 and "valid integer" in resp.text
    resp = app_client.post("/settings", data={**form, "retention_incidents": "0"})
    assert resp.status_code == 422 and "whole number of days" in resp.text
    assert app_client.get("/api/config", headers=admin).json()["retention_days"] == {"incidents": 3650}

    # Emptying the box removes the period: nothing of that kind is listed.
    app_client.post("/settings", data=form)
    assert app_client.get("/api/config", headers=admin).json()["retention_days"] == {}


def test_payload_erasure_through_the_audit_page(app_client, monkeypatch):
    send_webhook(app_client, {"title": "", "description": "jane.example@bank.fi"})
    app_client.patch(
        "/api/config", json={"retention_days": {"webhook_payloads": 7}}, headers=bearer(app_client, "admin")
    )
    login(app_client, "compliance")
    page = app_client.get("/audit").text
    assert "None received before" in page
    _later(monkeypatch, 8)
    page = app_client.get("/audit").text
    assert "1 payload(s) received before" in page and "Ask for the payloads to be erased" in page

    resp = app_client.post(
        "/audit/retention/webhook-payloads", data={"note": "short"}, follow_redirects=False
    )
    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    resp = app_client.post("/audit/retention/webhook-payloads", data={"note": NOTE}, follow_redirects=False)
    assert resp.status_code == 303 and "msg=" in resp.headers["location"]
    page = app_client.get("/audit").text
    assert "Erasure of quarantined webhook payloads" in page
    assert "Nothing is erased until a second person agrees" in page
    [(check_id,)] = _rows("SELECT id FROM approvals WHERE kind = 'webhook_payload_erasure'")

    login(app_client, "admin")
    # Settings does not decide the Audit page's checks.
    resp = app_client.post(f"/settings/approvals/{check_id}/approve", data={}, follow_redirects=False)
    assert "Check+not+found" in resp.headers["location"] or "Check%20not%20found" in resp.headers["location"]
    assert "jane.example" in _everything_stored()
    resp = app_client.post(f"/audit/approvals/{check_id}/approve", data={}, follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"].startswith("/audit?msg=")
    assert "jane.example" not in _everything_stored()
    assert "Erased after a second person agreed" in app_client.get("/audit").text


def test_disagreeing_on_the_audit_page_erases_nothing(app_client, monkeypatch):
    send_webhook(app_client, {"title": "", "description": "jane.example@bank.fi"})
    app_client.patch(
        "/api/config", json={"retention_days": {"webhook_payloads": 7}}, headers=bearer(app_client, "admin")
    )
    _later(monkeypatch, 8)
    resp = app_client.post(
        "/api/audit/retention/webhook-payloads", json={"note": NOTE}, headers=bearer(app_client, "compliance")
    )
    check_id = resp.json()["id"]
    login(app_client, "admin")
    resp = app_client.post(
        f"/audit/approvals/{check_id}/reject", data={"note": DISAGREE}, follow_redirects=False
    )
    assert resp.status_code == 303 and "nothing+was+erased" in resp.headers["location"].replace("%20", "+")
    assert "jane.example" in _everything_stored()
    assert "Not erased: a second person disagreed" in app_client.get("/audit").text


def test_an_erased_incident_page_offers_no_changes(app_client):
    incident_id = _closed(app_client)
    resp = _ask(app_client, incident_id, basis="erasure_request")
    assert resp.status_code == 202, resp.text
    resp = app_client.post(
        f"/api/approvals/{_erasure_check(resp)['id']}/approve", json={}, headers=bearer(app_client, "admin")
    )
    assert resp.status_code == 200, resp.text
    login(app_client, "admin")
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "This incident was erased" in page
    main = page.split("<main", 1)[1]  # the menu's log-out form comes before it
    for offer in ("Edit facts", "Run classification", "Ask for this incident", 'method="post"'):
        assert offer not in main, offer
    # A form posted anyway is refused with a message, and changes nothing.
    resp = app_client.post(f"/incidents/{incident_id}/classify", follow_redirects=False)
    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    assert _rows("SELECT COUNT(*) FROM classification_runs WHERE incident_id = :i", i=incident_id)[0][0] == 0
