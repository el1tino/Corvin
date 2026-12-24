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
from conftest import PASSWORD, USERS, bearer, owner_engine, post_webhook, send_webhook
from sqlalchemy import text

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
    # A person can be named on the official DORA form too.
    from app.database import get_session_factory
    from app.models import Incident

    with get_session_factory()() as db:
        db.get(Incident, incident_id).dora_form = {"2.4": "Jane's mailbox was opened."}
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
    assert "Erasure of this incident" in page and "Waiting for a second person" in page

    login(app_client, "admin")
    [(check_id,)] = _rows("SELECT id FROM approvals WHERE kind = 'incident_erasure'")
    resp = app_client.post(
        f"/incidents/{incident_id}/approvals/{check_id}/approve", data={}, follow_redirects=False
    )
    assert resp.status_code == 303, resp.text
    page = app_client.get(f"/incidents/{incident_id}").text
    assert "This incident was erased" in page and "Jane" not in page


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
    assert "Erasure of quarantined webhook payloads" in page and "Waiting for a second person" in page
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
    for offer in ("Edit facts", "Run classification engine", "Ask for this incident", 'method="post"'):
        assert offer not in main, offer
    # A form posted anyway is refused with a message, and changes nothing.
    resp = app_client.post(f"/incidents/{incident_id}/classify", follow_redirects=False)
    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    assert _rows("SELECT COUNT(*) FROM classification_runs WHERE incident_id = :i", i=incident_id)[0][0] == 0
