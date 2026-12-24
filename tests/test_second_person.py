"""Brief item C6: a second pair of eyes on the decisions that can hide an
obligation.

A "not reportable" decision on an incident that meets part of a criterion
(or that drops a regime the confirmed decision found reportable) needs a
written reason and a check by a second person. The confirmation takes
effect at once, so no approval ever delays a clock, but the regime in
question keeps its provisional deadline until the check is done. The
checker cannot be the person who decided or the incident's creator. If
they disagree, the decision is reopened for review. When nobody else is
available, one person can settle the check alone with a reason (the
owner's emergency path): it is flagged until someone reviews it.
"""

from __future__ import annotations

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    DORA_V2_NOT_MET,
    bearer,
    classify_and_confirm,
    post_webhook,
    send_draft,
)
from test_reminders import FakeChannel, send

from app.models import Approval

MAJOR = dict(DEMO_WEBHOOK_PAYLOAD["facts"])
# DORA: critical services affected, but no Article 9 threshold met.
BORDERLINE = {
    **MAJOR,
    **DORA_V2_NOT_MET,
    "affected_clients_pct": 0,
    "affected_financial_counterparts_pct": 0,
    "downtime_minutes": 0,
    "member_states_affected_count": 1,
    "economic_impact_amount_eur": 0,
}
REASON = "Only a test environment was reached; no client service was degraded."
DISAGREE = "The payment gateway was degraded for clients for two hours."


@pytest.fixture()
def db(app_client):
    from app.database import get_session_factory

    session = get_session_factory()()
    yield session
    session.close()


def _incident(client, facts=BORDERLINE, ref="C6-1"):
    return post_webhook(client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": ref, "facts": facts})["id"]


def _run(client, incident_id, role="compliance"):
    resp = client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(client, role))
    assert resp.status_code == 200, resp.text
    return resp.json()["latest_classification"]


def _confirm(client, incident_id, run_id, reason=None, role="compliance"):
    body = {"classification_run_id": run_id}
    if reason is not None:
        body["reason"] = reason
    return client.post(
        f"/api/incidents/{incident_id}/classify/confirm", json=body, headers=bearer(client, role)
    )


def _get(client, incident_id):
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "analyst")).json()


def _decided(client, incident_id):
    """Borderline incident, confirmed by compliance with a reason; returns the check."""
    run = _run(client, incident_id)
    resp = _confirm(client, incident_id, run["id"], REASON)
    assert resp.status_code == 200, resp.text
    (check,) = resp.json()["approvals"]
    return check


def _act(client, check_id, verb, role, text=None):
    body = {"note": text} if verb != "emergency" else {"reason": text}
    return client.post(f"/api/approvals/{check_id}/{verb}", json=body, headers=bearer(client, role))


# --- what needs a check --------------------------------------------------------


def test_a_borderline_not_reportable_needs_a_reason(app_client):
    incident_id = _incident(app_client)
    run = _run(app_client, incident_id)
    assert run["results"]["dora"]["result"] == "not_reportable"
    assert "dora.critical_services" in run["results"]["dora"]["fired_rules"]

    resp = _confirm(app_client, incident_id, run["id"])
    assert resp.status_code == 422
    assert "reason" in resp.json()["detail"] and "second person" in resp.json()["detail"]
    assert _get(app_client, incident_id)["status"] != "confirmed"


def test_confirming_takes_effect_at_once_and_opens_a_check(app_client):
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    body = _get(app_client, incident_id)

    assert body["status"] == "confirmed"
    assert body["clocks"]["frameworks"]["gdpr"]  # the reportable regime's clock runs at once
    assert check["kind"] == "not_reportable"
    assert check["status"] == "pending" and check["emergency"] is False
    assert check["frameworks"] == ["dora"]
    assert check["requested_by"] == "Cara Compliance (compliance)"
    assert check["reason"] == REASON
    # Until it is checked, DORA keeps a provisional deadline.
    provisional = body["provisional"]
    assert [d["framework"] for d in provisional["deadlines"]] == ["dora"]
    assert "second person" in provisional["note"]


def test_a_clear_decision_needs_no_check(app_client):
    incident_id = _incident(app_client, MAJOR, ref="C6-CLEAR")  # DORA and GDPR reportable
    body = classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    assert body["approvals"] == []
    assert body["provisional"] is None


def test_dropping_a_reportable_regime_needs_a_check(app_client):
    incident_id = _incident(app_client, MAJOR, ref="C6-DROP")
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    facts = {**BORDERLINE, "critical_services_affected": False}  # DORA: nothing met any more
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts", json={"facts": facts}, headers=bearer(app_client, "analyst")
    )
    assert resp.status_code == 200, resp.text
    run = _run(app_client, incident_id)
    assert run["results"]["dora"]["result"] == "not_reportable" and not run["results"]["dora"]["fired_rules"]

    assert _confirm(app_client, incident_id, run["id"]).status_code == 422
    resp = _confirm(app_client, incident_id, run["id"], REASON)
    assert resp.status_code == 200, resp.text
    assert [c["frameworks"] for c in resp.json()["approvals"] if c["status"] == "pending"] == [["dora"]]


# --- who decides ---------------------------------------------------------------


def test_a_second_person_approves(app_client, db):
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    assert (
        app_client.post(
            f"/api/incidents/{incident_id}/close", headers=bearer(app_client, "compliance")
        ).status_code
        == 409
    )  # a check is open

    resp = _act(app_client, check["id"], "approve", "admin", "Agreed: the test tenant only.")
    assert resp.status_code == 200, resp.text
    body = _get(app_client, incident_id)
    (done,) = body["approvals"]
    assert done["status"] == "approved"
    assert done["decided_by"] == "Ada Admin (admin)"
    assert done["decision_note"] == "Agreed: the test tenant only."
    assert body["provisional"] is None
    from sqlalchemy import select

    from app.models import AuditEvent

    kinds = [e.event_type for e in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars()]
    assert "approval.requested" in kinds and "approval.approved" in kinds


def test_the_person_who_decided_cannot_check_it(app_client):
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    resp = _act(app_client, check["id"], "approve", "compliance")
    assert resp.status_code == 403
    assert "another person" in resp.json()["detail"]


def test_the_incident_creator_cannot_check_it(app_client):
    analyst = bearer(app_client, "analyst")
    created = app_client.post(
        "/api/incidents",
        json={"title": "Outage", "facts": BORDERLINE, "awareness_at": DEMO_WEBHOOK_PAYLOAD["awareness_at"]},
        headers=analyst,
    )
    assert created.status_code == 201, created.text
    check = _decided(app_client, created.json()["id"])
    resp = _act(app_client, check["id"], "approve", "analyst")
    assert resp.status_code == 403
    assert "created the incident" in resp.json()["detail"]


def test_disagreement_reopens_the_decision(app_client):
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    assert _act(app_client, check["id"], "reject", "admin", "too short").status_code == 422

    resp = _act(app_client, check["id"], "reject", "admin", DISAGREE)
    assert resp.status_code == 200, resp.text
    body = _get(app_client, incident_id)
    assert body["approvals"][0]["status"] == "rejected"
    assert body["approvals"][0]["decision_note"] == DISAGREE
    assert body["status"] == "pending_confirmation"
    assert any(DISAGREE in reason for reason in body["review"]["reasons"])
    assert [d["framework"] for d in body["provisional"]["deadlines"]] == ["dora"]  # still running


def test_a_newer_confirmation_replaces_an_open_check(app_client):
    incident_id = _incident(app_client)
    _decided(app_client, incident_id)
    facts = {**BORDERLINE, "economic_impact_amount_eur": 250000, "affected_clients_pct": 40}
    app_client.patch(
        f"/api/incidents/{incident_id}/facts", json={"facts": facts}, headers=bearer(app_client, "analyst")
    )
    run = _run(app_client, incident_id)
    assert run["results"]["dora"]["result"] == "reportable"
    resp = _confirm(app_client, incident_id, run["id"])
    assert resp.status_code == 200, resp.text
    assert [c["status"] for c in resp.json()["approvals"]] == ["lapsed"]
    assert resp.json()["provisional"] is None


# --- the emergency path --------------------------------------------------------


def test_one_person_can_settle_it_alone_with_a_reason(app_client):
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    assert _act(app_client, check["id"], "emergency", "compliance", "alone").status_code == 422

    text = "Only I am on duty tonight; the decision cannot wait."
    resp = _act(app_client, check["id"], "emergency", "compliance", text)
    assert resp.status_code == 200, resp.text
    body = _get(app_client, incident_id)
    (flagged,) = body["approvals"]
    assert flagged["status"] == "pending" and flagged["emergency"] is True
    assert flagged["emergency_reason"] == text
    assert body["provisional"] is None  # settled for now
    close = app_client.post(
        f"/api/incidents/{incident_id}/close",
        json={
            "root_cause": "outside_attack",
            "exception": "reported_outside_corvin",
            "justification": "GDPR filed by the DPO by phone.",
        },
        headers=bearer(app_client, "compliance"),
    )
    assert close.status_code == 200, close.text  # an emergency does not block closing

    # Reviewed afterwards by someone else.
    assert _act(app_client, check["id"], "approve", "compliance").status_code == 403
    assert _act(app_client, check["id"], "approve", "admin").status_code == 200
    assert _get(app_client, incident_id)["approvals"][0]["status"] == "approved"


# --- alerts, page and dashboard --------------------------------------------------


def test_the_team_is_alerted_without_details(app_client, db):
    from datetime import UTC, datetime

    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    channel = FakeChannel()
    send(db, [channel], datetime.now(UTC))
    subjects = [s for s, _ in channel.sent]
    assert f"Corvin: a decision on incident #{incident_id[:8]} waits for a second person" in subjects
    text = dict(channel.sent)[f"Corvin: a decision on incident #{incident_id[:8]} waits for a second person"]
    assert "Cara Compliance" in text and "DORA" in text
    assert REASON not in text and DEMO_WEBHOOK_PAYLOAD["title"] not in text

    _act(app_client, check["id"], "emergency", "compliance", "Only I am on duty tonight; it cannot wait.")
    send(db, [channel], datetime.now(UTC))
    assert channel.sent[-1][0] == f"Corvin: incident #{incident_id[:8]}: a decision was settled by one person"


def test_page_shows_the_check_and_who_may_decide(app_client):
    from conftest import PASSWORD, USERS

    incident_id = _incident(app_client)
    run = _run(app_client, incident_id)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    assert 'name="reason"' in page and "second person" in page  # on the confirm form

    _confirm(app_client, incident_id, run["id"], REASON)
    page = app_client.get(f"/incidents/{incident_id}").text
    section = page[page.index('id="checks-heading"') :]
    section = section[: section.index("</section>")]
    assert REASON in section
    assert "Another person must check this" in section
    assert "/emergency" in section  # the requester may settle it alone
    assert "/approve" not in section

    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{incident_id}").text
    section = page[page.index('id="checks-heading"') :]
    assert "/approve" in section and "/reject" in section

    dashboard = app_client.get("/dashboard").text
    assert "Check a decision" in dashboard


def test_the_page_forms_work(app_client):
    from conftest import PASSWORD, USERS

    incident_id = _incident(app_client)
    run = _run(app_client, incident_id)
    app_client.post("/login", data={"username": USERS["compliance"][0], "password": PASSWORD})
    resp = app_client.post(
        f"/incidents/{incident_id}/confirm",
        data={"run_id": run["id"], "reason": REASON},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    check = _get(app_client, incident_id)["approvals"][0]

    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    resp = app_client.post(
        f"/incidents/{incident_id}/approvals/{check['id']}/reject",
        data={"note": DISAGREE},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    assert _get(app_client, incident_id)["approvals"][0]["status"] == "rejected"


def test_the_check_is_stored(db, app_client):
    incident_id = _incident(app_client)
    _decided(app_client, incident_id)
    (row,) = db.query(Approval).all()
    assert row.incident_id == incident_id and row.kind == "not_reportable"
    assert row.payload["frameworks"] == ["dora"]


def test_disagreeing_after_a_lone_decision_reopens_a_closed_incident(app_client):
    """Settled alone, then closed: the review afterwards can still disagree,
    and the incident is reopened so the regime's deadline is not lost."""
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    _act(app_client, check["id"], "emergency", "compliance", "Only I am on duty tonight; it cannot wait.")
    closed = app_client.post(
        f"/api/incidents/{incident_id}/close",
        json={
            "root_cause": "outside_attack",
            "exception": "reported_outside_corvin",
            "justification": "GDPR filed by the DPO by phone.",
        },
        headers=bearer(app_client, "compliance"),
    )
    assert closed.json()["status"] == "closed"

    assert _act(app_client, check["id"], "reject", "admin", DISAGREE).status_code == 200
    body = _get(app_client, incident_id)
    assert body["status"] == "pending_confirmation"
    assert body["closed_at"] is None and body["closure_exception"] is None
    assert [d["framework"] for d in body["provisional"]["deadlines"]] == ["dora"]
    events = app_client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(app_client, "compliance"))
    kinds = [e["event_type"] for e in events.json()["events"]]
    assert "incident.closed" in kinds and "incident.reopened" in kinds  # the closing stays in the trail


def test_a_decided_check_cannot_be_decided_again(app_client):
    incident_id = _incident(app_client)
    check = _decided(app_client, incident_id)
    assert _act(app_client, check["id"], "approve", "admin").status_code == 200
    assert _act(app_client, check["id"], "reject", "admin", DISAGREE).status_code == 409
    assert _act(app_client, check["id"], "emergency", "compliance", "x" * 30).status_code == 409
    assert (
        app_client.get(f"/api/approvals/{check['id']}", headers=bearer(app_client, "analyst")).json()[
            "status"
        ]
        == "approved"
    )
    assert app_client.get("/api/approvals/nope", headers=bearer(app_client, "analyst")).status_code == 404


def test_confirming_the_same_run_again_does_not_ask_twice(app_client):
    incident_id = _incident(app_client)
    run = _run(app_client, incident_id)
    assert _confirm(app_client, incident_id, run["id"], REASON).status_code == 200
    resp = _confirm(app_client, incident_id, run["id"])  # no reason needed: a check already waits
    assert resp.status_code == 200, resp.text
    assert len(resp.json()["approvals"]) == 1


def test_confirming_again_after_a_disagreement_asks_again(app_client):
    incident_id = _incident(app_client, MAJOR, ref="C6-AGAIN")
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    facts = {**BORDERLINE, "critical_services_affected": False}  # DORA: nothing met any more
    app_client.patch(
        f"/api/incidents/{incident_id}/facts", json={"facts": facts}, headers=bearer(app_client, "analyst")
    )
    run = _run(app_client, incident_id)
    (check,) = _confirm(app_client, incident_id, run["id"], REASON).json()["approvals"]
    assert _act(app_client, check["id"], "reject", "admin", DISAGREE).status_code == 200

    from conftest import PASSWORD, USERS

    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    assert "A second person disagreed: re-confirm it" in app_client.get("/dashboard").text
    waiting = app_client.get("/dashboard?view=signoff").text
    assert f"/incidents/{incident_id}" in waiting
    assert 'Awaiting sign-off <span class="tab-count">1</span>' in waiting
    # The same run, now compared with itself, still needs a reason and a new check.
    assert _confirm(app_client, incident_id, run["id"]).status_code == 422
    resp = _confirm(app_client, incident_id, run["id"], REASON)
    assert [c["status"] for c in resp.json()["approvals"]] == ["rejected", "pending"]


# --- C6b: recorded submissions -------------------------------------------------
# Recording a notification as submitted applies at once, so the clocks that
# run from it start. The milestone it meets stays open (reminders, dashboard,
# closing) until a second person checks that it reached the authority.


def _submitted(client, ref="C6-SUB", role="compliance"):
    """A major incident from an hour ago, so DORA's initial notification is
    its nearest deadline, recorded as submitted by `role`."""
    from datetime import UTC, datetime, timedelta

    hour_ago = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    payload = {
        **DEMO_WEBHOOK_PAYLOAD,
        "source_reference": ref,
        "facts": MAJOR,
        "detected_at": hour_ago,
        "awareness_at": hour_ago,
    }
    incident_id = post_webhook(client, payload)["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    headers = bearer(client, role)
    draft = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=headers,
    ).json()
    resp = send_draft(client, incident_id, draft["id"], headers)
    assert resp.status_code == 200, resp.text
    (check,) = [c for c in _get(client, incident_id)["approvals"] if c["kind"] == "submission"]
    return incident_id, draft, check


def _dora(body):
    return {d["label"]: d for d in body["clocks"]["frameworks"]["dora"]["deadlines"]}


def test_a_recorded_submission_applies_at_once_but_stays_open(app_client):
    incident_id, draft, check = _submitted(app_client)
    body = _get(app_client, incident_id)
    assert check["status"] == "pending" and check["frameworks"] == ["dora"]
    assert check["requested_by"] == "Cara Compliance (compliance)"
    assert "DORA initial notification" in check["summary"]
    dora = _dora(body)
    assert dora["Intermediate report"]["provisional"] is False  # anchored on the recorded submission
    assert dora["Initial notification"]["met"] is False and dora["Initial notification"]["unchecked"] is True
    close = app_client.post(f"/api/incidents/{incident_id}/close", headers=bearer(app_client, "compliance"))
    assert close.status_code == 409


def test_a_checked_submission_meets_the_milestone(app_client):
    incident_id, _, check = _submitted(app_client, ref="C6-SUB-OK")
    resp = _act(app_client, check["id"], "approve", "admin", "Receipt seen in the portal.")
    assert resp.status_code == 200, resp.text
    dora = _dora(_get(app_client, incident_id))
    assert dora["Initial notification"]["met"] is True and dora["Initial notification"]["unchecked"] is False


def test_the_person_who_confirmed_the_classification_cannot_check_a_submission(app_client):
    incident_id, _, check = _submitted(app_client, ref="C6-SUB-CONF", role="admin")
    resp = _act(app_client, check["id"], "approve", "compliance")  # confirmed the classification
    assert resp.status_code == 403
    assert "confirmed the classification" in resp.json()["detail"]
    assert _act(app_client, check["id"], "approve", "analyst").status_code == 403  # may not record one
    # Nobody else: the admin settles it alone.
    text = "Only the two of us are on duty and Cara decided the classification."
    assert _act(app_client, check["id"], "emergency", "admin", text).status_code == 200
    dora = _dora(_get(app_client, incident_id))
    assert dora["Initial notification"]["met"] is True


def test_a_disputed_submission_no_longer_counts(app_client):
    incident_id, draft, check = _submitted(app_client, ref="C6-SUB-NO")
    note = "No receipt in the portal: the report never arrived."
    assert _act(app_client, check["id"], "reject", "admin", note).status_code == 200
    body = _get(app_client, incident_id)
    assert body["status"] == "confirmed"  # the classification itself is not in question
    assert body["review"] is None
    dora = _dora(body)
    assert dora["Initial notification"]["met"] is False and dora["Initial notification"]["unchecked"] is False
    assert dora["Intermediate report"]["provisional"] is True  # no longer anchored on it

    compliance = bearer(app_client, "compliance")
    base = f"/api/incidents/{incident_id}/drafts"
    correction = app_client.post(f"{base}/{draft['id']}/correction", headers=compliance).json()
    assert send_draft(app_client, incident_id, correction["id"], compliance).status_code == 200
    statuses = [(c["kind"], c["status"]) for c in _get(app_client, incident_id)["approvals"]]
    assert statuses == [("submission", "rejected"), ("submission", "pending")]


def test_the_team_is_alerted_about_a_recorded_submission(app_client, db):
    from datetime import UTC, datetime, timedelta

    incident_id, _, _ = _submitted(app_client, ref="C6-SUB-ALERT")
    channel = FakeChannel()
    send(db, [channel], datetime.now(UTC) + timedelta(hours=5))  # past DORA's 4 hours
    sent = dict(channel.sent)
    subject = f"Corvin: a recorded submission on incident #{incident_id[:8]} waits for a second person"
    assert subject in sent
    assert "Cara Compliance" in sent[subject] and "DORA initial notification" in sent[subject]
    assert DEMO_WEBHOOK_PAYLOAD["title"] not in sent[subject]
    # The milestone's own reminder says the submission is recorded but not checked.
    overdue = [text for s, text in channel.sent if s.startswith("Corvin: DORA initial notification")]
    assert overdue and "not checked" in overdue[0]


def test_the_dashboard_asks_for_the_check(app_client):
    from conftest import PASSWORD, USERS

    incident_id, _, _ = _submitted(app_client, ref="C6-SUB-DASH")
    app_client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    assert "Check a recorded submission" in app_client.get("/dashboard").text
    page = app_client.get(f"/incidents/{incident_id}").text
    section = page[page.index('id="checks-heading"') :]
    assert "Recorded submission" in section and "/approve" in section
    assert "recorded, not checked" in page  # in the clock table
