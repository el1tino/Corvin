"""Brief item M8: a double click, a retried request or two people at once
must not create two records, nor undo what the other just did.

Two cases. The second request arrives after the first finished (a retry,
or a double click the browser sent one after the other). Or it was read
before the first one committed and acts on what it saw then (two clicks
racing, two people on the same page): the tests here hold that second
request's session open across the first one's commit.
"""

from __future__ import annotations

import threading
import uuid
from urllib.parse import unquote

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    DORA_V2_NOT_MET,
    PASSWORD,
    SENT_FILE_SHA256,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
    ready_to_send,
    record_sent,
)
from sqlalchemy import func, select

from app.api.deps import get_customer_config
from app.audit.service import verify_full_trail
from app.models import Approval, AuditEvent, Draft, Incident, Role, User
from app.services import (
    approval_service,
    deadline_service,
    draft_service,
    incident_lock,
    incident_service,
    user_service,
)
from app.services.permissions import PermissionDenied

NOTHING_REPORTABLE = {
    **DEMO_WEBHOOK_PAYLOAD["facts"],
    **DORA_V2_NOT_MET,
    "critical_services_affected": False,
    "affected_clients_pct": 0,
    "affected_financial_counterparts_pct": 0,
    "downtime_minutes": 0,
    "member_states_affected_count": 1,
    "economic_impact_amount_eur": 0,
    "personal_data_involved": False,
    "severe_operational_disruption": False,
}


@pytest.fixture
def factory(app_client):
    from app.database import get_session_factory

    return get_session_factory()


def _events(factory, incident_id: str) -> list[str]:
    with factory() as db:
        return list(
            db.execute(
                select(AuditEvent.event_type)
                .where(AuditEvent.incident_id == incident_id)
                .order_by(AuditEvent.seq)
            ).scalars()
        )


def _user(db, role: str) -> User:
    return db.execute(select(User).where(User.email == USERS[role][0])).scalar_one()


def _classified(client, facts=None) -> tuple[str, str]:
    """A new incident with a classification run waiting to be confirmed."""
    payload = {
        **DEMO_WEBHOOK_PAYLOAD,
        "facts": facts or DEMO_WEBHOOK_PAYLOAD["facts"],
        "source_reference": uuid.uuid4().hex,
    }
    incident_id = post_webhook(client, payload)["id"]
    body = client.post(f"/api/incidents/{incident_id}/classify", headers=bearer(client, "compliance")).json()
    return incident_id, body["latest_classification"]["id"]


def _confirm(client, incident_id, run_id):
    return client.post(
        f"/api/incidents/{incident_id}/classify/confirm",
        json={"classification_run_id": run_id, "reason": "Assessed by the test suite: below the thresholds."},
        headers=bearer(client, "compliance"),
    )


def _closable(client) -> str:
    incident_id, _ = _classified(client, NOTHING_REPORTABLE)
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    approve_checks(client, incident_id)
    return incident_id


def _approved_draft(client) -> tuple[str, str]:
    compliance = bearer(client, "compliance")
    incident_id, _ = _classified(client)
    classify_and_confirm(client, incident_id, compliance)
    draft = client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    ).json()
    ready_to_send(client, incident_id, draft["id"], compliance)
    return incident_id, draft["id"]


def _login(client, role):
    client.cookies.clear()
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


# --- the second request comes after the first -----------------------------------------


def test_confirming_the_same_run_again_records_nothing(app_client, factory):
    incident_id, run_id = _classified(app_client)
    assert _confirm(app_client, incident_id, run_id).status_code == 200
    before = _events(factory, incident_id)
    again = _confirm(app_client, incident_id, run_id)
    assert again.status_code == 200
    assert again.json()["status"] == "confirmed"
    assert _events(factory, incident_id) == before
    assert before.count("classification.confirmed") == 1


def test_closing_again_records_nothing(app_client, factory):
    incident_id = _closable(app_client)
    compliance = bearer(app_client, "compliance")
    first = app_client.post(
        f"/api/incidents/{incident_id}/close", json={"root_cause": "software_fault"}, headers=compliance
    )
    assert first.status_code == 200
    before = _events(factory, incident_id)
    again = app_client.post(
        f"/api/incidents/{incident_id}/close", json={"root_cause": "software_fault"}, headers=compliance
    )
    assert again.status_code == 200 and again.json()["closed_at"] == first.json()["closed_at"]
    assert _events(factory, incident_id) == before


def test_recording_the_same_submission_again_is_refused_and_records_nothing(app_client, factory):
    incident_id, draft_id = _approved_draft(app_client)
    compliance = bearer(app_client, "compliance")
    first = app_client.post(
        f"/api/incidents/{incident_id}/drafts/{draft_id}/submitted",
        json={"sent_file_sha256": SENT_FILE_SHA256},
        headers=compliance,
    )
    assert first.status_code == 200, first.text
    before = _events(factory, incident_id)
    again = app_client.post(
        f"/api/incidents/{incident_id}/drafts/{draft_id}/submitted",
        json={"sent_file_sha256": "0" * 64},
        headers=compliance,
    )
    assert again.status_code == 409
    assert "already recorded as submitted" in again.json()["detail"]
    assert _events(factory, incident_id) == before


def test_a_double_click_on_the_page_shows_what_happened_not_an_error(app_client, factory):
    incident_id, run_id = _classified(app_client)
    _login(app_client, "compliance")
    form = {"run_id": run_id, "reason": "Assessed by the test suite: below the thresholds."}
    app_client.post(f"/incidents/{incident_id}/confirm", data=form, follow_redirects=False)
    before = _events(factory, incident_id)
    second = app_client.post(f"/incidents/{incident_id}/confirm", data=form, follow_redirects=False)
    assert "msg=" in second.headers["location"] and "err=" not in second.headers["location"]
    assert _events(factory, incident_id) == before

    incident_id, draft_id = _approved_draft(app_client)
    _login(app_client, "compliance")
    page = f"/incidents/{incident_id}/drafts/{draft_id}/submitted"
    form = {"sent_file": "upload", "authority_reference": "FIN-FSA 2026-0042"}
    files = {"sent_upload": ("dora_initial.txt", b"the file that was sent", "text/plain")}
    first = app_client.post(page, data=form, files=files, follow_redirects=False)
    assert "err=" not in first.headers["location"], unquote(first.headers["location"])
    before = _events(factory, incident_id)
    second = app_client.post(page, data=form, files=files, follow_redirects=False)
    location = unquote(second.headers["location"]).replace("+", " ")
    assert "err=" not in location and "already recorded as submitted" in location, location
    assert "Nothing recorded" not in location
    assert _events(factory, incident_id) == before


# --- the second request read the page before the first committed ----------------------


def test_a_racing_confirm_records_one_confirmation(app_client, factory):
    incident_id, run_id = _classified(app_client)
    with factory() as first, factory() as second:
        incident, late = first.get(Incident, incident_id), second.get(Incident, incident_id)
        assert [r.is_confirmed for r in late.classification_runs] == [False]  # what the second one saw
        reason = "Assessed by the test suite: below the thresholds."
        incident_service.confirm_classification(
            first, incident, run_id, _user(first, "compliance"), reason=reason
        )
        incident_service.confirm_classification(second, late, run_id, _user(second, "admin"), reason=reason)
    events = _events(factory, incident_id)
    assert events.count("classification.confirmed") == 1
    assert events.count(deadline_service.EVENT_TYPE) <= 1
    with factory() as db:
        run = db.get(Incident, incident_id).classification_runs[0]
        assert run.confirmed_by.email == USERS["compliance"][0]  # the first one stays on the record
        assert verify_full_trail(db).ok


def test_a_racing_close_records_one_closure(app_client, factory):
    incident_id = _closable(app_client)
    with factory() as first, factory() as second:
        incident, late = first.get(Incident, incident_id), second.get(Incident, incident_id)
        assert late.status.value == "confirmed"
        incident_service.close_incident(
            first, incident, actor=_user(first, "compliance"), root_cause="software_fault"
        )
        closed = incident_service.close_incident(
            second, late, actor=_user(second, "analyst"), root_cause="human_error"
        )
        assert closed.status.value == "closed"
    assert _events(factory, incident_id).count("incident.closed") == 1
    with factory() as db:
        assert db.get(Incident, incident_id).closed_by.email == USERS["compliance"][0]


def test_a_racing_submission_records_one_submission(app_client, factory):
    incident_id, draft_id = _approved_draft(app_client)
    with factory() as first, factory() as second:
        draft, late = first.get(Draft, draft_id), second.get(Draft, draft_id)
        assert late.submitted_at is None
        record_sent(first, draft, _user(first, "compliance"), authority_reference="FIN-FSA 2026-0042")
        with pytest.raises(draft_service.DraftNotAllowedError, match="already recorded as submitted"):
            record_sent(second, late, _user(second, "compliance"), authority_reference="FIN-FSA 2026-0043")
    assert _events(factory, incident_id).count("draft.submitted") == 1
    with factory() as db:
        assert db.get(Draft, draft_id).authority_reference == "FIN-FSA 2026-0042"
        checks = db.execute(
            select(func.count())
            .select_from(Approval)
            .where(Approval.incident_id == incident_id, Approval.kind == approval_service.KIND_SUBMISSION)
        ).scalar_one()
        assert checks == 1  # one second-person check of the submission, not two


def test_a_close_that_arrives_mid_way_waits_for_the_first(app_client, factory):
    incident_id = _closable(app_client)
    finished = threading.Event()
    failures = []

    def second_request():
        try:
            with factory() as db:
                late = db.get(Incident, incident_id)
                incident_service.close_incident(
                    db, late, actor=_user(db, "analyst"), root_cause="human_error"
                )
        except Exception as exc:  # reported below: a thread cannot fail the test itself
            failures.append(exc)
        finally:
            finished.set()

    with factory() as first:
        incident = first.get(Incident, incident_id)
        incident_lock.hold(first, incident_id)  # the first request is part way through
        thread = threading.Thread(target=second_request)
        thread.start()
        assert not finished.wait(0.5), "the second request did not wait for the first"
        incident_service.close_incident(
            first, incident, actor=_user(first, "compliance"), root_cause="software_fault"
        )
    thread.join(10)
    assert finished.is_set() and not failures, failures
    assert _events(factory, incident_id).count("incident.closed") == 1
    with factory() as db:
        assert db.get(Incident, incident_id).closed_by.email == USERS["compliance"][0]


def test_two_drafts_started_at_once_get_their_own_versions(app_client, factory):
    incident_id, _ = _classified(app_client)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))

    def generate(db, incident, role):
        return draft_service.generate_incident_draft(
            db,
            incident,
            get_customer_config(db),
            framework="dora",
            stage="dora_initial",
            actor=_user(db, role),
        ).version

    with factory() as first, factory() as second:
        incident, late = first.get(Incident, incident_id), second.get(Incident, incident_id)
        assert late.drafts == []
        assert [generate(first, incident, "compliance"), generate(second, late, "admin")] == [1, 2]


def test_an_approval_does_not_cover_text_changed_just_before_it(app_client, factory):
    """The late one read a complete draft; by now it has an open placeholder."""
    compliance = bearer(app_client, "compliance")
    incident_id, _ = _classified(app_client)
    classify_and_confirm(app_client, incident_id, compliance)
    url = f"/api/incidents/{incident_id}/drafts"
    draft_id = app_client.post(
        url, json={"framework": "dora", "stage": "dora_initial"}, headers=compliance
    ).json()["id"]
    app_client.patch(f"{url}/{draft_id}", json={"content": "All filled in."}, headers=compliance)
    with factory() as first, factory() as second:
        draft, late = first.get(Draft, draft_id), second.get(Draft, draft_id)
        assert late.placeholders == []
        draft_service.edit_draft(
            first, draft, content="Contact: [PLACEHOLDER: name]", actor=_user(first, "admin")
        )
        with pytest.raises(draft_service.DraftNotAllowedError, match="placeholder"):
            draft_service.approve_draft(second, late, actor=_user(second, "compliance"))


def test_an_export_does_not_withdraw_an_approval_given_just_before_it(app_client, factory):
    incident_id, draft_id = _approved_draft(app_client)
    with factory() as first, factory() as second:
        draft = first.get(Draft, draft_id)
        draft_service.edit_draft(first, draft, content="All filled in.", actor=_user(first, "admin"))
        late = second.get(Draft, draft_id)
        assert late.status.value == "edited"
        draft_service.approve_draft(first, draft, actor=_user(first, "compliance"))
        draft_service.export_draft(second, late, late.incident, fmt="pdf", actor=_user(second, "admin"))
    with factory() as db:
        assert db.get(Draft, draft_id).status.value == "approved"


def test_a_check_is_decided_once(app_client, factory):
    incident_id, _ = _classified(app_client, NOTHING_REPORTABLE)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    with factory() as first, factory() as second:
        check = first.get(Incident, incident_id).approvals[0]
        late = second.get(Incident, incident_id).approvals[0]
        assert late.is_open
        approval_service.approve(first, check, actor=_user(first, "admin"))
        with pytest.raises(approval_service.ApprovalClosedError, match="already approved"):
            approval_service.reject(
                second, late, actor=_user(second, "admin"), note="I do not agree with this decision at all."
            )


def test_two_admins_cannot_remove_each_other_at_once(app_client, factory):
    with factory() as db:
        user_service.create_user(
            db,
            email="second.admin@corvin.demo",
            full_name="Second Admin",
            role=Role.ADMIN,
            password="A-long-enough-password-1",
            actor=None,
        )
    refused = []

    def the_second_one():
        with factory() as db:
            other, me = _user(db, "admin"), user_service.find_by_email(db, "second.admin@corvin.demo")
            try:
                user_service.update_user(db, other, full_name="Admin", role=Role.ANALYST, actor=me)
            except (user_service.UserError, PermissionDenied) as exc:
                refused.append(exc)

    with factory() as db:
        other, me = user_service.find_by_email(db, "second.admin@corvin.demo"), _user(db, "admin")
        user_service.update_user(
            db, other, full_name="Second Admin", role=Role.ANALYST, actor=me, commit=False
        )
        thread = threading.Thread(target=the_second_one)
        thread.start()
        thread.join(0.5)
        db.commit()
    thread.join(10)
    with factory() as db:
        assert _user(db, "admin").role is Role.ADMIN
    assert len(refused) == 1
