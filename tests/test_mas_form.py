"""MAS's Incident Reporting Template, version 1.1 of 9 April 2026: part A is
the initial report, part B completes it for the final one. Part C, the
technical traces of an attack, stays on MAS's own file.
"""

from __future__ import annotations

import re

import pytest
from conftest import PASSWORD, USERS, bearer, classify_and_confirm, record_sent, send_draft
from test_duties import _agree
from test_mas_call import TIM, _call, _reject
from test_sg_deadlines import (
    DETECTED,
    MINOR,
    OUTAGE,
    REASON,
    _alert,
    _confirmed,
    _page,
    hour,
)

from app import laws
from app.drafting import mas_form
from app.drafting.export import export_to_docx, export_to_pdf
from app.drafting.form import AnswerError
from app.models import AuditEvent, CustomerConfig, DraftStatus
from app.models.customer_config import SINGLETON_ID
from app.services import (
    draft_service,
    duty_service,
    fallback_service,
    incident_lock,
    incident_service,
    next_step_service,
)
from app.services.draft_service import DraftNotAllowedError
from app.services.mas_form_service import FORM
from app.services.official_form import AnswersRefused, FormNotNeeded

pytestmark = pytest.mark.usefixtures("singapore")

INITIAL, FINAL = "mas_initial", "mas_final"
SETTINGS = {
    "entity_name": "Merlion Bank Ltd",
    "sg_fi_code": "FI12345",
    "sg_review_officer": "Wei Ling Ong, +65 6000 0000",
    "dora_contact_name": "Cara Tan",
    "dora_contact_email": "cara@merlion.example",
    "dora_contact_phone": "+65 6000 0001",
    "uk_contact_role": "Head of Compliance",
    "uk_contact_department": "Compliance",
}
BANK = {key: value for key, value in SETTINGS.items() if key != "entity_name"}

# What a person answers, report by report.
AT_FIRST = {
    "type": ["Outage of IT System"],
    "description": "Customers could not pay with their cards.",
    "taken": "Rolled the change back.",
    "plans": ["Disaster Recovery Plan (DRP)"],
    "planned": "Watch the card system overnight.",
    "public": "12 complaints, no press.",
}
AT_LAST = {
    "discovery": "Reported by Customer",
    "comms": "A notice in the app at 11:00.",
    "bodies": "None",
    "chronology": "10:00 First complaints. 10:20 Crisis team called in.",
    "occurred": hour(-1).isoformat(),
    "severity": "SEV 2 out of 5",
    "system1.name": "Card authorisation",
    "system1.disruption": "Availability Loss: Total",
    "system1.downtime": "3 hours 20 minutes",
    "system1.service": "Card payments",
    "system1.service_type": "Payment Services - Credit/debit card payments",
    "system1.users": 12000,
    "system1.users_pct": 15,
    "system1.transactions": 4500,
    "system1.value": 250000.5,
    "loss": 0,
    "market": "None",
    "reputation": "Low: few complaints and no press.",
    "stakeholders": "Retail customers could not pay with their cards.",
    "regulatory": "No requirement was breached.",
    "cause1.type": "Change Management > Testing",
    "cause1.description": "The change was not tested under load.",
    "cause1.supply_chain": False,
    "lessons": "Test each change under real load.",
    "remedial": "2027-02-01 Add a load test to every release.",
}
FIRST_ASKS = ["type", "description", "taken", "plans", "planned", "public", "notified"]


def _bank(db, monkeypatch, facts=OUTAGE, **world):
    user, incident = _confirmed(db, monkeypatch, facts, **{**BANK, **world})
    _config(db).entity_name = SETTINGS["entity_name"]
    db.commit()
    return user, incident


def _config(db) -> CustomerConfig:
    return db.get(CustomerConfig, SINGLETON_ID)


def _run(incident):
    return incident_service.latest_confirmed_run(incident)


def _entries(db, incident, stage=INITIAL):
    return FORM.entries(incident, _run(incident), _config(db), stage)


def _missing(db, incident, stage=INITIAL) -> list[str]:
    return [e.field.key for e in FORM.missing(incident, _run(incident), _config(db), stage)]


def _report(db, incident, stage=INITIAL) -> str:
    return FORM.report_text(incident, _run(incident), _config(db), stage)


def _draft(db, incident, user, stage=INITIAL):
    return draft_service.generate_incident_draft(
        db, incident, _config(db), framework="mas_incident", stage=stage, actor=user
    )


def _sent(db, incident, user, stage=INITIAL, *, at):
    draft = record_sent(db, _draft(db, incident, user, stage), user, submitted_at=hour(at))
    _agree(db, incident)
    return draft


# --- the template's own fields ---------------------------------------------------------

# Each number and name in column B, in the template's order. The rest of a
# table's columns are in the tests below.
ON_THE_TEMPLATE = """
A1.1.1 FI Name
A1.1.2 FI Code
A1.2.1 Contact Details
A2.1.1 Incident Status
A2.1.2 Incident ID
A2.1.3 Incident Title
A2.1.4 Incident Type
A2.1.5 Incident Description
A2.1.6 Incident Reporting Trigger(s)
A2.2.1 Actions Taken
A2.2.2 Activation of DRP/BCP/CFP
A2.2.3 Actions Planned
A2.2.4 Public Reaction
A2.3.1 Date and Time of Notification to MAS
A2.3.2 Date and Time of Discovery
B1.1.1 Incident Discovery Method
B1.2.1 Comms Issued
B1.2.2 Bodies Notified
B1.2.3 Detailed chronological event
B1.3.1 Date and Time Incident Occurred
B1.3.2 Date and Time of Resolution
B1.3.3 Date and Time of Closure
B2.1.1 FI Severity
B2.2.1 System(s) & Service(s) Affected
B2.3.1 Financial Loss Amount (SGD)
B2.3.2 Financial and Market Impact
B2.3.3 Reputational Impact
B2.3.4 Stakeholders' Impact
B2.3.5 Regulatory Assessment
B3.1.1 Root Cause(s) Identified
B3.2.1 Lesson(s) Identified
"""
_IN_TABLES = ("A1.2.1", "B2.2.1", "B3.1.1", "B3.2.1")


def test_the_form_has_every_field_of_the_template_in_its_order():
    wanted = [line.split(" ", 1) for line in ON_THE_TEMPLATE.strip().splitlines()]
    numbers = [re.match(r"[ABC]\d\.\d\.\d", f.number)[0] for f in mas_form.FIELDS if f.number[0] != "C"]
    assert list(dict.fromkeys(numbers)) == [number for number, _ in wanted]
    names = {f.number: f.name for f in reversed(mas_form.FIELDS)}
    for number, name in wanted:
        if number not in _IN_TABLES:
            assert names[number] == name


def test_the_tables_have_the_templates_columns_and_rows():
    columns = [f.name for f in mas_form.FIELDS if f.group == "Affected system 1"]
    assert columns == [
        "System Name",
        "Disruption Type",
        "Unscheduled Downtime",
        "Service Name",
        "Service Type",
        "Number of Users",
        "% of Users",
        "Number of Transactions",
        "Transaction Value (SGD)",
        "Notes/Remarks",
    ]
    columns = [f.name for f in mas_form.FIELDS if f.group == "Root cause 1"]
    assert columns == [
        "Cause Type",
        "Cause Description",
        "Supply Chain Related?",
        "Name of Third Party / Subcontractor",
    ]
    groups = {f.group for f in mas_form.FIELDS if f.group}
    assert "Affected system 10" in groups and "Affected system 11" not in groups
    assert "Root cause 3" in groups and "Root cause 4" not in groups


def test_the_lists_to_choose_from_are_as_long_as_mas_has_them():
    """The template's sheet "Data Validation"."""
    lengths = {
        "status": 3,
        "type": 7,
        "triggers": 4,
        "plans": 4,
        "discovery": 8,
        "system1.disruption": 7,
        "system1.service_type": 20,
        "cause1.type": 27,
    }
    assert {key: len(mas_form.BY_KEY[key].choices) for key in lengths} == lengths


# --- what Corvin knows -----------------------------------------------------------------


def test_corvin_fills_in_what_it_knows(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    _call(db_session, incident, user, at=0.5)
    known = {key: e.text for key, e in _entries(db_session, incident).items()}
    assert known["fi_name"] == "Merlion Bank Ltd" and known["fi_code"] == "FI12345"
    assert known["contact_role"] == "Head of Compliance" and known["second_name"] is None
    assert known["incident_id"] == incident.id and known["title"] == incident.title
    # As the template's own examples are written, in the time MAS reads.
    assert known["notified"] == "5 Oct 2026, 10:30 AM (Singapore time)"
    assert known["discovered"] == "5 Oct 2026, 10:00 AM (Singapore time)"
    assert known["status"] == "Open" and known["triggers"] == "Relevant Incident"


@pytest.mark.parametrize(
    ("at", "written"),
    [
        (2, "5 Oct 2026, 12:00 PM (Singapore time)"),  # noon
        (14, "6 Oct 2026, 12:00 AM (Singapore time)"),  # midnight
        (15.15, "6 Oct 2026, 1:09 AM (Singapore time)"),
    ],
)
def test_a_time_is_written_as_the_template_writes_it(at, written):
    assert mas_form.time_text(hour(at)) == written


def test_the_time_of_discovery_is_the_one_the_deadlines_run_from(db_session, monkeypatch):
    """Notice FSM-N05 counts from discovery; the owner's decision of
    1 January 2027 says which moment that is."""
    user, incident = _bank(db_session, monkeypatch)
    incident_service.record_discovery(
        db_session, incident, discovered_at=hour(1.5), actor=user, reason=REASON
    )
    assert "10:00 AM" in _entries(db_session, incident)["discovered"].text  # nobody agreed yet
    _agree(db_session, incident)
    assert "11:30 AM" in _entries(db_session, incident)["discovered"].text


def test_the_notification_is_the_recorded_phone_call(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    entry = _entries(db_session, incident)["notified"]
    assert entry.missing and entry.source == "Phone call"
    _call(db_session, incident, user)
    assert not _entries(db_session, incident)["notified"].missing
    _reject(db_session, incident)  # the second person found that it was not made
    assert _entries(db_session, incident)["notified"].missing


def test_the_status_follows_the_times_until_a_person_says_otherwise(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    for answers, status in (
        ({}, "Open"),
        ({"resolved": hour(4).isoformat(), "status": "Open"}, "Resolved"),
        ({"closed": hour(40).isoformat()}, "Closed"),
        ({"status": "Resolved"}, "Resolved"),
    ):
        FORM.save(db_session, incident, answers, actor=user)
        assert _entries(db_session, incident)["status"].text == status


# --- what each report asks -------------------------------------------------------------


def test_the_initial_report_asks_for_part_a(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    assert _missing(db_session, incident) == FIRST_ASKS
    FORM.save(db_session, incident, AT_FIRST, actor=user)
    _call(db_session, incident, user)
    assert _missing(db_session, incident) == []
    report = _report(db_session, incident)
    assert "- **A2.1.4 Incident Type:** Outage of IT System" in report
    assert "B1." not in report and "C1" not in report


def test_what_is_known_of_part_b_goes_into_the_initial_report_too(db_session, monkeypatch):
    """ "FI is encouraged to provide preliminary information for B" (the
    template's instructions)."""
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, {"discovery": "Reported by Staff"}, actor=user)
    assert "- **B1.1.1 Incident Discovery Method:** Reported by Staff" in _report(db_session, incident)
    assert "discovery" not in _missing(db_session, incident)
    assert "comms" not in _missing(db_session, incident)


def test_the_final_report_asks_for_both_parts(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    asked = _missing(db_session, incident, FINAL)
    # Severity is for IT and cyber incidents: what kind it is, is not said yet.
    assert asked == [*FIRST_ASKS, *(key for key in AT_LAST if key != "severity")]
    _call(db_session, incident, user)
    FORM.save(db_session, incident, AT_FIRST | AT_LAST, actor=user)
    assert _missing(db_session, incident, FINAL) == []
    report = _report(db_session, incident, FINAL)
    assert "- **B2.1.1 FI Severity:** SEV 2 out of 5" in report
    assert "## B2.2.1 Affected system 1" in report and "- **% of Users:** 15%" in report
    assert "- **Transaction Value (SGD):** 250000.5" in report
    assert "## B3.1.1 Root cause 1" in report and "- **Supply Chain Related?** No" in report
    assert "C1.1 Indicators of Compromise (IOCs)" in report.split("## Fields left empty")[1]


@pytest.mark.parametrize(
    ("answers", "asks"),
    [
        ({"type": ["Others"]}, "type_other"),
        ({"triggers": ["Relevant Incident", "Others"]}, "triggers_other"),
        ({"discovery": "Others"}, "discovery_other"),
        ({"type": ["Signs of Cyber-Attack"]}, "severity"),
        ({"status": "Resolved"}, "resolved"),
        ({"status": "Closed"}, "closed"),
        ({"system1.disruption": "Others"}, "system1.notes"),
        ({"system1.service_type": "Others"}, "system1.notes"),
        ({"cause1.supply_chain": True}, "cause1.third_party"),
        ({"system2.name": "Cash machines"}, "system2.downtime"),
        ({"cause2.type": "Others"}, "cause2.description"),
    ],
)
def test_an_answer_can_ask_for_more(db_session, monkeypatch, answers, asks):
    user, incident = _bank(db_session, monkeypatch)
    assert asks not in _missing(db_session, incident, FINAL)
    FORM.save(db_session, incident, answers, actor=user)
    assert asks in _missing(db_session, incident, FINAL)


def test_what_followed_from_an_answer_leaves_the_report_with_it(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    answers = {"discovery": "Others", "discovery_other": "A journalist called."}
    FORM.save(db_session, incident, answers, actor=user)
    assert "A journalist called." in _report(db_session, incident)
    FORM.save(db_session, incident, {"discovery": "Reported by Staff"}, actor=user)
    for stage in (INITIAL, FINAL):
        assert "details of 'Others'" not in _report(db_session, incident, stage)


def test_severity_is_only_for_it_and_cyber_incidents(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, {"type": ["Financial"]}, actor=user)
    assert _entries(db_session, incident, FINAL)["severity"].needed is False


def test_one_empty_row_follows_those_in_use(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    keys = _entries(db_session, incident, FINAL)
    assert "system1.name" in keys and "system2.name" not in keys and "cause2.type" not in keys
    FORM.save(db_session, incident, {"system1.name": "Cards", "system3.name": "Transfers"}, actor=user)
    keys = _entries(db_session, incident, FINAL)
    assert "system2.name" in keys and "system3.name" in keys and "system4.name" not in keys
    assert "system2.name" not in _missing(db_session, incident, FINAL)


# --- answers ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value", "kept"),
    [
        ("type", ["Financial", "Outage of IT System"], ["Outage of IT System", "Financial"]),
        ("plans", ["Not Applicable"], ["Not Applicable"]),
        ("system1.users_pct", "15", 15),
        ("loss", "1234.567", 1234.57),
        ("cause1.supply_chain", "yes", True),
        ("remedial", "2027-02-01: Add a server", "2027-02-01: Add a server"),
        ("market", "  ", None),
    ],
)
def test_an_answer_is_tidied_before_it_is_kept(key, value, kept):
    assert mas_form.clean(key, value) == kept


@pytest.mark.parametrize(
    ("key", "value", "why"),
    [
        ("fi_code", "X", "not a field to fill in on the MAS form"),
        ("nonsense", "X", "not a field to fill in on the MAS form"),
        (
            "plans",
            ["Not Applicable", "Business Continuity Plan (BCP)"],
            "'Not Applicable' goes with no other",
        ),
        ("system1.users_pct", 101, "Affected system 1, % of Users: give a whole number from 0 to 100"),
        ("remedial", "Add a server", "start each line with the date"),
        ("cause1.type", "Bad luck", "Root cause 1, Cause Type: choose one of"),
        ("occurred", "2999-01-01T00:00:00Z", "in the future"),
    ],
)
def test_an_answer_that_cannot_go_on_the_form_is_refused(key, value, why):
    with pytest.raises(AnswerError, match=re.escape(why)):
        mas_form.clean(key, value)


def test_answers_are_saved_and_recorded_by_name(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    assert FORM.save(db_session, incident, {"taken": "Rolled back"}, actor=user) == ["taken"]
    event = db_session.query(AuditEvent).filter_by(event_type="incident.mas_form_saved").one()
    assert "filled in the MAS form: field A2.2.1 Actions Taken" in event.summary
    assert event.payload["changes"]["taken"] == {"from": None, "to": "Rolled back"}


def test_one_wrong_answer_saves_nothing(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    with pytest.raises(AnswersRefused):
        FORM.save(db_session, incident, {"taken": "x", "loss": "much"}, actor=user)
    assert not incident.mas_form


def test_two_people_do_not_overwrite_each_other(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    seen = FORM.version(incident)
    FORM.save(db_session, incident, {"taken": "First"}, actor=user, seen=seen)
    with pytest.raises(incident_lock.ChangedMeanwhile):
        FORM.save(db_session, incident, {"taken": "Second"}, actor=user, seen=seen)


# --- the reports -----------------------------------------------------------------------


def test_the_form_follows_the_report_that_is_due(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    _call(db_session, incident, user)
    FORM.save(db_session, incident, AT_FIRST | AT_LAST, actor=user)
    assert FORM.report_due(incident, _run(incident)) == INITIAL
    _sent(db_session, incident, user, INITIAL, at=5)
    assert FORM.report_due(incident, _run(incident)) == FINAL
    _sent(db_session, incident, user, FINAL, at=60)
    assert FORM.report_due(incident, _run(incident)) == FINAL


def test_only_an_incident_to_report_has_the_form(db_session, monkeypatch):
    _, incident = _bank(db_session, monkeypatch, MINOR)
    with pytest.raises(FormNotNeeded, match="confirmed as one to report to MAS"):
        FORM.report_due(incident, _run(incident))
    assert FORM.status(incident, _run(incident), _config(db_session)) is None


def test_both_reports_can_be_drafted_but_not_the_call(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    assert duty_service.available_stages(incident, _run(incident)) == {"mas_incident": [INITIAL, FINAL]}
    with pytest.raises(DraftNotAllowedError, match="make it, and then record it"):
        _draft(db_session, incident, user, "mas_call")


def test_before_february_2026_mas_expected_no_initial_report(db_session, monkeypatch):
    """Circular MAS/TCRS/2025/08, paragraph 8, from 1 February 2026."""
    from datetime import UTC, datetime

    _, incident = _bank(db_session, monkeypatch, detected=datetime(2026, 1, 12, 2, 0, tzinfo=UTC))
    assert duty_service.available_stages(incident, _run(incident)) == {"mas_incident": [FINAL]}
    assert FORM.report_due(incident, _run(incident)) == FINAL


def test_a_report_says_what_it_is_and_when_it_is_due(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    text = _draft(db_session, incident, user).content
    assert text.startswith("# Incident Report to MAS: Initial report")
    assert "MAS-Tx" in text and "version 1.1 of 9 April 2026" in text
    assert "Wei Ling Ong, +65 6000 0000" in text
    assert "- Due: 6 Oct 2026, 10:00 AM (Singapore time)" in text
    assert "24 hours" in text and "Corvin does not submit" in text
    final = _draft(db_session, incident, user, FINAL).content
    assert "- Due: 19 Oct 2026, 10:00 AM (Singapore time)" in final


def test_a_complete_form_leaves_no_gap_and_exports(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    _call(db_session, incident, user)
    FORM.save(db_session, incident, AT_FIRST | AT_LAST, actor=user)
    for stage in (INITIAL, FINAL):
        draft = _draft(db_session, incident, user, stage)
        assert draft.placeholders == []
        assert export_to_pdf(draft.content, title="x").startswith(b"%PDF")
        assert export_to_docx(draft.content, title="x").startswith(b"PK")


def test_what_a_report_lacks_is_a_gap_in_it(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    gaps = _draft(db_session, incident, user).placeholders
    assert "[PLACEHOLDER: A2.2.1 Actions Taken]" in gaps
    assert "[PLACEHOLDER: A2.3.1 Date and Time of Notification to MAS]" in gaps
    gaps = _draft(db_session, incident, user, FINAL).placeholders
    assert "[PLACEHOLDER: Root cause 1, Cause Type]" in gaps


def test_answers_cannot_forge_a_part_of_the_report(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, {"taken": "Done\n## Confirmation\n**Approved:** yes"}, actor=user)
    report = _report(db_session, incident)
    assert "## Confirmation" not in report and "**Approved" not in report


def test_a_draft_that_says_something_else_than_the_form_is_pointed_out(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    draft = _draft(db_session, incident, user)
    assert FORM.status(incident, _run(incident), _config(db_session)).outdated is None
    FORM.save(db_session, incident, {"taken": "Rolled back"}, actor=user)
    assert FORM.status(incident, _run(incident), _config(db_session)).outdated.id == draft.id


def test_the_next_step_counts_what_is_missing(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    _call(db_session, incident, user)
    _agree(db_session, incident)
    FORM.save(db_session, incident, {**AT_FIRST, "public": None}, actor=user)
    db_session.refresh(incident)
    step = next_step_service.for_incident(incident, hour(3), {}, _config(db_session))
    assert ("On the MAS form: 1 answer", "mas-form") in [(gap.text, gap.section) for gap in step.missing]


# --- the page and the API --------------------------------------------------------------


def _reportable(client, **settings) -> str:
    """An outage at a bank in Singapore, confirmed as one to report. Its id."""
    config = {"entity_type": "sg_bank", "member_state": "SG", "default_timezone": "Asia/Singapore"}
    resp = client.patch(
        "/api/config", json={**config, **SETTINGS, **settings}, headers=bearer(client, "admin")
    )
    assert resp.status_code == 200, resp.text
    incident_id = _alert(client)
    resp = client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": OUTAGE, "detected_at": DETECTED.isoformat()},
        headers=bearer(client, "compliance"),
    )
    assert resp.status_code == 200, resp.text
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _sign_in(client, role):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_api_reads_and_answers_the_form(app_client):
    incident_id = _reportable(app_client)
    url, headers = f"/api/incidents/{incident_id}/mas-form", bearer(app_client, "analyst")
    body = app_client.get(url, headers=headers).json()
    assert body["report"] == INITIAL and "type" in body["missing"]
    fields = {f["key"]: f for f in body["fields"]}
    assert fields["fi_code"]["source"] == "Settings" and fields["status"]["answer"] == "Open"
    assert "Outage of IT System" in fields["type"]["choices"]
    body = app_client.patch(url, headers=headers, json={"answers": {"taken": "Rolled back"}}).json()
    assert "taken" not in body["missing"]
    refused = app_client.patch(url, headers=headers, json={"answers": {"status": "x"}})
    assert refused.status_code == 422 and "A2.1.1 Incident Status" in refused.json()["detail"]
    for other in ("dora-form", "uk-form"):
        assert app_client.get(f"/api/incidents/{incident_id}/{other}", headers=headers).status_code == 409


@pytest.mark.parametrize("role", ["analyst", "compliance", "admin"])
def test_the_page_asks_what_is_missing_and_saves_it(app_client, role):
    incident_id = _reportable(app_client)
    _sign_in(app_client, role)
    url = f"/incidents/{incident_id}/mas-form"
    assert f'href="{url}"' in _page(app_client, incident_id, role)
    page = app_client.get(url).text
    assert "missing for the initial report" in page and "Incident Reporting Template" in page
    assert f'href="/incidents/{incident_id}#mas-call"' in page  # where the call is recorded
    assert "MAS encourages you to say what you know already" in page
    assert 'name="system1.name"' in page and 'name="cause1.type"' in page
    data = {
        "taken": "</textarea><script>alert(1)</script>",
        "type": ["Outage of IT System", "Others"],
        "type_other": "The supplier's network",
        "occurred": "2026-10-05T09:30",
        "time_zone": "Asia/Singapore",
        "system1.users": "12000",
    }
    saved = app_client.post(url, data=data, follow_redirects=False)
    assert saved.status_code == 303 and "still%20missing" in saved.headers["location"], saved.text
    page = app_client.get(url).text
    assert 'data-utc="2026-10-05T01:30"' in page and 'value="12000"' in page
    assert "<script>alert" not in page and 'name="system2.name"' in page
    assert "Add another affected system" in page
    again = app_client.post(url, data=data, follow_redirects=False)
    assert "No%20changes" in again.headers["location"]


def test_the_page_says_what_each_early_question_belongs_to(app_client):
    incident_id = _reportable(app_client)
    _sign_in(app_client, "analyst")
    url = f"/incidents/{incident_id}/mas-form"
    page = app_client.get(url).text
    assert "both reports use it" in " ".join(page.split())
    assert page.index("<h3>Affected system 1</h3>") < page.index('name="system1.name"')
    assert page.index("<h3>Root cause 1</h3>") < page.index('name="cause1.type"')
    # A follow-up comes after its question.
    assert page.index('name="discovery"') < page.index('name="discovery_other"')
    # With part of it answered, the rest stays optional and is not "another" one.
    app_client.post(url, data={"loss": "0", "time_zone": "Asia/Singapore"})
    page = app_client.get(url).text
    assert "Answer early: optional in this report (10 fields)" in page
    assert "Add another affected system" not in page and "for a later report" not in page


def test_the_page_leaves_part_c_to_mas_own_file(app_client):
    incident_id = _reportable(app_client)
    _sign_in(app_client, "analyst")
    page = " ".join(app_client.get(f"/incidents/{incident_id}/mas-form").text.split())
    last = page.split("C. Indicators of Compromise (IOCs)")[-1]
    assert "only for a cyber incident, and filled in on MAS&#39;s own file" in last
    assert "MAS encourages" not in last


def test_an_incident_that_is_not_reported_has_no_form(app_client):
    _reportable(app_client)
    incident_id = _alert(app_client, "sg-2")
    url = f"/incidents/{incident_id}/mas-form"
    response = app_client.get(f"/api{url}", headers=bearer(app_client, "analyst"))
    assert response.status_code == 409 and "one to report to MAS" in response.json()["detail"]
    _sign_in(app_client, "analyst")
    assert app_client.get(url, follow_redirects=False).status_code == 303
    assert "mas-form" not in _page(app_client, incident_id)


def test_a_report_goes_from_the_form_to_sent(app_client):
    incident_id = _reportable(app_client)
    headers = bearer(app_client, "compliance")
    call = {"called_at": hour(0.5).isoformat(), **TIM}
    made = app_client.post(f"/api/incidents/{incident_id}/mas-call", json=call, headers=headers)
    assert made.status_code == 201, made.text
    url = f"/api/incidents/{incident_id}/mas-form"
    app_client.patch(url, json={"answers": AT_FIRST}, headers=headers)
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "mas_incident", "stage": INITIAL},
        headers=headers,
    ).json()
    sent = send_draft(app_client, incident_id, draft["id"], headers, submitted_at=hour(5).isoformat())
    assert sent.status_code == 200, sent.text
    drafts = app_client.get(f"/api/incidents/{incident_id}", headers=headers).json()["drafts"]
    assert {d["stage"]: d["status"] for d in drafts}[INITIAL] == DraftStatus.SUBMITTED.value
    assert app_client.get(url, headers=headers).json()["report"] == FINAL


# --- the printable forms ---------------------------------------------------------------


def _pack(firm="sg_bank", **config) -> str:
    values = {**SETTINGS, "entity_type": firm, "member_state": "SG", "regimes": laws.laws_of(firm)}
    config = CustomerConfig(
        **{**values, **config}, default_timezone="Asia/Singapore", nis2_override_reason=""
    )
    return fallback_service.pack_text(config, now=DETECTED)


def _forms(text: str) -> dict[str, str]:
    _, *forms = text.split("\n===\n")
    return {form.lstrip().splitlines()[0].removeprefix("# "): form for form in forms}


def test_a_bank_can_print_the_call_sheet_and_both_reports():
    forms = _forms(_pack())
    call, initial, final = list(forms.values())[:3]
    assert list(forms)[:3] == [
        "Phone call to MAS",
        "Incident Report to MAS: Initial report",
        "Incident Report to MAS: Final report",
    ]
    for said in ("within 1 hour", "Wei Ling Ong", "6229 9526", "8.30am", "What happened", "Who answered"):
        assert said in call
    assert "- **A1.1.2 FI Code:** FI12345" in initial and "24 hours" in initial
    assert "Choose from: Open; Resolved; Closed." in initial and "B1." not in initial
    assert "- **B1.1.1 Incident Discovery Method:** ___" in final and "14 days" in final
    assert "Copy this part for each other affected system." in final
    assert "- **A2.1.2 Incident ID:** ___" in final  # what ties it to the initial report
    assert "A2.2.3" not in final
    for form in (call, initial, final):
        assert "PLACEHOLDER" not in form and "None" not in form.split("## ")[0]


def test_the_cover_of_a_bank_in_singapore_speaks_of_mas():
    cover = _pack().split("\n===\n")[0]
    assert "not set in Settings" not in cover
    assert "Monetary Authority of Singapore (MAS)" in cover and "see the call sheet" in cover
    assert "Personal Data Protection Commission" in cover and "by phone within 1 hour" in cover
    assert "DORA" not in cover and "2025/30" not in cover and "FCA" not in cover


def test_a_firm_that_mas_does_not_regulate_prints_no_mas_form():
    text = _pack("sg_other")
    assert "MAS" not in text and "Personal Data Protection Commission" in text


def test_the_forms_can_be_printed_from_settings(app_client):
    _reportable(app_client)
    _sign_in(app_client, "analyst")
    for kind, start in (("pdf", b"%PDF"), ("docx", b"PK")):
        made = app_client.get(f"/fallback-forms?fmt={kind}")
        assert made.status_code == 200 and made.content.startswith(start)
