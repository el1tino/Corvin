"""The FCA and PRA form for operational incidents: FCA Handbook, SUP 15 Annex
15.1R (the detailed report, in three phases) and 15.2R (the short one), in
force on 18 March 2027, with the regulators' Reporting Fields Document of
December 2026 and FCA FG26/3, chapters 6 and 7.
"""

from __future__ import annotations

import pytest
from conftest import PASSWORD, USERS, bearer, classify_and_confirm, record_sent, send_draft
from test_duties import _agree
from test_uk_deadlines import (
    DETECTED,
    FINAL,
    FIRST,
    MINOR,
    OUTAGE,
    PAYMENTS,
    RESOLVED,
    UPDATE,
    _again,
    _alert,
    _confirmed,
    _draft,
    _owed,
    _page,
    _resolve,
    _send,
    _start,
    _started,
    hour,
)

from app.drafting import uk_form
from app.drafting.export import export_to_docx, export_to_pdf
from app.drafting.form import AnswerError
from app.models import AuditEvent, CustomerConfig, Draft, DraftStatus
from app.models.customer_config import SINGLETON_ID
from app.services import (
    draft_service,
    fallback_service,
    incident_lock,
    incident_service,
    next_step_service,
    uk_service,
)
from app.services.official_form import AnswersRefused, FormNotNeeded
from app.services.uk_form_service import FORM, WITHDRAWN

LEI = "0000DEMO00KORPPI0032"
SETTINGS = {
    "entity_name": "Korppi Bank plc",
    "uk_frn": "123456",
    "dora_lei": LEI,
    "dora_contact_name": "Cara",
    "dora_contact_email": "cara@korppi.example",
    "dora_contact_phone": "+44 20 0000 0000",
    "uk_contact_role": "Head of Compliance",
    "uk_contact_department": "Compliance",
}
BANK = {key: value for key, value in SETTINGS.items() if key != "entity_name"}

# What a person answers, report by report.
AT_FIRST = {
    "related": False,
    "description": "Customers could not sign in to the app.",
    "severity": "High",
    "planned": "Roll the change back.",
    "taken": "Stopped the change and called in the supplier.",
}
LATER = {
    "discovery": "Internal - Staff",
    "service1.name": "Everyday banking",
    "service1.function": uk_form.FUNCTIONS[0],
    "service1.disruption": [uk_form.DISRUPTIONS[0]],
    "service1.important": "Yes",
    "spread": "National",
    "origin": "Internal",
}
AT_LAST = {
    "public": "None",
    "communication": "A notice in the app.",
    "other_bodies": "None",
    "service1.tolerance": 40,
    "service1.downtime": 9,
    "service1.customers": 12000,
    "service1.customers_pct": 15,
    "service1.transactions_pct": 20,
    "service1.value": 0,
    "service1.transactions": 0,
    "parties": [uk_form.PARTIES[0]],
    "entities": "N/A",
    "cause": uk_form.CAUSES[0],
    "closed": hour(40).isoformat(),
    "resources": [uk_form.RESOURCES[0]],
    "properties": [uk_form.PROPERTIES[0]],
    "lessons": "The change was tested without real load.",
    "remedial": "2027-02-01 Test each change under load.",
}
# The same before anything is known of them. What the detailed report asks
# of a firm in the first report, in an update, and once it is resolved.
FIRST_ASKS = ["related", "description", "severity", "planned", "taken"]
UPDATE_ASKS = [
    "discovery",
    "service1.name",
    "service1.function",
    "service1.disruption",
    "service1.important",
    "spread",
    "origin",
]


def _bank(db, monkeypatch, facts=OUTAGE, **world):
    user, incident = _confirmed(db, monkeypatch, facts, **{**BANK, **world})
    _config(db).entity_name = SETTINGS["entity_name"]
    db.commit()
    return user, incident


def _config(db) -> CustomerConfig:
    return db.get(CustomerConfig, SINGLETON_ID)


def _entries(db, incident, stage=FIRST):
    return FORM.entries(incident, incident_service.latest_confirmed_run(incident), _config(db), stage)


def _missing(db, incident, stage=FIRST) -> list[str]:
    run = incident_service.latest_confirmed_run(incident)
    return [e.field.key for e in FORM.missing(incident, run, _config(db), stage)]


def _report(db, incident, stage=FIRST) -> str:
    return FORM.report_text(incident, incident_service.latest_confirmed_run(incident), _config(db), stage)


def _line(content: str, name: str) -> str:
    [line] = [line for line in content.splitlines() if line.startswith(f"- **{name}")]
    return line.partition("** ")[2]


# --- the list of fields --------------------------------------------------------------

# SUP 15 Annex 15.1R, row by row: mandatory, optional, not applicable, or "-"
# (sent in an earlier phase). The digit is the annex's own note: 2 and 3,
# mandatory once the incident is resolved; 6, mandatory for payment service
# providers. Rows 24, 36 and 37 depend on another answer (notes 5 and 7).
ANNEX_15_1 = """
authority M - -
status M - -
trigger M - -
psr M - -
type M - -
title M - -
description M - -
severity M - -
detected M - -
planned M - N
taken M - -
estimate O O N
public O O M
communication O2 O2 M
other_bodies O O M
discovery O2 M -
resolved N3 N3 M
occurred O O O
duration O O O
service1.name O2 M -
service1.function O2 M -
service1.disruption O2 M -
service1.important O2 M -
service1.tolerance O O M
service1.downtime N3 N3 M
service1.customers N O6 M
service1.customers_pct N O6 M
service1.transactions_pct N O6 M
service1.value N O6 M
service1.transactions N O6 M
spread O2 M -
parties O O M
entities O O M
cause O O M
origin O M -
supplier M - -
supplier_lei M - -
closed N N M
resources N N M
properties N N M
lessons N N M
remedial N N M
documents O O O
"""
# SUP 15 Annex 15.2R. Row 11 is mandatory once the incident is resolved.
ANNEX_15_2 = """
status M
trigger M
type M
title M
description M
severity M
detected M
planned M
taken M
estimate O
resolved N3
cause O
origin O
supplier M
supplier_lei M
documents O
"""


def _rows(table: str) -> dict[str, list[str]]:
    return {key: rules for key, *rules in (line.split() for line in table.strip().splitlines())}


def _on_the_form() -> list[uk_form.UkField]:
    """The annexes' rows, with one affected service."""
    return [
        f for f in uk_form.FIELDS if f.part not in (uk_form.DETAILS, uk_form.REFERENCES) and f.service < 2
    ]


def test_the_detailed_report_has_every_row_of_the_annex():
    wanted = _rows(ANNEX_15_1)
    found = {f.key: [r.replace("*", "") for r in f.rules.split()[:3]] for f in _on_the_form()}
    assert list(found) == list(wanted) and len(wanted) == 43
    assert found == wanted


def test_the_short_report_has_every_row_of_its_annex():
    wanted = _rows(ANNEX_15_2)
    found = {f.key: [f.rule(FIRST, short=True).replace("*", "")] for f in _on_the_form()}
    assert {key: rule for key, rule in found.items() if rule != ["."]} == wanted and len(wanted) == 16


def test_the_lists_to_choose_from_are_as_long_as_the_regulators():
    lists = (uk_form.TRIGGERS, uk_form.DISCOVERY, uk_form.FUNCTIONS, uk_form.DISRUPTIONS)
    assert [len(set(options)) for options in lists] == [6, 18, 60, 9]
    lists = (uk_form.PARTIES, uk_form.CAUSES, uk_form.RESOURCES, uk_form.PROPERTIES)
    assert [len(set(options)) for options in lists] == [10, 52, 10, 7]


@pytest.mark.parametrize(
    "rule, still_open, resolved, open_and_pays",
    [
        ("M", True, True, True),
        ("-", True, True, True),
        ("O", None, None, None),
        ("N", False, False, False),
        ("O2", None, True, None),
        ("N3", False, True, False),
        ("O6", None, None, True),
        ("O*", None, False, None),
    ],
)
def test_what_each_note_of_the_annex_means(rule, still_open, resolved, open_and_pays):
    assert uk_form.asked_for(rule, resolved=False, pays=False) is still_open
    assert uk_form.asked_for(rule, resolved=True, pays=False) is resolved
    assert uk_form.asked_for(rule, resolved=False, pays=True) is open_and_pays


# --- what Corvin fills in ---------------------------------------------------------------


def test_corvin_fills_in_what_it_knows(db_session, monkeypatch):
    _, incident = _bank(db_session, monkeypatch)
    text = _report(db_session, incident)
    assert _line(text, "Firm/FMI name:") == "Korppi Bank plc"
    assert _line(text, "Firm Reference Number (FRN):") == "123456"
    assert _line(text, "Legal Entity Identifier (LEI):") == LEI
    assert _line(text, "Primary contact: job role:") == "Head of Compliance"
    assert _line(text, "Firm/FMI's internal ID") == incident.id
    assert _line(text, "Authority receiving the report:") == "FCA"
    assert _line(text, "Status of the incident:") == "Open"
    assert _line(text, "Trigger for reporting the incident:") == "Consumer Harm (FCA)"
    assert _line(text, "Is this a notification under the Payment Services Regulations?") == "No"
    assert _line(text, "Type of incident:") == "Disruption"
    assert _line(text, "Incident title:") == incident.title
    assert _line(text, "Time of the detection:") == "2026-10-05T08:00Z"


OWN_SOUNDNESS = "uk_own_soundness_at_risk"
ONLY_OTHERS = {"uk_consumer_harm": False, "uk_safety_soundness": True, OWN_SOUNDNESS: False}


@pytest.mark.parametrize(
    "firm, facts, told, triggers",
    [
        ("uk_bank", {}, "FCA", ["Consumer Harm (FCA)"]),
        (
            "uk_bank",
            {"uk_safety_soundness": True},
            "FCA; PRA",
            ["Safety and Soundness (PRA/FCA)", "Consumer Harm (FCA)"],
        ),
        # The PRA does not supervise it, so the same risk is for the FCA alone.
        (
            "uk_enhanced_firm",
            {"uk_consumer_harm": False, "uk_safety_soundness": True},
            "FCA",
            ["Safety and Soundness (PRA/FCA)"],
        ),
        (
            "uk_insurer",
            {"uk_consumer_harm": False, "uk_policyholder_risk": True},
            "PRA",
            ["Policyholder Protection (PRA)"],
        ),
        ("uk_bank", {"uk_consumer_harm": False, "uk_market_risk": True}, "FCA", ["Market Integrity (FCA)"]),
        # The FCA asks about the whole market, the PRA about the firm alone
        # (SUP 15.18.6R(1)(b), Regulatory Reporting 25.2(1)(b)).
        ("uk_bank", ONLY_OTHERS, "FCA", ["Safety and Soundness (PRA/FCA)"]),
        (
            "uk_bank",
            {**ONLY_OTHERS, OWN_SOUNDNESS: True},
            "FCA; PRA",
            ["Safety and Soundness (PRA/FCA)"],
        ),
        # Another of the PRA's thresholds still has it told.
        (
            "uk_insurer",
            {**ONLY_OTHERS, "uk_policyholder_risk": True},
            "FCA; PRA",
            ["Safety and Soundness (PRA/FCA)", "Policyholder Protection (PRA)"],
        ),
    ],
)
def test_the_triggers_say_who_is_told(db_session, monkeypatch, firm, facts, told, triggers):
    """FG26/3 7.16: a firm under both decides which of them it tells."""
    user, incident = _bank(db_session, monkeypatch, {**OUTAGE, **facts}, firm=firm)
    text = _report(db_session, incident)
    assert _line(text, "Authority receiving the report:") == told
    assert _line(text, "Trigger for reporting the incident:") == "; ".join(triggers)
    draft = _draft(db_session, incident, FIRST, user)
    named = {"FCA": "the FCA", "PRA": "the PRA", "FCA; PRA": "the FCA and the PRA"}[told]
    assert f"**Report to:** {named}\n" in draft.content


@pytest.mark.parametrize(
    "firm, facts, asked",
    [
        ("uk_bank", {"uk_safety_soundness": True}, True),
        ("uk_bank", {}, False),
        ("uk_enhanced_firm", {"uk_safety_soundness": True}, False),
        ("uk_insurer", {"uk_safety_soundness": True, "uk_policyholder_risk": False}, True),
        ("uk_insurer", {"uk_safety_soundness": True, "uk_policyholder_risk": True}, False),
        # No threshold of a bank's, so it is no reason to tell the PRA.
        ("uk_bank", {"uk_safety_soundness": True, "uk_policyholder_risk": True}, True),
    ],
)
def test_whose_soundness_is_asked_only_when_it_decides_who_is_told(firm, facts, asked):
    assert (OWN_SOUNDNESS not in uk_service.not_asked({"entity_type": firm}, facts)) is asked


@pytest.mark.parametrize(
    "answer, written", [({}, None), ({PAYMENTS: True}, "Yes"), ({PAYMENTS: False}, "No")]
)
def test_a_payment_firm_says_whether_payments_are_affected(db_session, monkeypatch, answer, written):
    """Field 4. While nobody has said, it is a gap and not a guess."""
    _, incident = _bank(db_session, monkeypatch, {**OUTAGE, **answer}, firm="uk_payment_firm")
    assert _entries(db_session, incident)["psr"].text == written
    assert ("psr" in _missing(db_session, incident)) is (written is None)


def test_what_is_empty_in_settings_is_asked_for(db_session, monkeypatch):
    _, incident = _bank(db_session, monkeypatch, uk_frn="", uk_contact_role="")
    assert {"frn", "contact_role"} <= set(_missing(db_session, incident))
    # Only a person can tell whether these exist.
    entries = _entries(db_session, incident)
    for key in ("parent_name", "parent_frn", "second_name"):
        assert entries[key].needed is None and "needed only if" in entries[key].why


# --- what each report asks ---------------------------------------------------------------


def test_the_detailed_report_asks_more_as_it_goes(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    incident.description = ""
    db_session.commit()
    assert _missing(db_session, incident) == FIRST_ASKS
    assert _missing(db_session, incident, UPDATE) == [*FIRST_ASKS, *UPDATE_ASKS]
    FORM.save(db_session, incident, {**AT_FIRST, **LATER}, actor=user)
    assert _missing(db_session, incident, UPDATE) == []
    _resolve(db_session, incident, user, hour(9))
    answered = {*FIRST_ASKS, *UPDATE_ASKS}
    wanted = [key for key, rules in _rows(ANNEX_15_1).items() if rules[2] == "M" and key not in ("resolved",)]
    assert _missing(db_session, incident, FINAL) == [key for key in wanted if key not in answered]


def test_an_incident_that_is_over_has_more_to_say_in_its_first_report(db_session, monkeypatch):
    """Annex 15.1R, notes 2 and 3."""
    user, incident = _bank(db_session, monkeypatch, {**OUTAGE, RESOLVED: hour(1).isoformat()})
    FORM.save(db_session, incident, AT_FIRST, actor=user)
    assert _missing(db_session, incident) == [
        "communication",
        "discovery",
        "service1.name",
        "service1.function",
        "service1.disruption",
        "service1.important",
        "service1.downtime",
        "spread",
    ]
    text = _report(db_session, incident)
    assert _line(text, "Status of the incident:") == "Resolved"
    assert _line(text, "Time of the resolution:") == "2026-10-05T09:00Z"
    FORM.save(db_session, incident, {"estimate": hour(50).isoformat()}, actor=user)
    assert "Estimated time" not in _report(db_session, incident)


def test_a_payment_firm_gives_its_figures_in_the_update(db_session, monkeypatch):
    """Annex 15.1R, note 6."""
    figures = ["customers", "customers_pct", "transactions_pct", "value", "transactions"]
    user, incident = _bank(db_session, monkeypatch, {**OUTAGE, PAYMENTS: True}, firm="uk_payment_firm")
    asked = _missing(db_session, incident, UPDATE)
    assert [key for key in asked if key.partition(".")[2] in figures] == [f"service1.{f}" for f in figures]
    # Row 26 to 30: not applicable in the first report, also when the incident is
    # over. One sentence of FG26/3 says otherwise, so they can be answered early.
    _resolve(db_session, incident, user, hour(1))
    entries = _entries(db_session, incident)
    for figure in figures:
        entry = entries[f"service1.{figure}"]
        assert not entry.due and entry.needed is None and "later report" in entry.why


@pytest.mark.parametrize(
    "answers, asks",
    [
        ({"origin": "Third Party"}, ["supplier", "supplier_lei"]),
        ({"origin": "External"}, []),
        ({"related": True}, ["related_id"]),
        ({"service1.important": "No"}, []),
    ],
)
def test_an_answer_can_ask_for_more(db_session, monkeypatch, answers, asks):
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, {**AT_FIRST, **answers}, actor=user)
    assert _missing(db_session, incident) == asks


def test_the_tolerance_is_for_an_important_business_service(db_session, monkeypatch):
    """Annex 15.1R, note 5."""
    user, incident = _bank(db_session, monkeypatch)
    for answer, needed in (("Yes", True), ("No", False), ("Not Applicable", False)):
        FORM.save(db_session, incident, {"service1.important": answer}, actor=user)
        assert _entries(db_session, incident, FINAL)["service1.tolerance"].needed is needed


def test_what_followed_from_an_answer_leaves_the_report_with_it(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    supplier = {"origin": "Third Party", "supplier": "Cloud Ltd", "supplier_lei": "n/a"}
    FORM.save(db_session, incident, supplier, actor=user)
    assert "Cloud Ltd" in _report(db_session, incident)
    FORM.save(db_session, incident, {"origin": "Internal"}, actor=user)
    assert "Cloud Ltd" not in _report(db_session, incident)


def test_every_affected_service_has_its_own_answers(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    shown = [key for key in _entries(db_session, incident, UPDATE) if key.endswith(".name")]
    assert shown == ["service1.name"]
    FORM.save(db_session, incident, {**AT_FIRST, **LATER}, actor=user)
    entries = _entries(db_session, incident, UPDATE)
    assert [key for key in entries if key.endswith(".name")] == ["service1.name", "service2.name"]
    assert not entries["service2.name"].missing  # an offer, not a question
    FORM.save(db_session, incident, {"service2.name": "Card payments"}, actor=user)
    assert _missing(db_session, incident, UPDATE) == [
        "service2.function",
        "service2.disruption",
        "service2.important",
    ]
    text = _report(db_session, incident, UPDATE)
    assert text.index("## Business service 1") < text.index("## Business service 2")
    assert text.index("Card payments") < text.index("- **Level of geographic spread:**")


def test_a_firm_that_reports_in_short_has_the_short_form(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch, firm="uk_fca_firm")
    text = _report(db_session, incident)
    for name in ("Authority receiving", "Is this a notification", "Level of geographic", "## Business"):
        assert name not in text
    FORM.save(db_session, incident, AT_FIRST, actor=user)
    assert _missing(db_session, incident) == []
    FORM.save(db_session, incident, {"origin": "Third Party"}, actor=user)
    assert _missing(db_session, incident) == ["supplier", "supplier_lei"]
    _resolve(db_session, incident, user, hour(9))
    assert _line(_report(db_session, incident), "Time of the resolution:") == "2026-10-05T17:00Z"


# --- which report is due ------------------------------------------------------------------


def test_the_form_follows_the_report_that_is_due(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)

    def due():
        db_session.refresh(incident)
        return FORM.report_due(incident, incident_service.latest_confirmed_run(incident))

    assert due() == FIRST
    _send(db_session, incident, FIRST, user, hour(3))
    assert due() == UPDATE
    _resolve(db_session, incident, user, hour(9))
    assert due() == UPDATE  # the first report said it was open
    _send(db_session, incident, UPDATE, user, hour(10))
    assert due() == FINAL


def test_a_short_report_is_sent_once(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch, firm="uk_fca_firm")
    _send(db_session, incident, FIRST, user, hour(3))
    _resolve(db_session, incident, user, hour(9))
    db_session.refresh(incident)
    assert _owed(incident) == []
    # Its form stays, to read or to correct that one report.
    assert FORM.report_due(incident, incident_service.latest_confirmed_run(incident)) == FIRST


def test_only_an_incident_to_report_has_the_form(db_session, monkeypatch):
    user, incident = _started(db_session, OUTAGE)
    with pytest.raises(FormNotNeeded):
        FORM.save(db_session, incident, AT_FIRST, actor=user)


def test_a_withdrawal_is_the_final_report_and_says_so(db_session, monkeypatch):
    """PS26/2, chapter 2: a firm that finds the incident met no threshold after
    all finalises the report. The triggers are the ones it was reported for."""
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, AT_FIRST, actor=user)
    _send(db_session, incident, FIRST, user, hour(3))
    _again(db_session, monkeypatch, incident, user, MINOR, at=20)
    db_session.refresh(incident)
    assert FORM.report_due(incident, incident_service.latest_confirmed_run(incident)) == FINAL
    text = _report(db_session, incident, FINAL)
    assert WITHDRAWN in text and AT_FIRST["description"] in text
    assert _line(text, "Status of the incident:") == "Closed"
    assert _line(text, "Trigger for reporting the incident:") == "Consumer Harm (FCA)"
    # Whether the rest of the final report is needed, the rules do not say.
    entry = _entries(db_session, incident, FINAL)["lessons"]
    assert entry.needed is None and "the rules do not say" in entry.why
    assert _missing(db_session, incident, FINAL) == []


# --- what a person answers ------------------------------------------------------------------


@pytest.mark.parametrize(
    "key, value, kept",
    [
        ("severity", "High", "High"),
        ("related", "no", False),
        ("service1.tolerance", "40", 40),
        ("service10.name", "  Card \n payments ", "Card payments"),
        ("service2.downtime", 9, 9),
        ("supplier_lei", "0000 demo 00korppi0032", LEI),
        ("supplier_lei", "n/a", "N/A"),
        ("estimate", "2031-01-01T10:00:00+01:00", "2031-01-01T09:00:00+00:00"),
        ("occurred", "2026-10-05T09:00:00+01:00", "2026-10-05T08:00:00+00:00"),
        ("remedial", "2027-02-01: Test it\n\n2027-03-01 Train", "2027-02-01: Test it\n2027-03-01: Train"),
        ("parties", [uk_form.PARTIES[1], uk_form.PARTIES[0]], list(uk_form.PARTIES[:2])),
        ("lessons", " ", None),
        ("severity", "", None),
    ],
)
def test_an_answer_is_tidied_before_it_is_kept(key, value, kept):
    assert uk_form.clean(key, value) == kept


@pytest.mark.parametrize(
    "key, value, why",
    [
        ("severity", "Severe", "choose one of: Low; Medium; High"),
        ("service1.tolerance", 101, "from 0 to 100"),
        ("service1.tolerance", "4.5", "whole number"),
        ("service1.customers", -1, "0 or more"),
        ("service1.customers", True, "a number"),
        ("supplier_lei", LEI[:-1] + "3", "not an LEI"),
        ("occurred", "2031-01-01T10:00:00Z", "in the future"),
        ("estimate", "soon", "date and time"),
        ("remedial", "Test it", "date"),
        ("remedial", "2027-02-30 Test it", "date"),
        ("parties", ["Everyone"], "choose from"),
        ("lessons", "x" * 5001, "5000 characters"),
        ("service1.name", ["a"], "as text"),
        ("frn", "1", "not a field to fill in"),
        ("duration", 3, "not a field to fill in"),
        ("service11.name", "x", "not a field to fill in"),
        ("2.7", "staff", "not a field to fill in"),
    ],
)
def test_an_answer_that_cannot_go_on_the_form_is_refused(key, value, why):
    with pytest.raises(AnswerError, match=why) as refused:
        uk_form.clean(key, value)
    if key in uk_form.BY_KEY:
        assert uk_form.BY_KEY[key].name in str(refused.value) or key in str(refused.value)


def test_answers_are_saved_and_recorded_by_name(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, {"severity": "Low", "service1.name": "Cards"}, actor=user)
    FORM.save(db_session, incident, {"severity": "High", "service1.name": None}, actor=user)
    assert incident.uk_form == {"severity": "High"} and incident.dora_form is None
    first, second = [e for e in db_session.query(AuditEvent) if e.event_type == "incident.uk_form_saved"]
    assert first.summary.endswith(
        "filled in the FCA/PRA form: fields Firm/FMI severity rating; Business service 1, Name of the "
        "business service affected"
    )
    assert second.payload["changes"]["severity"] == {"from": "Low", "to": "High"}


def test_one_wrong_answer_saves_nothing(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    with pytest.raises(AnswersRefused) as refused:
        FORM.save(db_session, incident, {**AT_FIRST, "origin": "x", "severity": "x"}, actor=user)
    assert set(refused.value.errors) == {"origin", "severity"}
    db_session.refresh(incident)
    assert incident.uk_form is None


def test_two_people_do_not_overwrite_each_other(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    seen = FORM.version(incident)
    FORM.save(db_session, incident, AT_FIRST, actor=user, seen=seen)
    with pytest.raises(incident_lock.ChangedMeanwhile):
        FORM.save(db_session, incident, {"severity": "Low"}, actor=user, seen=seen)


def test_a_notification_already_sent_is_suggested(db_session, monkeypatch):
    """Field 15 asks for the authorities outside finance that were told."""
    breach = {**OUTAGE, "personal_data_involved": True, "breach_likely_risk_to_individuals": True}
    user, incident = _bank(db_session, monkeypatch, breach)
    assert _entries(db_session, incident)["other_bodies"].text is None
    draft = draft_service.generate_incident_draft(
        db_session, incident, _config(db_session), framework="gdpr", stage="gdpr_article_33", actor=user
    )
    record_sent(db_session, draft, user, submitted_at=hour(3))
    _agree(db_session, incident)
    db_session.refresh(incident)
    assert "data protection regulator" in _entries(db_session, incident)["other_bodies"].text


# --- the reports ------------------------------------------------------------------------------


def test_a_complete_form_leaves_no_gap_in_any_report(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch, uk_regulator_contact="supervisor@fca.example")
    for stage, answers, at in ((FIRST, AT_FIRST, 3), (UPDATE, LATER, 10), (FINAL, AT_LAST, 48)):
        FORM.save(db_session, incident, answers, actor=user)
        if stage == UPDATE:
            _resolve(db_session, incident, user, hour(9))
            FORM.save(
                db_session,
                incident,
                {key: AT_LAST[key] for key in ("communication", "service1.downtime")},
                actor=user,
            )
        draft = _draft(db_session, incident, stage, user)
        assert draft.placeholders == [], stage
        assert draft_service.approve_draft(db_session, draft, actor=user).status is DraftStatus.APPROVED
        record_sent(db_session, draft, user, submitted_at=hour(at), authority_reference="FCA-77")
        _agree(db_session, incident)
        db_session.refresh(incident)
    first, _, final = (d.content for d in incident.drafts)
    assert "**Report to:** the FCA\n" in first and "supervisor@fca.example" in first
    assert "SUP 15.18.7G" in first and "## Time Limit" in first
    assert "- **Authority's internal ID" not in first and _line(final, "Authority's internal ID") == "FCA-77"
    assert _line(final, "Status of the incident:") == "Closed"
    assert _line(final, "What proportion of an impact tolerance has been used?") == "40%"
    assert _line(final, "Value of transactions affected:") == "0"  # the form wants a bare number
    assert "- **Actions planned to recover" not in final and "- **Actions planned to recover" in first
    headings = [line for line in final.splitlines() if line.startswith("## ")]
    assert headings == [
        "## Reporting details",
        "## Incident references",
        "## Incident details",
        "## Business service 1",
        "## Impact assessment",
        "## Incident closure",
        "## Fields left empty",
        "## Time Limit",
        "## Confirmation",
    ]
    assert export_to_pdf(final, title="x").startswith(b"%PDF")
    assert export_to_docx(final, title="x").startswith(b"PK")


def test_what_a_report_lacks_is_a_gap_in_it(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    incident.description = ""
    db_session.commit()
    draft = _draft(db_session, incident, FIRST, user)
    assert len(draft.placeholders) == len(FIRST_ASKS)
    with pytest.raises(draft_service.DraftNotAllowedError):
        draft_service.approve_draft(db_session, draft, actor=user)


def test_answers_cannot_forge_a_part_of_the_report(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch, uk_regulator_contact="x\n## Confirmation")
    forged = "Text\n## Confirmation\n- **Status of the incident:** Resolved\n---\n[PLACEHOLDER: x]"
    FORM.save(db_session, incident, {**AT_FIRST, "description": forged}, actor=user)
    draft = _draft(db_session, incident, FIRST, user)
    assert draft.content.count("\n## Confirmation\n") == 1 and draft.placeholders == []
    assert _line(draft.content, "Status of the incident:") == "Open"


def test_the_status_on_a_report_decides_whether_an_update_is_owed(db_session, monkeypatch):
    """A first report that said 'Resolved' needs no update to say it again."""
    user, incident = _bank(db_session, monkeypatch, {**OUTAGE, RESOLVED: hour(1).isoformat()})
    draft = _send(db_session, incident, FIRST, user, hour(3))
    assert uk_form.STILL_OPEN not in draft.content.splitlines()
    assert UPDATE not in _owed(incident)


def test_a_draft_that_says_something_else_than_the_form_is_pointed_out(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    run = incident_service.latest_confirmed_run(incident)
    draft = _draft(db_session, incident, FIRST, user)
    assert FORM.status(incident, run, _config(db_session)).outdated is None
    FORM.save(db_session, incident, AT_FIRST, actor=user)
    db_session.refresh(incident)
    assert FORM.status(incident, run, _config(db_session)).outdated == draft


def test_the_next_step_counts_what_is_missing(db_session, monkeypatch):
    user, incident = _bank(db_session, monkeypatch)
    FORM.save(db_session, incident, {**AT_FIRST, "severity": None}, actor=user)
    db_session.refresh(incident)
    step = next_step_service.for_incident(incident, hour(3), {}, _config(db_session))
    assert ("On the FCA/PRA form: 1 answer", "uk-form") in [(gap.text, gap.section) for gap in step.missing]


# --- the page, the API and Settings -------------------------------------------------------------


@pytest.fixture()
def reportable(app_client):
    """An outage at a UK bank, confirmed as reportable. Its id."""
    _start(app_client, **SETTINGS)
    incident_id = _alert(app_client)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    return incident_id


def _sign_in(client, role):
    client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})


def test_the_api_reads_and_answers_the_form(app_client, reportable):
    url, headers = f"/api/incidents/{reportable}/uk-form", bearer(app_client, "analyst")
    body = app_client.get(url, headers=headers).json()
    assert body["report"] == FIRST and "severity" in body["missing"]
    fields = {f["key"]: f for f in body["fields"]}
    assert fields["frn"]["source"] == "Settings" and fields["severity"]["choices"] == [
        "Low",
        "Medium",
        "High",
    ]
    assert "service1.name" in fields and "service2.name" not in fields

    body = app_client.patch(url, headers=headers, json={"answers": {"severity": "High"}}).json()
    assert "severity" not in body["missing"]
    refused = app_client.patch(url, headers=headers, json={"answers": {"severity": "x", "frn": "1"}})
    assert refused.status_code == 422 and "Firm/FMI severity rating" in refused.json()["detail"]
    # The other law's form is not this incident's.
    other = app_client.get(f"/api/incidents/{reportable}/dora-form", headers=headers)
    assert other.status_code == 409


def test_an_incident_that_is_not_reported_has_no_form(app_client):
    _start(app_client, **SETTINGS)
    incident_id = _alert(app_client)
    url = f"/incidents/{incident_id}/uk-form"
    response = app_client.get(f"/api{url}", headers=bearer(app_client, "analyst"))
    assert response.status_code == 409 and "confirmed as reportable" in response.json()["detail"]
    response = app_client.get(url, follow_redirects=False)
    assert response.status_code == 303 and "confirmed%20as%20reportable" in response.headers["location"]
    assert "uk-form" not in _page(app_client, incident_id)


@pytest.mark.parametrize("role", ["analyst", "compliance", "admin"])
def test_the_page_asks_what_is_missing_and_saves_it(app_client, reportable, role):
    _sign_in(app_client, role)
    page = _page(app_client, reportable)
    assert f'href="/incidents/{reportable}/uk-form"' in page and "dora-form" not in page
    url = f"/incidents/{reportable}/uk-form"
    page = app_client.get(url).text
    assert "missing for the first report" in page and "SUP 15 Annex 15" in page
    assert 'name="severity"' in page and 'name="service1.name"' in page
    data = {
        "severity": "High",
        "related": "no",
        "occurred": "2026-10-05T09:30",
        "time_zone": "Europe/London",
        "service1.disruption": uk_form.DISRUPTIONS[:2],
        "service1.tolerance": "40",
        "service1.name": "</textarea><script>alert(1)</script>",
    }
    saved = app_client.post(url, data=data, follow_redirects=False)
    assert saved.status_code == 303 and "still%20missing" in saved.headers["location"], saved.text
    page = app_client.get(url).text
    assert '<option value="High" selected>' in page and 'data-utc="2026-10-05T08:30"' in page
    assert 'value="40"' in page and "<script>alert" not in page and 'name="service2.name"' in page
    again = app_client.post(url, data=data, follow_redirects=False)
    assert "No%20changes" in again.headers["location"]


def test_the_page_keeps_what_was_typed_when_something_is_wrong(app_client, reportable):
    _sign_in(app_client, "analyst")
    url = f"/incidents/{reportable}/uk-form"
    data = {
        "severity": "High",
        "service1.tolerance": "400",
        "occurred": "2026-13-45T07:30",
        "time_zone": "UTC",
    }
    page = app_client.post(url, data=data)
    assert page.status_code == 422 and "Nothing was saved. Fix the 2 fields" in page.text
    assert "Business service 1, What proportion" in page.text and 'value="400"' in page.text
    assert '<option value="High" selected>' in page.text


def test_the_page_says_what_the_regulators_form_does_itself(app_client, reportable):
    page = " ".join(app_client.get(f"/incidents/{reportable}/uk-form").text.split())
    assert "Duration of the incident: filled in by the regulators&#39; online form." in page
    assert "Any supplementary documents: attached in the regulators&#39; online form" in page
    # Corvin counts only what it fills in itself: nothing in the last part.
    assert "Filled in by Corvin" not in page.split("Incident closure")[1]
    assert 'name="duration"' not in page and 'name="documents"' not in page
    assert "Answer early" in page


@pytest.mark.parametrize("firm, detailed", [("uk_payment_firm", True), ("uk_fca_firm", False)])
def test_each_kind_of_firm_gets_its_own_page(app_client, firm, detailed):
    _start(app_client, **{**SETTINGS, "entity_type": firm})
    incident_id = _alert(app_client)
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))
    page = app_client.get(f"/incidents/{incident_id}/uk-form").text
    assert ('name="service1.name"' in page) is detailed
    assert ("Is this a notification under the Payment Services" in page) is detailed
    # The short form is sent once: there is nothing to answer early.
    assert ("Answer early" in page) is detailed


def test_someone_elses_change_is_not_lost(app_client, reportable):
    url = f"/incidents/{reportable}/uk-form"
    app_client.patch(f"/api{url}", headers=bearer(app_client, "admin"), json={"answers": {"severity": "Low"}})
    stale = app_client.post(url, data={"severity": "High", "seen": "0" * 16}, follow_redirects=False)
    assert "someone%20else" in stale.headers["location"] and stale.headers["location"].endswith("#uk-form")


def test_settings_hold_what_never_changes(app_client):
    headers = bearer(app_client, "admin")
    good = {**SETTINGS, "entity_type": "uk_bank", "member_state": "GB", "uk_parent_frn": "1234567"}
    saved = app_client.patch("/api/config", headers=headers, json=good)
    assert saved.status_code == 200, saved.text
    body = app_client.get("/api/config", headers=headers).json()
    assert {key: body[key] for key in good} == good
    for field, value in (
        ("uk_frn", "12345"),
        ("uk_frn", "12345x"),
        ("uk_parent_frn", "12345678"),
        ("uk_regulator_contact", "x" * 201),
    ):
        refused = app_client.patch("/api/config", headers=headers, json={field: value})
        assert refused.status_code == 422 and field in refused.text, (field, value)
    _sign_in(app_client, "admin")
    page = app_client.get("/settings").text
    for field in ("uk_frn", "uk_parent_frn", "uk_contact_role", "uk_regulator_contact"):
        assert f'name="{field}"' in page
    assert 'value="123456"' in page and "The FCA and the PRA" in page
    form = {
        **good,
        "uk_frn": "654321",
        "regimes": ["uk_incident", "gdpr"],
        "default_timezone": "Europe/London",
    }
    resp = app_client.post("/settings", data=form, follow_redirects=False)
    assert resp.status_code == 303, resp.text
    assert app_client.get("/api/config", headers=headers).json()["uk_frn"] == "654321"


@pytest.mark.parametrize("optional", [True, False])
def test_the_regulator_may_leave_out_a_reference(app_client, optional):
    """A report recorded without the regulator's reference counts as verified
    only where the firm says that the FCA and the PRA do not always give one."""
    _start(app_client, **{**SETTINGS, "uk_incident_reference_optional": optional})
    incident_id = _alert(app_client)
    headers = bearer(app_client, "compliance")
    classify_and_confirm(app_client, incident_id, headers)
    app_client.patch(f"/api/incidents/{incident_id}/uk-form", headers=headers, json={"answers": AT_FIRST})
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        headers=headers,
        json={"framework": "uk_incident", "stage": FIRST},
    ).json()
    sent = send_draft(app_client, incident_id, draft["id"], headers)
    assert sent.status_code == 200 and sent.json()["submission_verified"] is optional, sent.text


# --- the printable forms -----------------------------------------------------------------------


def _pack(firm="uk_bank", **config) -> str:
    from app.laws import laws_of

    values = {**SETTINGS, "entity_type": firm, "member_state": "GB", "regimes": laws_of(firm)}
    config = CustomerConfig(**values, default_timezone="Europe/London", nis2_override_reason="", **config)
    return fallback_service.pack_text(config, now=DETECTED)


def _forms(text: str) -> dict[str, str]:
    _, *forms = text.split("\n===\n")
    return {form.lstrip().splitlines()[0].removeprefix("# "): form for form in forms}


def test_a_bank_can_print_its_three_reports():
    forms = _forms(_pack(uk_regulator_contact="supervisor@fca.example"))
    titles = [title for title in forms if title.startswith("Operational Incident")]
    assert titles == [f"Operational Incident Report: {r}" for r in ("First report", "Update", "Final report")]
    first, update, final = (forms[title] for title in titles)
    assert "supervisor@fca.example" in first and "the FCA and the PRA" in first
    assert "- **Firm Reference Number (FRN):** 123456" in first and "24 hours after the decision" in first
    assert "4 hours from first detecting" not in first
    assert "Choose from: Low; Medium; High." in first
    assert "- **Level of geographic spread:** ___" in update and "- Due: as soon as practicable" in update
    assert "- **Describe the lesson identified:**" in final and "30 working days" in final
    for form in (first, update, final):
        assert "PLACEHOLDER" not in form and "None" not in form.split("## ")[0]


def test_the_cover_of_a_uk_firm_speaks_of_its_own_law():
    cover = _pack().split("\n===\n")[0]
    assert "FCA/PRA" in cover and "the FCA and the PRA" in cover and "phone the authority" in cover
    assert "DORA" not in cover and "2025/30" not in cover


def test_a_payment_firm_is_told_of_its_4_hours():
    [first, *_] = [f for t, f in _forms(_pack("uk_payment_firm")).items() if t.startswith("Operational")]
    assert "4 hours from first detecting" in first and "24 hours after the decision" in first


def test_a_firm_that_reports_in_short_prints_one_form():
    forms = {t: f for t, f in _forms(_pack("uk_fca_firm")).items() if t.startswith("Operational")}
    assert list(forms) == ["Operational Incident Report: First report"]
    [form] = forms.values()
    assert "Level of geographic spread" not in form
    assert "- **Cause type (only if you know it):** ___" in form and "- Due: ___" in form


def test_the_forms_can_be_printed_from_settings(app_client):
    _start(app_client, **SETTINGS)
    for kind, start in (("pdf", b"%PDF"), ("docx", b"PK")):
        made = app_client.get(f"/fallback-forms?fmt={kind}")
        assert made.status_code == 200 and made.content.startswith(start)


def test_the_short_and_the_detailed_form_survive_a_change_of_settings(db_session, monkeypatch):
    """An incident keeps the kind of report it was decided under."""
    user, incident = _bank(db_session, monkeypatch)
    _config(db_session).entity_type = "uk_fca_firm"
    db_session.commit()
    assert "- **Authority receiving the report:** FCA" in _report(db_session, incident)
    assert db_session.query(Draft).count() == 0
