"""C7: the NIS2 clock follows the law of the entity's country.

Finland's Cybersecurity Act 124/2025, section 11(2), in force 8 April 2025:
"Ensi-ilmoitus on tehtävä 24 tunnin kuluessa merkittävän poikkeaman
havaitsemisesta ja jatkoilmoitus 72 tunnin kuluessa merkittävän poikkeaman
havaitsemisesta." Both run from detection. Section 13: the final report
(loppuraportti) within a month of submitting the follow-up notification.
Elsewhere the Directive text applies, from awareness (Article 23(4)). With
no country set, the clock runs from the earlier of the two and says so.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from conftest import DEMO_WEBHOOK_PAYLOAD, DORA_V2_NOT_MET, PASSWORD, USERS

from app.clocks import compute_nis2_clock
from app.clocks.nis2 import DIRECTIVE, FINLAND, JURISDICTIONS

DETECTED = datetime(2026, 2, 3, 8, 0, tzinfo=UTC)
AWARE = DETECTED + timedelta(hours=10)


def _due(clock) -> dict[str, datetime]:
    return {d.label: d.due_at for d in clock.deadlines}


def test_finland_runs_both_clocks_from_detection():
    clock = compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="FI")

    due = _due(clock)
    assert due["Early warning"] == DETECTED + timedelta(hours=24)
    assert due["Incident notification"] == DETECTED + timedelta(hours=72)
    assert (clock.anchor_event, clock.anchor_at) == ("detection", DETECTED)
    assert "124/2025" in clock.method and clock.notice is None
    early, notification, final = clock.deadlines
    assert "ensi-ilmoitus" in early.basis and "section 11(2)" in early.basis
    assert "jatkoilmoitus" in notification.basis
    assert "loppuraportti" in final.basis and "section 13" in final.basis


def test_the_directive_runs_from_awareness_and_says_national_law_is_not_encoded():
    clock = compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="DE")

    due = _due(clock)
    assert due["Early warning"] == AWARE + timedelta(hours=24)
    assert due["Incident notification"] == AWARE + timedelta(hours=72)
    assert (clock.anchor_event, clock.anchor_at) == ("awareness", AWARE)
    assert "Article 23(4)" in clock.method
    assert "DE" in clock.notice and "not encoded" in clock.notice


def test_the_same_incident_differs_between_finland_and_the_directive():
    finland = _due(compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="FI"))
    directive = _due(compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="SE"))
    assert directive["Early warning"] - finland["Early warning"] == timedelta(hours=10)


def test_an_unknown_country_uses_the_earlier_anchor_and_says_so():
    for member_state in ("", None):
        clock = compute_nis2_clock(AWARE, detected_at=DETECTED, member_state=member_state)
        assert _due(clock)["Early warning"] == DETECTED + timedelta(hours=24)
        assert clock.anchor_event == "earliest"
        assert "country is not set" in clock.notice

    # Awareness recorded before detection (a data error) still gives the earlier time.
    clock = compute_nis2_clock(DETECTED, detected_at=AWARE, member_state="")
    assert clock.anchor_at == DETECTED


def test_finland_without_a_detection_time_falls_back_to_awareness_and_says_so():
    clock = compute_nis2_clock(AWARE, detected_at=None, member_state="FI")
    assert clock.anchor_at == AWARE and clock.anchor_event == "awareness"
    assert "detection time is not recorded" in clock.notice


def test_finland_before_the_act_took_effect_follows_the_directive():
    detected = datetime(2025, 3, 1, 8, 0, tzinfo=UTC)
    clock = compute_nis2_clock(detected + timedelta(hours=5), detected_at=detected, member_state="FI")
    assert clock.anchor_event == "awareness"
    assert "8 April 2025" in clock.notice


def test_the_final_report_still_runs_from_the_notification_actually_submitted():
    sent = DETECTED + timedelta(hours=50)
    clock = compute_nis2_clock(AWARE, sent, detected_at=DETECTED, member_state="FI")
    final = clock.deadlines[-1]
    assert (
        final.due_at == datetime(2026, 3, 5, 10, 0, tzinfo=UTC) and not final.provisional
    )  # Feb 5 10:00 + 1 month


def test_every_rule_carries_its_source_and_effective_date():
    for rule in (FINLAND, DIRECTIVE):
        assert rule.legal_source and rule.applies_from and rule.authority
        assert len(rule.report_names) == 3
    assert JURISDICTIONS == {"FI": (FINLAND,)}
    assert compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="fi").jurisdiction == "FI"
    assert compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="DE").jurisdiction == "directive"


# --- through the app ----------------------------------------------------------


NIS2_FACTS = {
    **DEMO_WEBHOOK_PAYLOAD["facts"],
    **DORA_V2_NOT_MET,
    "critical_services_affected": False,
    "affected_clients_pct": 0,
    "personal_data_involved": False,
    "severe_operational_disruption": True,
}


def _nis2_incident(client, member_state):
    from conftest import bearer, classify_and_confirm, post_webhook

    admin = bearer(client, "admin")
    resp = client.put(
        "/api/config",
        json={
            "entity_name": "Demo",
            "member_state": member_state,
            "entity_type": "nis2_entity",
            "regimes": ["nis2"],
            "default_timezone": "Europe/Helsinki",
        },
        headers=admin,
    )
    assert resp.status_code == 200, resp.text
    payload = {
        **DEMO_WEBHOOK_PAYLOAD,
        "facts": NIS2_FACTS,
        "detected_at": "2026-03-10T02:00:00Z",
        "awareness_at": "2026-03-10T08:15:00Z",
        "source_reference": f"C7-{member_state or 'none'}",
    }
    incident_id = post_webhook(client, payload)["id"]
    classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def test_the_incident_page_names_the_rule_and_warns_when_the_country_is_unknown(app_client):
    finnish = _nis2_incident(app_client, "FI")
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    page = app_client.get(f"/incidents/{finnish}").text
    assert "Runs from detection" in page and "Cybersecurity Act 124/2025" in page

    unknown = _nis2_incident(app_client, "")
    page = app_client.get(f"/incidents/{unknown}").text
    assert "Runs from the earlier of detection and awareness" in page
    assert "country is not set" in page


def test_the_api_reports_the_anchor(app_client):
    from conftest import bearer

    incident_id = _nis2_incident(app_client, "FI")
    body = app_client.get(f"/api/incidents/{incident_id}", headers=bearer(app_client, "compliance")).json()
    nis2 = body["clocks"]["frameworks"]["nis2"]
    assert nis2["anchor_event"] == "detection"
    assert nis2["anchor_at"].startswith("2026-03-10T02:00")
    assert nis2["notice"] is None
