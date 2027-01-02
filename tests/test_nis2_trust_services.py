"""A trust service provider sends its NIS2 incident notification within 24
hours instead of 72 when its trust services are affected (Article 23(4), last
subparagraph; in Finland the Cybersecurity Act 124/2025, section 11(5), from
detection).

Settings say once whether the organisation is one; each incident asks whether
those services are affected. While nobody has answered, the earlier limit
stands. It is a normal deadline, not a provisional one.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from conftest import (
    DEMO_WEBHOOK_PAYLOAD,
    PASSWORD,
    USERS,
    approve_checks,
    bearer,
    classify_and_confirm,
    post_webhook,
)
from test_fallback_forms import pack
from test_nis2_jurisdiction import NIS2_FACTS

from app.clocks import compute_nis2_clock

AFFECTED = "nis2_trust_services_affected"
REASON = "The signing service ran on another network and kept working."
DETECTED = datetime(2026, 3, 10, 2, 0, tzinfo=UTC)
AWARE = datetime(2026, 3, 10, 8, 15, tzinfo=UTC)


# --- the deadline ---------------------------------------------------------------


@pytest.mark.parametrize("affected, hours", [(None, 24), (True, 24), (False, 72)])
@pytest.mark.parametrize("country, start, source", [("DE", AWARE, "23(4)"), ("FI", DETECTED, "11(")])
def test_the_notification_is_due_within_24_hours(country, start, source, affected, hours):
    clock = compute_nis2_clock(
        AWARE, detected_at=DETECTED, member_state=country, trust_services_affected=affected
    )
    early, notification, final = clock.deadlines
    assert early.due_at == start + timedelta(hours=24)
    assert notification.due_at == start + timedelta(hours=hours) and not notification.provisional
    assert f"{hours} hours from" in notification.basis and source in notification.basis
    # Only an open question says what the other answer would change.
    assert ("72 hours if your trust services are not affected" in notification.basis) is (affected is None)
    assert final.starts_at == notification.due_at


def test_the_law_is_named_for_the_24_hours():
    def basis(country):
        clock = compute_nis2_clock(
            AWARE, detected_at=DETECTED, member_state=country, trust_services_affected=True
        )
        return clock.deadlines[1].basis

    assert "Article 23(4), last subparagraph" in basis("DE")
    assert "jatkoilmoitus" in basis("FI") and "section 11(5)" in basis("FI")


def test_nothing_changes_for_anyone_else():
    clock = compute_nis2_clock(AWARE, detected_at=DETECTED, member_state="DE")
    assert clock.deadlines[1].due_at == AWARE + timedelta(hours=72)


# --- the setting and the question ---------------------------------------------------


def _settings(client, **changes):
    resp = client.patch("/api/config", json=changes, headers=bearer(client, "admin"))
    assert resp.status_code in (200, 202), resp.text
    return resp.json()


def _provider(client, *, trust=True):
    _settings(
        client,
        entity_name="Demo",
        member_state="DE",
        entity_type="nis2_entity",
        regimes=["nis2"],
        nis2_trust_services=trust,
    )


def _incident(client, *, confirmed=True, **facts) -> str:
    payload = {
        **DEMO_WEBHOOK_PAYLOAD,
        "facts": {**NIS2_FACTS, **facts},
        "detected_at": DETECTED.isoformat(),
        "awareness_at": AWARE.isoformat(),
        "source_reference": f"TRUST-{confirmed}-{facts}",
    }
    incident_id = post_webhook(client, payload)["id"]
    if confirmed:
        classify_and_confirm(client, incident_id, bearer(client, "compliance"))
    return incident_id


def _get(client, incident_id) -> dict:
    return client.get(f"/api/incidents/{incident_id}", headers=bearer(client, "compliance")).json()


def _hours(client, incident_id) -> int:
    """From awareness to the incident notification's deadline."""
    due = {
        d["label"]: datetime.fromisoformat(d["due_at"])
        for d in _get(client, incident_id)["clocks"]["frameworks"]["nis2"]["deadlines"]
    }
    return int((due["Incident notification"] - AWARE) / timedelta(hours=1))


def _page(client, path) -> str:
    client.post("/login", data={"username": USERS["admin"][0], "password": PASSWORD})
    resp = client.get(path)
    assert resp.status_code == 200
    return " ".join(resp.text.split())


@pytest.mark.parametrize("facts, hours", [({}, 24), ({AFFECTED: True}, 24), ({AFFECTED: False}, 72)])
def test_a_provider_has_24_hours_unless_its_trust_services_are_not_affected(app_client, facts, hours):
    _provider(app_client)
    assert _hours(app_client, _incident(app_client, **facts)) == hours


def test_the_answer_means_nothing_without_the_setting(app_client):
    _provider(app_client, trust=False)
    incident_id = _incident(app_client, **{AFFECTED: True})
    assert _hours(app_client, incident_id) == 72
    assert f'name="{AFFECTED}"' not in _page(app_client, "/incidents/new")


def test_only_a_provider_is_asked(app_client):
    _provider(app_client)
    page = _page(app_client, "/incidents/new")
    assert f'name="{AFFECTED}"' in page
    assert "while this is unknown, the incident notification is due within 24 hours" in page
    assert AFFECTED not in str(
        _get(app_client, _incident(app_client, confirmed=False))["latest_classification"] or ""
    )


def test_before_the_decision_the_24_hours_are_shown_too(app_client):
    _provider(app_client)
    found = {
        d["label"]: datetime.fromisoformat(d["due_at"])
        for d in _get(app_client, _incident(app_client, confirmed=False))["provisional"]["deadlines"]
    }
    assert found["Incident notification"] == AWARE + timedelta(hours=24)
    answered = _get(app_client, _incident(app_client, confirmed=False, **{AFFECTED: False}))
    assert AWARE + timedelta(hours=72) in [
        datetime.fromisoformat(d["due_at"]) for d in answered["provisional"]["deadlines"]
    ]


def test_answering_no_waits_for_a_second_person(app_client):
    """It moves the deadline later. Yes, and back to the earlier one, count at once."""
    _provider(app_client)
    incident_id = _incident(app_client)
    headers, url = bearer(app_client, "compliance"), f"/api/incidents/{incident_id}/facts"
    facts = {**_get(app_client, incident_id)["facts"], AFFECTED: False}
    assert app_client.patch(url, json={"facts": facts}, headers=headers).status_code == 422
    resp = app_client.patch(url, json={"facts": facts, "reason": REASON}, headers=headers)
    assert resp.status_code == 202 and AFFECTED not in resp.json()["facts"]
    assert _hours(app_client, incident_id) == 24
    page = _page(app_client, f"/incidents/{incident_id}")
    assert "answer on trust services" in page and "not affected" in page

    approve_checks(app_client, incident_id)
    assert _hours(app_client, incident_id) == 72
    facts[AFFECTED] = True
    assert app_client.patch(url, json={"facts": facts}, headers=headers).status_code == 200
    assert _hours(app_client, incident_id) == 24


def test_the_setting_of_an_incident_can_be_corrected(app_client):
    """Off moves the deadline later, so it waits; on applies at once."""
    _provider(app_client, trust=False)
    incident_id = _incident(app_client)
    headers, url = bearer(app_client, "compliance"), f"/api/incidents/{incident_id}/profile"
    resp = app_client.post(url, json={"nis2_trust_services": True, "reason": REASON}, headers=headers)
    assert resp.status_code == 200 and _hours(app_client, incident_id) == 24
    resp = app_client.post(url, json={"nis2_trust_services": False, "reason": REASON}, headers=headers)
    assert resp.status_code == 202 and _hours(app_client, incident_id) == 24
    assert "provides trust services" in _page(app_client, f"/incidents/{incident_id}")


def test_unticking_it_in_settings_waits_for_a_second_admin(app_client):
    _provider(app_client)
    url, headers = "/api/config", bearer(app_client, "admin")
    off = {"nis2_trust_services": False}
    assert app_client.patch(url, json=off, headers=headers).status_code == 422
    resp = app_client.patch(url, json={**off, "reason": REASON}, headers=headers)
    assert resp.status_code == 202, resp.text
    assert app_client.get(url, headers=headers).json()["nis2_trust_services"] is True
    page = _page(app_client, "/settings")
    assert "24-hour limit for trust services would stop" in page


def test_the_settings_page_has_the_box(app_client):
    _provider(app_client)
    page = _page(app_client, "/settings")
    assert 'name="nis2_trust_services" value="true"' in page and "We provide trust services" in page


def test_the_printable_form_says_24_hours():
    said = "72 hours if your trust services are not affected"
    changes = {"entity_type": "nis2_entity", "regimes": ["nis2"]}
    assert said in pack(**changes, nis2_trust_services=True)
    assert said not in pack(**changes)
