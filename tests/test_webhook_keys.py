"""A key instead of a signature, for Elastic and Microsoft Sentinel."""

from __future__ import annotations

import base64
import json
import re
import uuid
from pathlib import Path

import pytest
from conftest import ELASTIC_KEY, ROTATED_ELASTIC_KEY, SENTINEL_KEY, WEBHOOK_SECRET, bearer, sign

from app.config import Settings

URL = "/webhook/incidents"
GUIDE = (Path(__file__).resolve().parent.parent / "docs" / "connect-a-siem.md").read_text(encoding="utf-8")


def _basic(name: str, key: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{name}:{key}".encode()).decode()}


def _alert(**changes) -> dict:
    return {"schema_version": 1, "title": "Ransomware on a file server", "source_reference": "r-1", **changes}


def _post(client, payload: dict | str, *, name="elastic", key=ELASTIC_KEY, headers=None):
    body = payload if isinstance(payload, str) else json.dumps(payload)
    return client.post(
        URL,
        content=body,
        headers={"Content-Type": "application/json", **_basic(name, key), **(headers or {})},
    )


def _deliveries(client, **params) -> list[dict]:
    resp = client.get("/api/webhook-deliveries", params=params, headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()["deliveries"]


# --- who may call ----------------------------------------------------------------------


def test_a_call_with_the_sources_key_opens_an_incident_and_is_logged_as_not_signed(app_client):
    resp = _post(app_client, _alert())
    assert resp.status_code == 201, resp.text
    assert resp.json()["source_system"] == "elastic"
    [delivery] = _deliveries(app_client)
    assert delivery["outcome"] == "accepted" and delivery["source"] == "elastic"
    assert delivery["message_id"] is None and delivery["signed"] is False


def test_the_audit_page_shows_which_calls_were_not_signed(app_client):
    _post(app_client, _alert())
    app_client.post("/login", data={"username": "compliance@example.com", "password": "password123"})
    assert "not signed" in app_client.get("/audit").text


def test_a_signed_call_is_logged_as_signed_and_a_refused_one_as_neither(app_client):
    body = json.dumps(_alert())
    for secret in (WEBHOOK_SECRET, "whsec_" + "QUJD" * 8):
        app_client.post(URL, content=body, headers=sign(body.encode(), secret))
    assert [d["signed"] for d in _deliveries(app_client)] == [None, True]


def test_both_keys_work_while_one_is_being_replaced(app_client):
    for number, key in enumerate((ELASTIC_KEY, ROTATED_ELASTIC_KEY)):
        assert _post(app_client, _alert(source_reference=f"r-{number}"), key=key).status_code == 201


@pytest.mark.parametrize(
    ("name", "key"),
    [
        ("elastic", ELASTIC_KEY[:-1]),
        ("elastic", ELASTIC_KEY.swapcase()),
        ("elastic", ""),
        ("elastic", "whkey_" + "ä" * 40),
        ("nobody", ELASTIC_KEY),  # the key alone isn't enough: a wrong name is a wrong setup
        ("phishing-scanner", ELASTIC_KEY),
        ("phishing-scanner", WEBHOOK_SECRET),  # a signing secret never travels, so it is no key
        ("phishing-scanner", ""),
    ],
)
def test_a_wrong_key_or_name_is_refused_and_logged_without_either(app_client, name, key):
    resp = _post(app_client, _alert(), name=name, key=key)
    assert resp.status_code == 401
    assert resp.headers["www-authenticate"].startswith("Basic ")
    [delivery] = _deliveries(app_client)
    assert delivery["outcome"] == "unauthorized" and delivery["source"] is None
    assert delivery["quarantined_body"] is None
    for text in (resp.text, delivery["detail"]):
        assert (not key or key not in text) and name not in text


@pytest.mark.parametrize(
    "header",
    ["Basic", "Basic ***", "Basic " + base64.b64encode(b"elastic").decode(), "Basic w6Q6w6Q", "Bearer"],
)
def test_a_malformed_authorization_header_is_refused(app_client, header):
    resp = app_client.post(URL, json=_alert(), headers={"Authorization": header})
    assert resp.status_code == 401, resp.text


def test_a_call_with_neither_says_what_is_possible(app_client):
    detail = app_client.post(URL, json=_alert()).json()["detail"]
    assert "webhook-signature" in detail and "key" in detail


def test_a_bad_signature_is_not_rescued_by_a_good_key(app_client):
    body = json.dumps(_alert())
    wrong = sign(body.encode(), "whsec_" + "QUJD" * 8)
    assert _post(app_client, body, headers=wrong).status_code == 401


def test_the_source_is_the_keys_owner_whatever_the_payload_says(app_client):
    resp = _post(app_client, _alert(source_system="siem"))
    assert resp.status_code == 422 and "'elastic'" in resp.json()["detail"]
    assert _post(app_client, _alert(source_system="elastic")).status_code == 201


# --- what the alert's reference has to do ------------------------------------------------


def test_the_same_alert_again_is_the_same_incident(app_client):
    first, again = _post(app_client, _alert()), _post(app_client, _alert())
    assert first.status_code == 201 and again.status_code == 200
    assert again.json()["id"] == first.json()["id"] and again.json()["repeat_delivery"] is True
    assert [d["outcome"] for d in _deliveries(app_client)] == ["accepted", "accepted"]


def test_an_alert_without_a_reference_is_refused_and_kept_for_a_person(app_client):
    resp = _post(app_client, {"schema_version": 1, "title": "No reference"})
    assert resp.status_code == 422 and "source_reference" in resp.json()["detail"]
    [delivery] = _deliveries(app_client, outcome="invalid")
    assert "No reference" in delivery["quarantined_body"]


def test_a_connection_test_needs_no_reference_and_opens_nothing(app_client):
    resp = _post(app_client, {"schema_version": 1, "title": "Connection test", "test": True})
    assert resp.status_code == 200 and resp.json()["source"] == "elastic"
    assert app_client.get("/api/incidents", headers=bearer(app_client, "analyst")).json() == []


def test_the_sources_limit_counts_calls_with_a_key(app_client, monkeypatch):
    from app.api import webhook_auth

    monkeypatch.setattr(webhook_auth, "_limit_for", lambda source: 2)
    answers = [_post(app_client, _alert(source_reference=f"r-{n}")).status_code for n in range(3)]
    assert answers == [201, 201, 429]


# --- the settings ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "message"),
    [
        ({}, "secrets or api_keys"),
        ({"secrets": [WEBHOOK_SECRET], "api_keys": [ELASTIC_KEY]}, "secrets or api_keys"),
        ({"api_keys": ["hunter2"]}, "whkey_"),
        ({"api_keys": ["whkey_short"]}, "whkey_"),
        ({"api_keys": ["whkey_" + "a" * 31 + "!"]}, "whkey_"),
        ({"api_keys": [WEBHOOK_SECRET]}, "whkey_"),
        ({"secrets": [ELASTIC_KEY]}, "whsec_"),
        ({"api_keys": [ELASTIC_KEY] * 3}, "at most 2"),
    ],
)
def test_a_misconfigured_key_stops_startup_without_showing_it(source, message):
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match=message) as refused:
        Settings(webhook_sources={"elastic": source})
    for secret in [*source.get("secrets", []), *source.get("api_keys", [])]:
        assert secret not in str(refused.value)


def test_two_sources_may_not_share_a_key():
    from pydantic import ValidationError

    shared = {"api_keys": [ELASTIC_KEY]}
    with pytest.raises(ValidationError, match="'elastic' and 'sentinel' have the same"):
        Settings(webhook_sources={"elastic": shared, "sentinel": shared})


# --- the guide's examples ------------------------------------------------------------------


def _example(heading: str) -> dict:
    section = GUIDE.split(f"### {heading}\n", 1)[1].split("\n### ", 1)[0].split("\n## ", 1)[0]
    [block] = [b for b in re.findall(r"```json\n(.*?)```", section, re.S) if "source_reference" in b]
    return json.loads(block)


def test_the_guides_elastic_body_is_accepted_as_elastic_fills_it_in(app_client):
    values = {
        "rule.name": 'Files encrypted on "FS-02"',
        "rule.url": "https://kibana.example.com/app/security/rules/id/1",
        "alert.uuid": str(uuid.uuid4()),
    }
    body = json.dumps(_example("Elastic"))
    used = set(re.findall(r"\{\{([^{}]+)\}\}", body))
    assert used and used <= set(values), used
    for name, value in values.items():
        body = body.replace("{{" + name + "}}", json.dumps(value)[1:-1])  # as Elastic escapes it
    resp = _post(app_client, body)
    assert resp.status_code == 201, resp.text
    assert resp.json()["title"] == values["rule.name"]
    assert resp.json()["source_reference"] == values["alert.uuid"]
    assert resp.json()["unknown_facts"] == []


def test_the_guides_sentinel_action_is_accepted_as_the_playbook_fills_it_in(app_client):
    incident = {
        "properties": {
            "title": 'Mass download by "svc-backup" ' + "x" * 400,
            "incidentNumber": 4711,
            "createdTimeUtc": "2026-03-10T08:00:00.1234567Z",
            "incidentUrl": "https://portal.azure.com/#asset/Microsoft_Azure_Security_Insights/Incident",
        },
    }
    inputs = _example("Microsoft Sentinel")["inputs"]
    assert inputs["method"] == "POST" and inputs["uri"].endswith(URL)
    assert inputs["authentication"]["type"] == "Basic" and inputs["authentication"]["username"] == "sentinel"

    def field(path: str):
        value = {"object": incident}
        for part in re.findall(r"\?\['(\w+)'\]", path):
            value = value[part]
        return value

    def evaluated(text):
        if not isinstance(text, str):
            return text
        if cut := re.fullmatch(r"@take\(triggerBody\(\)(.+), (\d+)\)", text):
            return field(cut[1])[: int(cut[2])]
        if whole := re.fullmatch(r"@triggerBody\(\)(\S+)", text):
            return field(whole[1])
        return re.sub(r"@\{triggerBody\(\)([^{}]+)\}", lambda found: str(field(found[1])), text)

    body = {name: evaluated(value) for name, value in inputs["body"].items()}
    assert "@" not in json.dumps(body)
    resp = _post(app_client, body, name="sentinel", key=SENTINEL_KEY)
    assert resp.status_code == 201, resp.text
    assert resp.json()["source_reference"] == "4711"
    assert incident["properties"]["incidentUrl"] in resp.json()["description"]
    assert resp.json()["claimed_detected_at"].startswith("2026-03-10T08:00:00")
    assert resp.json()["unknown_facts"] == []
