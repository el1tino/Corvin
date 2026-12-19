"""Brief item H4: the records behind a decision are committed to the audit chain.

Every insert or change of an incident, a classification run, a draft or an
incident's second-person check is committed to the chain in the same
transaction, as keyed hashes per field. Verification recomputes them from
the database, so a raw SQL edit to any of these records fails it and names
the record and the field. The standalone script does the same from an export.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import CONFIRM_REASON, DEMO_WEBHOOK_PAYLOAD, bearer, post_webhook
from sqlalchemy import text

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_audit_export.py"


def _engine():
    from app.database import get_engine

    return get_engine()


def _sql(statement: str, **params) -> None:
    with _engine().begin() as conn:
        conn.execute(text(statement), params)


def _verify(client) -> dict:
    resp = client.post("/api/audit/verify", headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _confirmed_incident(client) -> tuple[str, str]:
    """A webhook incident with a confirmed classification: (incident id, run id)."""
    incident = post_webhook(client)
    compliance = bearer(client, "compliance")
    run = client.post(f"/api/incidents/{incident['id']}/classify", headers=compliance).json()[
        "latest_classification"
    ]
    resp = client.post(
        f"/api/incidents/{incident['id']}/classify/confirm",
        json={"classification_run_id": run["id"], "reason": CONFIRM_REASON},
        headers=compliance,
    )
    assert resp.status_code == 200, resp.text
    return incident["id"], run["id"]


def test_ordinary_work_keeps_the_trail_verifying(app_client):
    incident_id, _ = _confirmed_incident(app_client)
    analyst = bearer(app_client, "analyst")
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": {"downtime_minutes": 30}, "reason": "Measured again"},
        headers=analyst,
    )
    assert resp.status_code == 200, resp.text
    resp = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=bearer(app_client, "compliance"),
    )
    assert resp.status_code == 201, resp.text
    result = _verify(app_client)
    assert result["ok"], result["detail"]


def test_every_change_is_committed_in_its_own_transaction(app_client):
    incident_id, run_id = _confirmed_incident(app_client)
    events = app_client.get(f"/api/incidents/{incident_id}/audit", headers=bearer(app_client, "compliance"))
    commits = [e for e in events.json()["events"] if e["event_type"] == "records.committed"]
    committed = {(r["type"], r["id"]) for e in commits for r in e["payload"]["records"]}
    assert ("incident", incident_id) in committed and ("classification_run", run_id) in committed
    for event in commits:
        for record in event["payload"]["records"]:
            # Keyed hashes only: no value of the record appears in the trail.
            assert all(len(h) == 64 for h in record["fields"].values())


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("facts", '{"downtime_minutes": 1}'),
        ("raw_payload", '{"title": "rewritten"}'),
        ("detected_at", "2020-01-01 00:00:00+00:00"),
        ("awareness_at", "2020-01-01 00:00:00+00:00"),
        ("title", "Quietly renamed"),
    ],
)
def test_a_raw_sql_edit_to_an_incident_fails_verification_and_names_it(app_client, column, value):
    incident_id, _ = _confirmed_incident(app_client)
    assert _verify(app_client)["ok"]
    _sql(f"UPDATE incidents SET {column} = :value WHERE id = :id", value=value, id=incident_id)
    result = _verify(app_client)
    assert not result["ok"]
    assert f"incident {incident_id}" in result["detail"] and column in result["detail"]


@pytest.mark.parametrize("column", ["results", "facts_snapshot"])
def test_a_raw_sql_edit_to_a_classification_snapshot_fails_verification(app_client, column):
    _, run_id = _confirmed_incident(app_client)
    _sql(f"UPDATE classification_runs SET {column} = :value WHERE id = :id", value="{}", id=run_id)
    result = _verify(app_client)
    assert not result["ok"]
    assert f"classification run {run_id}" in result["detail"] and column in result["detail"]


def test_a_record_inserted_or_deleted_outside_corvin_is_named(app_client):
    incident_id, run_id = _confirmed_incident(app_client)
    _sql(
        "INSERT INTO classification_runs (id, incident_id, ruleset_versions, results, facts_snapshot,"
        " is_confirmed, created_at) SELECT 'forged-run', incident_id, ruleset_versions, results,"
        " facts_snapshot, is_confirmed, created_at FROM classification_runs WHERE id = :id",
        id=run_id,
    )
    result = _verify(app_client)
    assert not result["ok"] and "classification run forged-run" in result["detail"]
    assert "not in the audit trail" in result["detail"]

    _sql("DELETE FROM classification_runs WHERE id = 'forged-run'")
    assert _verify(app_client)["ok"]
    _sql("UPDATE incidents SET status = 'NEW' WHERE id = :id", id=incident_id)
    assert "status" in _verify(app_client)["detail"]


def test_a_value_the_app_cannot_read_fails_verification_instead_of_crashing_it(app_client):
    incident_id, _ = _confirmed_incident(app_client)
    _sql("UPDATE incidents SET status = 'FORGED' WHERE id = :id", id=incident_id)
    result = _verify(app_client)
    assert not result["ok"] and "could not be read" in result["detail"] and "FORGED" in result["detail"]


def test_a_deleted_record_is_named(app_client):
    incident_id, _ = _confirmed_incident(app_client)
    draft = app_client.post(
        f"/api/incidents/{incident_id}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=bearer(app_client, "compliance"),
    ).json()
    _sql("DELETE FROM drafts WHERE id = :id", id=draft["id"])
    result = _verify(app_client)
    assert not result["ok"] and f"draft {draft['id']}" in result["detail"]
    assert "missing" in result["detail"]


def test_the_standalone_script_names_the_edited_record_from_an_export(app_client, tmp_path):
    incident_id, _ = _confirmed_incident(app_client)
    _sql("UPDATE incidents SET facts = '{}' WHERE id = :id", id=incident_id)
    for url in ("/api/audit/export", f"/api/incidents/{incident_id}/audit/export"):
        export = app_client.get(url, headers=bearer(app_client, "compliance")).json()
        path = tmp_path / "export.json"
        path.write_text(json.dumps(export))
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(path)], capture_output=True, text=True, timeout=60
        )
        assert result.returncode == 1, result.stdout + result.stderr
        assert f"incident {incident_id}" in result.stdout and "facts" in result.stdout


def test_the_standalone_script_passes_an_untouched_export(app_client, tmp_path):
    incident_id, _ = _confirmed_incident(app_client)
    for url in ("/api/audit/export", f"/api/incidents/{incident_id}/audit/export"):
        export = app_client.get(url, headers=bearer(app_client, "compliance")).json()
        assert {r["type"] for r in export["records"]} >= {"incident", "classification_run"}
        path = tmp_path / "export.json"
        path.write_text(json.dumps(export))
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(path)], capture_output=True, text=True, timeout=60
        )
        assert result.returncode == 0, result.stdout + result.stderr


def test_a_raw_sql_edit_to_a_second_person_check_fails_verification(app_client):
    incident_id, _ = _confirmed_incident(app_client)
    # Moving the awareness time later on a confirmed incident waits for a second person.
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={
            "facts": DEMO_WEBHOOK_PAYLOAD["facts"],
            "awareness_at": "2026-03-10T20:00:00+00:00",
            "reason": "The team only saw the alert in the evening.",
        },
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 202, resp.text
    checks = resp.json()["approvals"]
    assert _verify(app_client)["ok"]
    _sql("UPDATE approvals SET status = 'approved' WHERE id = :id", id=checks[0]["id"])
    result = _verify(app_client)
    assert not result["ok"] and f"second-person check {checks[0]['id']}: status" in result["detail"]
