"""Brief item H5, part one: no incident content in the permanent audit rows.

From audit format 4 on, an event about an incident carries no content of
its own. Its summary and payload are encrypted (AES-256-GCM) in a separate
store, audit_content, under a key of that incident, and the event carries
only a keyed hash of them (HMAC-SHA-256 under the incident's hash key),
which its chain hash covers. Destroying the incident's keys then leaves the
chain intact while making the content unreadable and the hash useless for
confirming a guess.

Events written before format 4 are never rewritten (brief rule 5): the
first format 4 event after them is a transition record, signed when a
checkpoint key is set, and the verifier requires it.
"""

from __future__ import annotations

import base64
import json
import secrets
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import bearer, owner_engine, post_webhook
from sqlalchemy import select, text, update

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_audit_export.py"
PERSONAL = "Mailbox of Jane Example compromised"


def _engine():
    return owner_engine()


def _rows(statement: str, **params):
    with _engine().connect() as conn:
        return conn.execute(text(statement), params).all()


def _sql(statement: str, **params) -> None:
    with _engine().begin() as conn:
        conn.execute(text(statement), params)


def _verify(client) -> dict:
    resp = client.post("/api/audit/verify", headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()


def _incident(client, title: str = PERSONAL) -> str:
    return post_webhook(client, {"title": title, "description": f"{title}: details"})["id"]


def _run_script(tmp_path: Path, export: dict) -> subprocess.CompletedProcess:
    path = tmp_path / "export.json"
    path.write_text(json.dumps(export))
    return subprocess.run([sys.executable, "-I", str(SCRIPT), str(path)], capture_output=True, text=True)


def _first_content_seq(incident_id: str) -> int:
    return _rows("SELECT MIN(seq) FROM audit_content WHERE incident_id = :i", i=incident_id)[0][0]


# --- content out of the permanent rows ---------------------------------------------------


def test_incident_content_is_not_in_the_stored_audit_rows(app_client):
    incident_id = _incident(app_client)
    # Long enough that no hash in the trail holds the same digits by chance.
    people = 987654321012345
    resp = app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": {"data_subjects_affected_count": people}},
        headers=bearer(app_client, "analyst"),
    )
    assert resp.status_code == 200, resp.text
    stored = " ".join(f"{s} {p}" for s, p in _rows("SELECT summary, payload FROM audit_events"))
    assert "Jane Example" not in stored and str(people) not in stored
    # The content store holds ciphertext only.
    ciphertexts = [base64.b64decode(c) for (c,) in _rows("SELECT ciphertext FROM audit_content")]
    assert ciphertexts and not any(b"Jane" in c for c in ciphertexts)
    # Every incident event but the record commitments carries a keyed hash instead.
    for event_type, mac in _rows(
        "SELECT event_type, content_mac FROM audit_events WHERE incident_id = :i", i=incident_id
    ):
        assert (mac is None) == (event_type == "records.committed"), event_type
    # People still see what happened, on the page and in the export.
    trail = app_client.get(
        f"/api/incidents/{incident_id}/audit/export", headers=bearer(app_client, "compliance")
    )
    assert any("Jane Example" in e["summary"] for e in trail.json()["timeline"])
    assert _verify(app_client)["ok"]


def test_new_events_are_format_4(app_client):
    incident_id = _incident(app_client)
    versions = _rows("SELECT DISTINCT hash_version FROM audit_events WHERE incident_id = :i", i=incident_id)
    assert versions == [(4,)]


def test_the_audit_page_still_finds_events_by_their_text(app_client):
    from conftest import PASSWORD, USERS

    _incident(app_client)
    _incident(app_client, "Lost laptop in Tampere")
    resp = app_client.post(
        "/login", data={"username": USERS["compliance"][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303
    page = app_client.get("/audit", params={"q": "tampere"}).text
    assert "Lost laptop in Tampere" in page and "Jane Example" not in page


@pytest.mark.parametrize(
    ("statement", "said"),
    [
        (
            "UPDATE audit_content SET ciphertext = :forged WHERE seq = :seq",
            "cannot be decrypted",
        ),
        ("DELETE FROM audit_content WHERE seq = :seq", "is missing"),
        ("DELETE FROM incident_keys WHERE incident_id = :incident", "keys are missing"),
    ],
)
def test_changing_the_content_store_fails_verification(app_client, statement, said):
    incident_id = _incident(app_client)
    seq = _first_content_seq(incident_id)
    forged = base64.b64encode(secrets.token_bytes(48)).decode()
    _sql(statement, seq=seq, forged=forged, incident=incident_id)
    result = _verify(app_client)
    assert not result["ok"] and said in result["detail"], result["detail"]


def test_content_encrypted_under_the_right_key_but_not_what_was_committed_fails(app_client):
    from app.audit import content
    from app.database import get_session_factory

    incident_id = _incident(app_client)
    seq = _first_content_seq(incident_id)
    session = get_session_factory()()
    try:
        content_key, _ = content.writing_keys(session, incident_id)
        nonce, ciphertext = content.seal(
            content_key, seq=seq, incident_id=incident_id, summary="forged", payload={}
        )
    finally:
        session.close()
    _sql("UPDATE audit_content SET nonce = :n, ciphertext = :c WHERE seq = :s", n=nonce, c=ciphertext, s=seq)
    result = _verify(app_client)
    assert not result["ok"] and f"content of event #{seq} differs" in result["detail"], result["detail"]


def test_content_moved_to_another_event_fails_verification(app_client):
    incident_id = _incident(app_client)
    app_client.patch(
        f"/api/incidents/{incident_id}/facts",
        json={"facts": {"downtime_minutes": 30}},
        headers=bearer(app_client, "analyst"),
    )
    first, second = (
        s
        for (s,) in _rows(
            "SELECT seq FROM audit_content WHERE incident_id = :i ORDER BY seq LIMIT 2", i=incident_id
        )
    )
    a, b = (
        _rows("SELECT nonce, ciphertext FROM audit_content WHERE seq = :s", s=s)[0] for s in (first, second)
    )
    _sql("UPDATE audit_content SET nonce = :n, ciphertext = :c WHERE seq = :s", n=b[0], c=b[1], s=first)
    _sql("UPDATE audit_content SET nonce = :n, ciphertext = :c WHERE seq = :s", n=a[0], c=a[1], s=second)
    result = _verify(app_client)
    assert not result["ok"] and "content of event" in result["detail"], result["detail"]


# --- exports and the standalone script ---------------------------------------------------


def test_exports_carry_the_content_and_the_script_checks_it(app_client, tmp_path):
    incident_id = _incident(app_client)
    compliance = bearer(app_client, "compliance")
    export = app_client.get(f"/api/incidents/{incident_id}/audit/export", headers=compliance).json()
    assert export["format"] == "corvin-audit-export/7"
    created = next(e for e in export["events"] if e["event_type"] == "incident.created")
    assert created["summary"] == "" and created["payload"] == {} and len(created["content_mac"]) == 64
    assert "Jane Example" in created["content"]["summary"]
    result = _run_script(tmp_path, export)
    assert result.returncode == 0, result.stdout
    assert "content of" in result.stdout

    full = app_client.get("/api/audit/export", headers=compliance).json()
    assert _run_script(tmp_path, full).returncode == 0

    # Someone edits the content in the export file: the script names the event.
    created["content"]["summary"] = "Nothing happened"
    result = _run_script(tmp_path, export)
    assert result.returncode == 1 and f"content of event #{created['seq']}" in result.stdout, result.stdout


# --- the transition from older formats ---------------------------------------------------


def _format_3_events(session, count: int) -> str:
    """Events as format 3 wrote them, before format 4 existed."""
    from app.audit.hashing import GENESIS_HASH, compute_body_hash_v3, compute_link_hash_v3
    from app.models import AuditChainHead, AuditEvent

    prev = GENESIS_HASH
    for seq in range(1, count + 1):
        fields = dict(
            seq=seq,
            event_type="incident.updated",
            created_at=datetime(2026, 11, 2, 9, seq, tzinfo=UTC),
            incident_id=None,
            actor_id=None,
            actor_label="system",
            summary=f"format 3 event {seq}",
            payload={"n": seq},
            salt="00" * 16,
        )
        body = compute_body_hash_v3(**fields)
        digest = compute_link_hash_v3(prev_hash=prev, seq=seq, body_hash=body)
        session.add(
            AuditEvent(
                **fields, prev_hash=prev, hash=digest, body_hash=body, hash_version=3, hash_alg="sha-256"
            )
        )
        prev = digest
    session.execute(update(AuditChainHead).values(seq=count, hash=prev))
    session.commit()
    return prev


def test_the_first_format_4_event_after_older_ones_is_a_transition_record(db_session, tmp_path):
    from app.audit.service import append_event, verify_full_trail
    from app.models import AuditEvent

    last = _format_3_events(db_session, 2)
    append_event(db_session, event_type="config.changed", summary="after the upgrade")
    db_session.commit()
    events = list(db_session.scalars(select(AuditEvent).order_by(AuditEvent.seq)))
    assert [(e.seq, e.hash_version, e.event_type) for e in events] == [
        (1, 3, "incident.updated"),
        (2, 3, "incident.updated"),
        (3, 4, "audit.transition"),
        (4, 4, "config.changed"),
    ]
    transition = events[2].payload
    assert transition["previous_seq"] == 2 and transition["previous_hash"] == last
    assert transition["from_format"] == 3 and transition["to_format"] == 4
    assert "signature" not in transition  # no checkpoint key in this test
    assert verify_full_trail(db_session).ok
    # The standalone script checks the format 3 events and the transition too.
    from app.config import get_settings
    from app.services.audit_log_service import export_full_trail

    result = _run_script(tmp_path, export_full_trail(db_session, get_settings()))
    assert result.returncode == 0, result.stdout
    # Only once.
    append_event(db_session, event_type="config.changed", summary="later")
    db_session.commit()
    assert db_session.scalar(select(AuditEvent.seq).order_by(AuditEvent.seq.desc()).limit(1)) == 5


def test_the_transition_record_is_signed_when_a_checkpoint_key_is_set(db_session, monkeypatch):
    from app.audit.checkpoint import generate_signing_key, load_signing_key, public_key_text
    from app.audit.service import append_event, verify_full_trail
    from app.config import get_settings
    from app.models import AuditEvent

    private = generate_signing_key()
    monkeypatch.setenv("AUDIT_SIGNING_KEY", private)
    get_settings.cache_clear()
    try:
        _format_3_events(db_session, 1)
        append_event(db_session, event_type="config.changed", summary="after the upgrade")
        db_session.commit()
        transition = db_session.scalar(select(AuditEvent).where(AuditEvent.event_type == "audit.transition"))
        assert transition.payload["sig_alg"] == "ed25519"
        assert transition.payload["public_key"] == public_key_text(load_signing_key(private))
        assert verify_full_trail(db_session).ok
    finally:
        get_settings.cache_clear()


def test_a_format_4_event_straight_after_older_ones_fails_verification(db_session):
    from app.audit.hashing import compute_body_hash_v4, compute_link_hash_v4
    from app.audit.service import verify_full_trail
    from app.models import AuditChainHead, AuditEvent

    last = _format_3_events(db_session, 1)
    fields = dict(
        seq=2,
        event_type="config.changed",
        created_at=datetime(2026, 12, 1, tzinfo=UTC),
        incident_id=None,
        actor_id=None,
        actor_label="system",
        summary="no transition",
        payload={},
        content_mac=None,
        salt="11" * 16,
    )
    body = compute_body_hash_v4(**fields)
    digest = compute_link_hash_v4(prev_hash=last, seq=2, body_hash=body)
    db_session.add(
        AuditEvent(**fields, prev_hash=last, hash=digest, body_hash=body, hash_version=4, hash_alg="sha-256")
    )
    db_session.execute(update(AuditChainHead).values(seq=2, hash=digest))
    db_session.commit()
    result = verify_full_trail(db_session)
    assert not result.ok and "transition" in result.detail, result.detail


def _plain_numbers(item):
    """As many programs rewrite JSON: 1e+16 becomes 10000000000000000."""
    if isinstance(item, dict):
        return {k: _plain_numbers(v) for k, v in item.items()}
    if isinstance(item, list):
        return [_plain_numbers(v) for v in item]
    return int(item) if isinstance(item, float) and item >= 2**53 else item


def test_a_huge_amount_does_not_break_the_trail(app_client, tmp_path):
    """One stuck key in the costs field. The amount was written as a double
    and read back as an integer the format refuses, so from then on every
    check of the whole trail, and every export with it, crashed."""
    incident_id = _incident(app_client)
    for amount in (2**53, 9999999999999999, 1e20, 123456789012345678.5):
        resp = app_client.patch(
            f"/api/incidents/{incident_id}/facts",
            json={"facts": {"economic_impact_amount_eur": amount}},
            headers=bearer(app_client, "analyst"),
        )
        assert resp.status_code == 200, resp.text

    admin = bearer(app_client, "admin")
    checked = app_client.post("/api/audit/verify", headers=admin)
    assert checked.json()["ok"] is True, checked.text
    assert app_client.get(f"/api/incidents/{incident_id}/audit", headers=admin).status_code == 200
    export = app_client.get(f"/api/incidents/{incident_id}/audit/export", headers=admin).json()
    for copy in (export, _plain_numbers(export)):
        done = _run_script(tmp_path, copy)
        assert done.returncode == 0, done.stdout + done.stderr
