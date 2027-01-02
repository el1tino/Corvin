"""Item 10: exports that verify on their own, and signed checkpoints.

- A single-incident export carries the whole chain without other incidents'
  content, so scripts/verify_audit_export.py can check it alone.
- The script needs no part of Corvin (it runs in isolated mode here).
- Signed checkpoints, stored outside the database, catch deleting the newest
  events and rewriting the chain, which a self-consistent chain cannot show.
"""

import base64
import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import bearer, owner_engine, post_webhook, tamper
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat
from sqlalchemy.orm import Session

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "verify_audit_export.py"
OTHER_TITLE = "Unrelated incident the auditor must not see"


def run_verifier(tmp_path: Path, export: dict, *extra: str) -> subprocess.CompletedProcess:
    path = tmp_path / "export.json"
    path.write_text(json.dumps(export))
    # -I: isolated mode, so neither the repository nor PYTHONPATH is on
    # sys.path; the script must work with the standard library alone.
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(path), *extra],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        timeout=60,
    )


def new_key() -> tuple[str, str]:
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, serialization_none())
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def serialization_none():
    from cryptography.hazmat.primitives.serialization import NoEncryption

    return NoEncryption()


def two_incidents(client) -> tuple[str, str]:
    mine = post_webhook(client, {"title": "Phishing at the payments desk", "source_system": "siem"})["id"]
    post_webhook(client, {"title": OTHER_TITLE, "source_system": "siem"})
    compliance = bearer(client, "compliance")
    client.post(f"/api/incidents/{mine}/classify", headers=compliance)
    return mine, OTHER_TITLE


def incident_export(client, incident_id: str) -> dict:
    resp = client.get(f"/api/incidents/{incident_id}/audit/export", headers=bearer(client, "compliance"))
    assert resp.status_code == 200
    return resp.json()


def full_export(client) -> dict:
    resp = client.get("/api/audit/export", headers=bearer(client, "compliance"))
    assert resp.status_code == 200
    return resp.json()


def db():
    from app.database import get_session_factory

    return get_session_factory()()


# Single-incident export


def test_incident_export_verifies_on_its_own_without_other_incidents(app_client, tmp_path):
    incident_id, other_title = two_incidents(app_client)
    export = incident_export(app_client, incident_id)

    assert export["format"] == "corvin-audit-export/7" and export["scope"] == "incident"
    assert len(export["chain"]) > len(export["events"]) >= 2
    assert {e["incident_id"] for e in export["events"]} == {incident_id}
    assert other_title not in json.dumps(export)
    assert all(
        set(link) == {"seq", "hash_version", "hash_alg", "prev_hash", "body_hash", "hash"}
        for link in export["chain"]
    )

    result = run_verifier(tmp_path, export)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout and f"{len(export['events'])} event" in result.stdout


def test_incident_export_catches_an_edited_event_and_a_broken_link(app_client, tmp_path):
    incident_id, _ = two_incidents(app_client)
    export = incident_export(app_client, incident_id)

    edited = json.loads(json.dumps(export))
    edited["events"][0]["summary"] += " (edited)"
    result = run_verifier(tmp_path, edited)
    assert result.returncode == 1 and f"#{edited['events'][0]['seq']}" in result.stdout

    mine = {e["seq"] for e in export["events"]}
    other_seq = next(link["seq"] for link in export["chain"] if link["seq"] not in mine)
    broken = json.loads(json.dumps(export))
    broken["chain"][other_seq - 1]["body_hash"] = "0" * 64
    result = run_verifier(tmp_path, broken)
    assert result.returncode == 1 and f"#{other_seq}" in result.stdout


def test_full_export_verifies_with_the_script(app_client, tmp_path):
    two_incidents(app_client)
    export = full_export(app_client)
    assert export["scope"] == "full"
    assert run_verifier(tmp_path, export).returncode == 0

    export["events"][-1]["actor_label"] = "Mallory (admin)"
    result = run_verifier(tmp_path, export)
    assert result.returncode == 1 and "FAIL" in result.stdout


def test_an_unreadable_file_is_exit_code_2(tmp_path):
    path = tmp_path / "export.json"
    path.write_text("not json")
    result = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(path)], capture_output=True, text=True, timeout=60
    )
    assert result.returncode == 2


# Signed checkpoints


def test_checkpoints_are_off_without_a_key(app_client):
    resp = app_client.post("/api/audit/checkpoint", headers=bearer(app_client, "compliance"))
    assert resp.status_code == 409 and "AUDIT_SIGNING_KEY" in resp.json()["detail"]
    assert full_export(app_client)["public_key"] is None
    page = app_client.get("/audit", headers=bearer(app_client, "compliance")).text
    assert (
        '<h2>Signed checkpoints</h2> <span class="muted">off</span>' in page and "AUDIT_SIGNING_KEY" in page
    )
    assert 'action="/audit/checkpoint"' not in page


def login(client, role):
    from conftest import PASSWORD, USERS

    resp = client.post(
        "/login", data={"username": USERS[role][0], "password": PASSWORD}, follow_redirects=False
    )
    assert resp.status_code == 303


def test_the_audit_page_signs_and_downloads_a_checkpoint(app_client, signing, tmp_path, monkeypatch):
    two_incidents(app_client)
    login(app_client, "compliance")
    page = app_client.get("/audit").text
    assert 'action="/audit/checkpoint"' in page and "none yet" in page

    resp = app_client.post("/audit/checkpoint", follow_redirects=False)
    assert resp.status_code == 200
    assert resp.headers["content-disposition"].startswith('attachment; filename="corvin-checkpoint-')
    stored = tmp_path / "store.jsonl"
    stored.write_text(resp.text)
    assert len(stored.read_text().splitlines()) == 1

    checkpoint = json.loads(resp.text)
    assert f"event #{checkpoint['seq']}, signed 20" in app_client.get("/audit").text
    result = run_verifier(
        tmp_path, full_export(app_client), "--checkpoints", str(stored), "--public-key", signing
    )
    assert result.returncode == 0, result.stdout
    assert "Note: the public key was taken" not in result.stdout

    # Turned off later: the page still says where the last checkpoint was.
    from app.config import get_settings

    monkeypatch.delenv("AUDIT_SIGNING_KEY")
    get_settings.cache_clear()
    page = app_client.get("/audit").text
    assert (
        ">off</span>" in page and f"The last checkpoint was at event #{checkpoint['seq']}, signed 20" in page
    )


def test_only_compliance_and_admin_sign_checkpoints_from_the_page(app_client, signing):
    login(app_client, "analyst")
    resp = app_client.post("/audit/checkpoint", follow_redirects=False)
    assert resp.status_code == 303 and resp.headers["location"].startswith("/dashboard?err=")


@pytest.fixture()
def signing(app_client, monkeypatch):
    from app.config import get_settings

    private, public = new_key()
    monkeypatch.setenv("AUDIT_SIGNING_KEY", private)
    get_settings.cache_clear()
    return public


def take_checkpoint(client) -> dict:
    resp = client.post("/api/audit/checkpoint", headers=bearer(client, "compliance"))
    assert resp.status_code == 200, resp.text
    return resp.json()


def write_lines(tmp_path: Path, *checkpoints: dict) -> str:
    path = tmp_path / "checkpoints.jsonl"
    path.write_text("".join(json.dumps(cp) + "\n" for cp in checkpoints))
    return str(path)


def test_a_checkpoint_is_signed_logged_and_included_in_exports(app_client, signing, tmp_path):
    from app.audit.service import list_all_events

    two_incidents(app_client)
    checkpoint = take_checkpoint(app_client)
    assert checkpoint["format"] == "corvin-audit-checkpoint/2"
    assert checkpoint["seq"] == checkpoint["events"] >= 3 and len(checkpoint["hash"]) == 64

    session = db()
    try:
        logged = [e for e in list_all_events(session) if e.event_type == "audit.checkpoint"]
    finally:
        session.close()
    assert len(logged) == 1 and logged[0].payload == checkpoint and logged[0].seq == checkpoint["seq"] + 1

    export = full_export(app_client)
    assert export["checkpoint"] == checkpoint and export["public_key"] == signing
    result = run_verifier(tmp_path, export, "--checkpoints", write_lines(tmp_path, checkpoint))
    assert result.returncode == 0, result.stdout
    assert "1 checkpoint" in result.stdout

    page = app_client.get("/audit", headers=bearer(app_client, "compliance")).text
    assert signing in page


def _delete_from(seq: int) -> None:
    """What someone with database access does to hide the newest events,
    the chain head included, so Corvin's own check sees nothing wrong."""
    from sqlalchemy import delete, select, update

    from app.audit.service import verify_full_trail
    from app.models import AuditChainHead, AuditEvent

    session = db()
    try:
        last_hash = session.scalar(select(AuditEvent.hash).where(AuditEvent.seq == seq - 1))
        tamper(
            session,
            delete(AuditEvent).where(AuditEvent.seq >= seq),
            update(AuditChainHead).values(seq=seq - 1, hash=last_hash),
        )
        assert verify_full_trail(session).ok
    finally:
        session.close()


def test_a_stored_checkpoint_catches_deleting_the_newest_events(app_client, signing, tmp_path):
    two_incidents(app_client)
    # The newest events are two verifications: deleting events that commit
    # records is caught without a checkpoint (brief item H4), these are not.
    for _ in range(2):
        app_client.post("/api/audit/verify", headers=bearer(app_client, "compliance"))
    checkpoint = take_checkpoint(app_client)
    stored = write_lines(tmp_path, checkpoint)

    _delete_from(checkpoint["seq"] - 1)
    export = full_export(app_client)
    assert run_verifier(tmp_path, export).returncode == 0  # alone, the shorter chain looks fine
    result = run_verifier(tmp_path, export, "--checkpoints", stored, "--public-key", signing)
    assert result.returncode == 1 and "deleted" in result.stdout


def test_a_stored_checkpoint_catches_a_rewritten_chain(app_client, signing, tmp_path):
    from sqlalchemy import select

    from app.audit.hashing import compute_body_hash_v4, compute_link_hash_v4
    from app.audit.service import verify_full_trail
    from app.models import AuditChainHead, AuditEvent

    two_incidents(app_client)
    checkpoint = take_checkpoint(app_client)
    stored = write_lines(tmp_path, checkpoint)

    # Rewrite the first event and recompute every hash after it.
    session = Session(owner_engine())
    try:
        prev = "0" * 64
        for event in session.scalars(select(AuditEvent).order_by(AuditEvent.seq)):
            if event.seq == 1:
                event.summary_text = "Nothing happened here"
            event.prev_hash = prev
            event.body_hash = compute_body_hash_v4(
                seq=event.seq,
                event_type=event.event_type,
                created_at=event.created_at,
                incident_id=event.incident_id,
                actor_id=event.actor_id,
                actor_label=event.actor_label,
                summary=event.summary_text,
                payload=event.payload_data,
                content_mac=event.content_mac,
                salt=event.salt,
            )
            event.hash = compute_link_hash_v4(prev_hash=prev, seq=event.seq, body_hash=event.body_hash)
            prev = event.hash
        session.flush()
        session.query(AuditChainHead).update({"hash": prev})
        session.commit()
        assert verify_full_trail(session).ok  # consistent with itself
    finally:
        session.close()

    export = full_export(app_client)
    result = run_verifier(tmp_path, export, "--checkpoints", stored, "--public-key", signing)
    assert result.returncode == 1 and "rewritten" in result.stdout


def test_a_forged_checkpoint_is_rejected(app_client, signing, tmp_path):
    two_incidents(app_client)
    checkpoint = take_checkpoint(app_client)
    forged = {**checkpoint, "seq": checkpoint["seq"] - 1}
    export = full_export(app_client)
    result = run_verifier(
        tmp_path, export, "--checkpoints", write_lines(tmp_path, forged), "--public-key", signing
    )
    assert result.returncode == 1 and "signature" in result.stdout

    _, someone_else = new_key()
    result = run_verifier(
        tmp_path, export, "--checkpoints", write_lines(tmp_path, checkpoint), "--public-key", someone_else
    )
    assert result.returncode == 1 and "signature" in result.stdout


def test_no_checkpoint_is_signed_for_a_broken_chain(app_client, signing):
    from sqlalchemy import update

    from app.models import AuditEvent

    two_incidents(app_client)
    session = db()
    try:
        tamper(session, update(AuditEvent).where(AuditEvent.seq == 1).values(summary_text="tampered"))
    finally:
        session.close()
    resp = app_client.post("/api/audit/checkpoint", headers=bearer(app_client, "compliance"))
    assert resp.status_code == 409 and "does not verify" in resp.json()["detail"]
    login(app_client, "compliance")
    resp = app_client.post("/audit/checkpoint", follow_redirects=False)
    assert resp.status_code == 303 and "does%20not%20verify" in resp.headers["location"]


def test_checkpoint_command_appends_a_line_and_generates_keys(app_client, signing, tmp_path, capsys):
    from app.audit.checkpoint import load_signing_key, public_key_text
    from scripts import audit_checkpoint

    two_incidents(app_client)
    out = tmp_path / "checkpoints.jsonl"
    assert audit_checkpoint.main(["--out", str(out)]) == 0
    assert audit_checkpoint.main(["--out", str(out)]) == 0
    lines = [json.loads(line) for line in out.read_text().splitlines()]
    assert len(lines) == 2 and lines[1]["seq"] == lines[0]["seq"] + 1

    result = run_verifier(
        tmp_path, full_export(app_client), "--checkpoints", str(out), "--public-key", signing
    )
    assert result.returncode == 0, result.stdout

    assert audit_checkpoint.main(["--generate-key"]) == 0
    printed = capsys.readouterr().out
    private = next(
        line.split("=", 1)[1] for line in printed.splitlines() if line.startswith("AUDIT_SIGNING_KEY=")
    )
    assert public_key_text(load_signing_key(private)) in printed


def test_a_bad_signing_key_stops_startup(app_env, monkeypatch):
    from fastapi.testclient import TestClient

    from app.config import get_settings
    from app.main import app

    monkeypatch.setenv("AUDIT_SIGNING_KEY", "not-a-key")
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="AUDIT_SIGNING_KEY"), TestClient(app):
        pass


def test_exports_of_an_upgraded_trail_verify_with_the_script(app_client, tmp_path):
    """Events written in hash format 1 before the upgrade: in the full
    export they are recomputed from their content; in one incident's export,
    that incident's are recomputed and other incidents' are linkage-only."""
    from datetime import UTC, datetime

    from sqlalchemy import update

    from app.audit.hashing import GENESIS_HASH, compute_event_hash
    from app.models import AuditChainHead, AuditEvent, Incident, IncidentSource

    session = db()
    try:
        old = Incident(title="Logged before the upgrade", source=IncidentSource.MANUAL, facts={})
        session.add(old)
        session.flush()  # committed with the old events: the incident's commitment follows them
        prev = GENESIS_HASH
        for seq, incident_id in ((1, old.id), (2, None), (3, old.id)):
            created_at = datetime(2026, 3, 10, 8, seq, tzinfo=UTC)
            fields = dict(event_type="incident.updated", incident_id=incident_id, actor_id=None)
            digest = compute_event_hash(
                prev_hash=prev, created_at=created_at, summary=f"old {seq}", payload={"n": seq}, **fields
            )
            session.add(
                AuditEvent(
                    seq=seq,
                    created_at=created_at,
                    summary=f"old {seq}",
                    payload={"n": seq},
                    prev_hash=prev,
                    hash=digest,
                    hash_version=1,
                    **fields,
                )
            )
            prev = digest
        session.execute(update(AuditChainHead).values(seq=3, hash=prev))
        session.commit()
        old_id = old.id
    finally:
        session.close()
    two_incidents(app_client)

    full = full_export(app_client)
    # Event 4 is the transition record that starts format 4 (brief item H5).
    assert [(e["hash_version"], e["event_type"]) for e in full["events"][:5]] == [
        (1, "incident.updated"),
        (1, "incident.updated"),
        (1, "incident.updated"),
        (4, "audit.transition"),
        (4, "records.committed"),
    ]
    result = run_verifier(tmp_path, full)
    assert result.returncode == 0 and "linkage only" not in result.stdout, result.stdout

    export = incident_export(app_client, old_id)
    assert [e["seq"] for e in export["events"]] == [1, 3, 5]  # 5: the incident's commitment
    result = run_verifier(tmp_path, export)
    assert result.returncode == 0, result.stdout
    assert "1 older (format 1) event(s) of other incidents checked by linkage only" in result.stdout

    export["events"][1]["summary"] = "rewritten"
    result = run_verifier(tmp_path, export)
    assert result.returncode == 1 and "#3" in result.stdout, result.stdout
