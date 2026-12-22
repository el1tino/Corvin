"""Brief item M1: the audit trail's canonical form is RFC 8785 (the JSON
Canonicalization Scheme), every record names its format version and hash
algorithm, and test vectors are checked by a second implementation in
another language (JavaScript, scripts/check_audit_vectors.mjs).

Format 1 and 2 events written before this change keep their own formulas
and still verify (brief ground rule 5).
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import random
import shutil
import struct
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import unquote

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, PASSWORD, USERS, WEBHOOK_SECRET, bearer, sign

from app.audit import GENESIS_HASH, AuditEventRecord, verify_chain
from app.audit.hashing import compute_body_hash_v2, compute_link_hash_v2
from app.audit.service import append_event, list_all_events, verify_full_trail
from app.config import get_settings
from app.services.audit_log_service import export_full_trail

ROOT = Path(__file__).resolve().parent.parent
RFC = ROOT / "tests" / "fixtures" / "rfc8785"
VECTORS = ROOT / "tests" / "fixtures" / "audit_vectors.json"
REFERENCE = sorted(p.stem for p in (RFC / "input").glob("*.json"))
NUMBERS = json.loads((RFC / "numbers.json").read_text())["samples"]


def jcs():
    from app.audit import jcs as module

    return module


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _double(ieee754: str) -> float:
    return struct.unpack(">d", bytes.fromhex(ieee754))[0]


# --- the canonical form -----------------------------------------------------------------


@pytest.mark.parametrize("name", REFERENCE)
def test_m1_the_canonical_form_matches_the_rfc_8785_reference_vectors(name):
    data = json.loads((RFC / "input" / f"{name}.json").read_text(encoding="utf-8"))
    assert jcs().canonicalize(data) == (RFC / "output" / f"{name}.json").read_bytes()


@pytest.mark.parametrize("sample", NUMBERS, ids=lambda s: s["ieee754"])
def test_m1_numbers_follow_rfc_8785_appendix_b(sample):
    value = _double(sample["ieee754"])
    if sample["expected"] is None:
        with pytest.raises(ValueError):
            jcs().canonicalize(value)
    else:
        assert jcs().canonicalize(value) == sample["expected"].encode()


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("-inf"),
        2**53,  # beyond what every implementation reads exactly
        -(2**53),
        "lone \ud800 surrogate",
        {1: "a key that is not a string"},
        datetime(2026, 12, 19, tzinfo=UTC),
        {"a set"},
        b"bytes",
    ],
    ids=[
        "nan",
        "infinity",
        "big-int",
        "big-negative-int",
        "surrogate",
        "int-key",
        "datetime",
        "set",
        "bytes",
    ],
)
def test_m1_what_rfc_8785_cannot_represent_is_refused(value):
    with pytest.raises((ValueError, TypeError)):
        jcs().canonicalize({"value": value})


def test_m1_the_largest_safe_integers_are_kept():
    assert (
        jcs().canonicalize([2**53 - 1, -(2**53 - 1), True, 0])
        == b"[9007199254740991,-9007199254740991,true,0]"
    )


# --- format 3 events -------------------------------------------------------------------

PAYLOAD = {
    "title": "Pöytäkirja: €5 000 vahinko 😂",
    "ratio": 56.0,
    "share": 0.1,
    "nested": {"b": [1, 2.5, None, False], "a": "\n\t\u0001"},
}


def test_m1_new_events_name_their_format_and_algorithm(db_session):
    """Format 4 since brief item H5: format 3's body plus content_mac, null
    for an event about no incident."""
    event = append_event(
        db_session,
        event_type="incident.created",
        summary="Aino Analyst created the incident",
        payload=PAYLOAD,
        actor_label="Aino Analyst (analyst)",
    )
    db_session.commit()
    assert (event.hash_version, event.hash_alg) == (4, "sha-256")

    created_at = event.created_at if event.created_at.tzinfo else event.created_at.replace(tzinfo=UTC)
    body = {
        "format": "corvin-audit/4",
        "hash_alg": "sha-256",
        "seq": 1,
        "event_type": "incident.created",
        "created_at": created_at.astimezone(UTC).isoformat(),
        "incident_id": None,
        "actor_id": None,
        "actor_label": "Aino Analyst (analyst)",
        "summary": "Aino Analyst created the incident",
        "payload": PAYLOAD,
        "content_mac": None,
        "salt": event.salt,
    }
    canonical = jcs().canonicalize(body)
    # RFC 8785, not the old sorted-key JSON: UTF-8 as is, numbers the JavaScript way.
    assert "Pöytäkirja".encode() in canonical and b'"ratio":56,' in canonical
    assert canonical != json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    assert event.body_hash == _sha256(canonical)
    link = {
        "format": "corvin-audit-link/4",
        "hash_alg": "sha-256",
        "prev_hash": GENESIS_HASH,
        "seq": 1,
        "body_hash": event.body_hash,
    }
    assert event.hash == _sha256(jcs().canonicalize(link))
    assert verify_full_trail(db_session).ok


def test_m1_a_payload_rfc_8785_cannot_represent_is_refused_before_anything_is_written(db_session):
    with pytest.raises(ValueError):
        append_event(db_session, event_type="incident.updated", summary="x", payload={"n": float("nan")})
    db_session.rollback()
    assert list_all_events(db_session) == []


def _record(seq, prev, *, version, hash_alg=None):
    common = {
        "event_type": "incident.updated",
        "created_at": datetime(2026, 12, 19, 8, seq, tzinfo=UTC),
        "incident_id": None,
        "actor_id": None,
        "summary": "s",
        "payload": {"n": seq},
    }
    salt = f"{seq:032x}"
    if version == 2:
        body_hash = compute_body_hash_v2(seq=seq, actor_label="x", salt=salt, **common)
        digest = compute_link_hash_v2(prev_hash=prev, seq=seq, body_hash=body_hash)
    else:
        from app.audit.hashing import compute_body_hash_v3, compute_link_hash_v3

        body_hash = compute_body_hash_v3(seq=seq, actor_label="x", salt=salt, **common)
        digest = compute_link_hash_v3(prev_hash=prev, seq=seq, body_hash=body_hash)
        hash_alg = hash_alg or "sha-256"
    return AuditEventRecord(
        id=str(seq),
        seq=seq,
        actor_label="x",
        prev_hash=prev,
        hash=digest,
        hash_version=version,
        hash_alg=hash_alg,
        salt=salt,
        body_hash=body_hash,
        **common,
    )


def test_m1_format_2_events_still_verify_and_format_3_chains_onto_them():
    first = _record(1, GENESIS_HASH, version=2)
    second = _record(2, first.hash, version=3)
    assert verify_chain([first, second]).ok


def test_m1_an_older_format_after_format_3_is_rejected():
    first = _record(1, GENESIS_HASH, version=3)
    downgraded = _record(2, first.hash, version=2)
    result = verify_chain([first, downgraded])
    assert not result.ok and result.first_broken_seq == 2 and "format 2 after a format 3" in result.detail


def test_m1_an_unknown_algorithm_name_is_reported():
    record = _record(1, GENESIS_HASH, version=3, hash_alg="md5")
    result = verify_chain([record])
    assert not result.ok and "md5" in result.detail


def test_m1_exports_carry_the_format_and_algorithm_of_every_event(db_session):
    append_event(db_session, event_type="incident.updated", summary="one", payload=PAYLOAD)
    db_session.commit()
    export = export_full_trail(db_session, get_settings())
    assert export["format"] == "corvin-audit-export/7"
    event = export["events"][0]
    assert (event["hash_version"], event["hash_alg"]) == (4, "sha-256")


def test_m1_the_standalone_verifier_checks_format_3(db_session, tmp_path):
    append_event(db_session, event_type="incident.created", summary="Pöytäkirja €", payload=PAYLOAD)
    append_event(db_session, event_type="incident.updated", summary="two", payload={"x": 1e21, "y": 1e-7})
    db_session.commit()
    export = export_full_trail(db_session, get_settings())
    path = tmp_path / "export.json"
    path.write_text(json.dumps(export), encoding="utf-8")
    script = [sys.executable, str(ROOT / "scripts" / "verify_audit_export.py"), str(path)]
    passed = subprocess.run(script, capture_output=True, text=True)
    assert passed.returncode == 0, passed.stdout + passed.stderr

    export["events"][1]["payload"]["y"] = 1e-6
    path.write_text(json.dumps(export), encoding="utf-8")
    failed = subprocess.run(script, capture_output=True, text=True)
    assert failed.returncode == 1 and "#2" in failed.stdout


# --- checkpoints -----------------------------------------------------------------------


def test_m1_checkpoints_name_their_algorithms_and_old_ones_still_verify():
    import base64

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.audit.checkpoint import checkpoint_signature_valid, public_key_text, sign_checkpoint

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public = public_key_text(key)
    checkpoint = sign_checkpoint(
        key, seq=3, hash="a" * 64, events=3, issued_at=datetime(2026, 12, 19, tzinfo=UTC)
    )
    assert checkpoint["format"] == "corvin-audit-checkpoint/2"
    assert (checkpoint["sig_alg"], checkpoint["hash_alg"]) == ("ed25519", "sha-256")
    signed = {k: v for k, v in checkpoint.items() if k != "signature"}
    key.public_key().verify(base64.b64decode(checkpoint["signature"]), jcs().canonicalize(signed))
    assert checkpoint_signature_valid(checkpoint, public)

    old = {
        "format": "corvin-audit-checkpoint/1",
        "seq": 3,
        "hash": "a" * 64,
        "events": 3,
        "issued_at": "2026-12-19T00:00:00+00:00",
        "key_id": checkpoint["key_id"],
    }
    message = json.dumps(old, sort_keys=True, separators=(",", ":")).encode()
    old["signature"] = base64.b64encode(key.sign(message)).decode()
    assert checkpoint_signature_valid(old, public)
    assert not checkpoint_signature_valid({**checkpoint, "sig_alg": "rsa"}, public)


# --- the vectors and the second implementation -----------------------------------------


def test_m1_the_audit_vectors_match_the_python_implementation():
    from app.audit.hashing import compute_body_hash_v3, compute_link_hash_v3

    vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
    previous = GENESIS_HASH
    for event in vectors["events"]:
        fields = {
            k: event[k] for k in ("seq", "event_type", "incident_id", "actor_id", "actor_label", "summary")
        }
        created_at = datetime.fromisoformat(event["created_at"])
        body_hash = compute_body_hash_v3(
            created_at=created_at, payload=event["payload"], salt=event["salt"], **fields
        )
        assert jcs().canonicalize(event["body"]).decode() == event["canonical_body"]
        assert body_hash == event["body_hash"] == _sha256(event["canonical_body"].encode())
        assert event["prev_hash"] == previous
        assert (
            compute_link_hash_v3(prev_hash=previous, seq=event["seq"], body_hash=body_hash) == event["hash"]
        )
        previous = event["hash"]
    from app.audit.checkpoint import checkpoint_signature_valid

    assert checkpoint_signature_valid(
        vectors["checkpoint"]["checkpoint"], vectors["checkpoint"]["public_key"]
    )
    from app.audit.manifest import manifest_signature_valid, signed_message

    manifest = vectors["manifest"]
    assert signed_message(manifest["manifest"]).decode() == manifest["signed_message"]
    assert manifest_signature_valid(manifest["manifest"], manifest["public_key"])


def _node() -> str:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("CI"):
            pytest.fail("CI must check the vectors with the JavaScript implementation, but node is missing")
        pytest.skip("node is not installed here; CI runs this check")
    return node


def test_m1_a_second_implementation_in_javascript_agrees():
    result = subprocess.run(
        [_node(), str(ROOT / "scripts" / "check_audit_vectors.mjs")], capture_output=True, text=True, cwd=ROOT
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout


def test_m1_javascript_and_python_write_random_numbers_the_same_way():
    rng = random.Random(8785)
    values = [_double(f"{rng.getrandbits(64):016x}") for _ in range(20000)]
    values = [v for v in values if math.isfinite(v)] + [0.1, 1e21, 1e-7, 123456789.0, -0.0]
    script = "const v=JSON.parse(require('fs').readFileSync(0,'utf8'));process.stdout.write(JSON.stringify(v.map(String)))"
    hexes = [struct.pack(">d", v).hex() for v in values]
    node = subprocess.run(
        [
            _node(),
            "-e",
            script.replace("v.map(String)", "v.map(h=>String(Buffer.from(h,'hex').readDoubleBE(0)))"),
        ],
        input=json.dumps(hexes),
        capture_output=True,
        text=True,
    )
    assert node.returncode == 0, node.stderr
    expected = json.loads(node.stdout)
    mismatches = [
        (v, e) for v, e in zip(values, expected, strict=True) if jcs().canonicalize(v).decode() != e
    ]
    assert mismatches == []


# --- input the canonical form cannot represent is refused at the door ------------------


def _signed_post(client, body: bytes):
    return client.post(
        "/webhook/incidents",
        content=body,
        headers={"Content-Type": "application/json", **sign(body, WEBHOOK_SECRET)},
    )


@pytest.mark.parametrize(
    "facts_json",
    [
        '{"affected_clients_count": 9007199254740992}',
        '{"economic_impact_amount_eur": Infinity}',
        '{"economic_impact_amount_eur": NaN}',
        '{"site_notes": {"ticket": 123456789012345678901}}',
        '{"site_notes": "\\ud800"}',
    ],
)
def test_webhook_facts_the_audit_trail_cannot_hold_are_quarantined_not_a_crash(app_client, facts_json):
    base = json.dumps({**DEMO_WEBHOOK_PAYLOAD, "source_reference": uuid.uuid4().hex, "facts": {}})
    body = base.replace('"facts": {}', f'"facts": {facts_json}').encode()
    resp = _signed_post(app_client, body)
    assert resp.status_code == 422, resp.text
    assert app_client.get("/api/incidents", headers=bearer(app_client, "analyst")).json() == []


_NEW = {"title": "Numbers", "awareness_at": "2026-04-01T02:30:00Z"}


@pytest.mark.parametrize(
    "facts",
    [{"affected_clients_count": 2**53}, {"economic_impact_amount_eur": "inf"}, {"x": {"y": 10**20}}],
)
def test_facts_the_audit_trail_cannot_hold_are_refused_on_create_and_edit(app_client, facts):
    analyst = bearer(app_client, "analyst")
    resp = app_client.post("/api/incidents", json={**_NEW, "facts": facts}, headers=analyst)
    assert resp.status_code == 422, resp.text
    incident = app_client.post("/api/incidents", json=_NEW, headers=analyst).json()
    resp = app_client.patch(f"/api/incidents/{incident['id']}/facts", json={"facts": facts}, headers=analyst)
    assert resp.status_code == 422, resp.text


def test_the_largest_exact_integer_is_still_accepted(app_client):
    analyst = bearer(app_client, "analyst")
    incident = app_client.post("/api/incidents", json=_NEW, headers=analyst).json()
    facts = {"affected_clients_count": 2**53 - 1, "economic_impact_amount_eur": 1e21}
    resp = app_client.patch(f"/api/incidents/{incident['id']}/facts", json={"facts": facts}, headers=analyst)
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("affected_clients_count", "99999999999999999"),
        ("economic_impact_amount_eur", "1e400"),
        ("downtime_minutes", "-5"),
    ],
)
def test_the_pages_say_which_fact_was_refused_and_save_nothing(app_client, field, value):
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    resp = app_client.post(
        "/incidents/new",
        data={"title": "Typo", field: value, "awareness_at": "2026-04-01T02:30"},
        follow_redirects=False,
    )
    # The form comes back with the reason and with what was typed.
    assert resp.status_code == 422 and "Nothing saved" in resp.text
    assert 'value="Typo"' in resp.text and 'value="2026-04-01T02:30"' in resp.text
    assert app_client.get("/api/incidents", headers=bearer(app_client, "analyst")).json() == []

    incident = app_client.post("/api/incidents", json=_NEW, headers=bearer(app_client, "analyst")).json()
    app_client.post("/login", data={"username": USERS["analyst"][0], "password": PASSWORD})
    resp = app_client.post(f"/incidents/{incident['id']}/facts", data={field: value}, follow_redirects=False)
    assert resp.status_code == 303 and "Nothing saved" in unquote(resp.headers["location"])
    assert (
        app_client.get(f"/api/incidents/{incident['id']}", headers=bearer(app_client, "analyst")).json()[
            "facts"
        ]
        == {}
    )
