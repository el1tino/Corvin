"""Brief item M5: a signed manifest on every export, so an export that
leaves something out no longer passes as complete."""

from __future__ import annotations

import copy
import logging

import pytest
from conftest import bearer, post_webhook, tamper
from sqlalchemy import text
from test_audit_export import full_export, incident_export, new_key, run_verifier, two_incidents
from test_checkpoint_signer import _signer_settings, note, signer  # noqa: F401 (fixture)

from app.audit.manifest import CLAIM_FIELDS, claims_of, manifest_signature_valid
from app.audit.signer import RemoteSigner, SignerError
from app.config import get_settings
from app.services import audit_log_service

NOTHING_TAKEN_OUT = "nothing was taken out of this file"


def without_event(export: dict, position: int) -> dict:
    """The same export with one event quietly left out."""
    stripped = copy.deepcopy(export)
    gone = stripped["events"].pop(position)
    stripped["timeline"] = [t for t in stripped["timeline"] if t["seq"] != gone["seq"]]
    return stripped


@pytest.fixture()
def signed(app_client, monkeypatch):
    """The app with a checkpoint key; the public half."""
    private, public = new_key()
    monkeypatch.setenv("AUDIT_SIGNING_KEY", private)
    get_settings.cache_clear()
    return public


def test_leaving_an_event_out_of_an_incident_export_is_noticed(app_client, tmp_path):
    """Without a key too: the count alone shows an accident."""
    incident_id, _ = two_incidents(app_client)
    export = incident_export(app_client, incident_id)
    result = run_verifier(tmp_path, export)
    assert result.returncode == 0 and NOTHING_TAKEN_OUT not in result.stdout
    assert "the manifest is not signed (signed checkpoints are off" in result.stdout
    result = run_verifier(tmp_path, without_event(export, 0))
    assert result.returncode == 1, result.stdout
    assert "events were left out" in result.stdout


def test_the_signed_manifest_counts_what_the_export_holds(app_client, signed, tmp_path):
    incident_id, _ = two_incidents(app_client)
    export = incident_export(app_client, incident_id)
    manifest = export["manifest"]
    assert manifest["scope"] == "incident" and manifest["incident_id"] == incident_id
    assert manifest["events"] == len(export["events"]) and manifest["last_seq"] == export["events"][-1]["seq"]
    assert (manifest["chain_seq"], manifest["chain_hash"]) == (
        len(export["chain"]),
        export["chain"][-1]["hash"],
    )
    result = run_verifier(tmp_path, export, "--public-key", signed)
    assert result.returncode == 0 and NOTHING_TAKEN_OUT in result.stdout, result.stdout

    full = full_export(app_client)
    assert full["manifest"]["scope"] == "full" and full["manifest"]["incident_id"] is None
    assert full["manifest"]["events"] == full["manifest"]["last_seq"] == len(full["events"])
    result = run_verifier(tmp_path, full, "--public-key", signed)
    assert result.returncode == 0 and NOTHING_TAKEN_OUT in result.stdout, result.stdout


def test_a_manifest_cannot_be_made_to_fit_a_shortened_export(app_client, signed, tmp_path):
    incident_id, _ = two_incidents(app_client)
    earlier = incident_export(app_client, incident_id)
    other = post_webhook(app_client, {"title": "Another one"})["id"]
    export = incident_export(app_client, incident_id)

    def fails(changed: dict, says: str) -> None:
        result = run_verifier(tmp_path, changed, "--public-key", signed)
        assert result.returncode == 1 and says in result.stdout, result.stdout

    for position in range(len(export["events"])):
        fails(without_event(export, position), "events were left out")
    recounted = without_event(export, 0)
    recounted["manifest"]["events"] -= 1
    fails(recounted, "it was changed after it was signed")
    fails({**export, "manifest": earlier["manifest"]}, "events were added")
    fails({**export, "manifest": incident_export(app_client, other)["manifest"]}, "that of another export")
    fails(
        {**export, "manifest": {**export["manifest"], "format": "corvin-export-manifest/9"}}, "unknown format"
    )
    for missing in (None, "gone", []):
        fails({**export, "manifest": missing}, "the export has no manifest")
    # Signed by someone else's key.
    result = run_verifier(tmp_path, export, "--public-key", new_key()[1])
    assert result.returncode == 1 and "not among the public keys given" in result.stdout


def test_taking_the_signature_or_the_manifest_away_never_looks_complete(app_client, signed, tmp_path):
    """Whoever edits the file can remove these. The verifier then says that
    completeness is not shown, instead of confirming it."""
    incident_id, _ = two_incidents(app_client)
    export = incident_export(app_client, incident_id)

    unsigned = without_event(export, 0)
    unsigned["manifest"] |= {"events": len(unsigned["events"]), "signature": None}
    result = run_verifier(tmp_path, unsigned, "--public-key", signed)
    assert NOTHING_TAKEN_OUT not in result.stdout and "the manifest is not signed" in result.stdout

    # An export from before manifests still verifies, with a note (ground rule 5).
    older = without_event(export, 0) | {"format": "corvin-audit-export/5"}
    del older["manifest"]
    result = run_verifier(tmp_path, older, "--public-key", signed)
    assert result.returncode == 0, result.stdout
    assert NOTHING_TAKEN_OUT not in result.stdout and "this export has no manifest" in result.stdout


def test_a_broken_trail_is_exported_but_not_vouched_for(app_client, signed):
    from app.database import get_session_factory

    incident_id, _ = two_incidents(app_client)
    with get_session_factory()() as db:
        tamper(db, text("UPDATE incidents SET title = 'Changed behind the app''s back'"))
    manifest = incident_export(app_client, incident_id)["manifest"]
    assert manifest["signature"] is None and "does not verify" in manifest["unsigned_because"]


# --- the separate signer ---------------------------------------------------------------


def test_the_separate_signer_signs_manifests(db_session, signer):  # noqa: F811
    note(db_session)
    export = audit_log_service.export_full_trail(db_session, _signer_settings(signer))
    assert manifest_signature_valid(export["manifest"], signer["public"])
    # Its log stays what the verifier reads: checkpoints only.
    assert signer["log"].read_text() == ""


def test_the_signer_refuses_manifests_for_a_changed_past_or_that_make_no_sense(signer):  # noqa: F811
    remote = RemoteSigner(signer["url"], signer["token"], signer["public"])
    remote.sign(seq=5, hash="a" * 64, events=5)
    claims = dict(zip(CLAIM_FIELDS, ("incident", "some-incident", 2, 4, 5, "a" * 64, "sha-256"), strict=True))
    assert manifest_signature_valid(remote.sign_manifest(claims), signer["public"])
    assert remote.sign_manifest({**claims, "chain_seq": 6, "chain_hash": "b" * 64})["chain_seq"] == 6
    for change, says in (
        ({"chain_hash": "b" * 64}, "409.*rewritten"),
        ({"chain_seq": 4}, "409.*deleted"),
        ({"events": 5}, "do not fit together"),
        ({"last_seq": 6}, "do not fit together"),
        ({"events": True}, "whole number"),
        ({"chain_hash": "xyz"}, "hex digits"),
        ({"hash_alg": "md5"}, "hash_alg"),
        ({"incident_id": None}, "needs its incident_id"),
        ({"incident_id": "x" * 101}, "needs its incident_id"),
        ({"scope": "full"}, "names no incident"),
        ({"scope": "full", "incident_id": None}, "covers every event"),
        ({"note": "extra"}, "holds scope"),
    ):
        with pytest.raises(SignerError, match=says):
            remote.sign_manifest({**claims, **change})
    with pytest.raises(SignerError, match="401"):
        RemoteSigner(signer["url"], "x" * 40, signer["public"]).sign_manifest(claims)
    with pytest.raises(SignerError, match="pinned"):
        RemoteSigner(signer["url"], signer["token"], new_key()[1]).sign_manifest(claims)


def test_a_checkpoint_signed_while_the_export_is_read_is_no_reason_to_go_unsigned(
    db_session,
    signer,  # noqa: F811
    monkeypatch,
):
    settings = _signer_settings(signer)
    note(db_session)
    sign_manifest, asked = RemoteSigner.sign_manifest, []

    def meanwhile(self, claims):
        asked.append(claims["chain_seq"])
        if len(asked) == 1:
            note(db_session, "meanwhile")
            audit_log_service.issue_checkpoint(db_session, settings, actor_label="schedule")
        return sign_manifest(self, claims)

    monkeypatch.setattr(RemoteSigner, "sign_manifest", meanwhile)
    export = audit_log_service.export_full_trail(db_session, settings)
    assert asked == [1, 3] and len(export["events"]) == 3
    assert manifest_signature_valid(export["manifest"], signer["public"])


def test_without_its_signer_an_export_still_works_and_says_so(db_session, signer, caplog):  # noqa: F811
    note(db_session)
    settings = _signer_settings(signer, audit_signer_url="http://127.0.0.1:9")
    with caplog.at_level(logging.ERROR, logger="corvin.audit"):
        export = audit_log_service.export_full_trail(db_session, settings)
    manifest = export["manifest"]
    assert manifest["signature"] is None
    assert manifest["unsigned_because"] == "the signer did not sign it when this was exported"
    assert {k: manifest[k] for k in CLAIM_FIELDS} == claims_of(export)
    assert "was not signed" in caplog.text and "127.0.0.1" not in str(manifest)


def test_an_empty_trail_has_a_manifest_too(db_session):
    manifest = audit_log_service.export_full_trail(db_session, get_settings())["manifest"]
    assert (manifest["events"], manifest["last_seq"], manifest["chain_seq"]) == (0, 0, 0)


def test_the_daily_check_reads_exports_with_a_manifest(app_client, signed):
    """The daily check goes through the same verifier: a full export whose
    manifest was tampered with fails there as well."""
    from scripts import verify_audit_export as verifier

    app_client.get("/api/audit", headers=bearer(app_client, "compliance"))
    two_incidents(app_client)
    export = full_export(app_client)
    assert verifier.check(export, [], [signed]).complete_as_of == export["manifest"]["issued_at"]
    export["manifest"]["events"] += 1
    with pytest.raises(verifier.Failure, match="changed after it was signed"):
        verifier.check(export, [], [signed])


def test_a_repeated_event_does_not_make_up_for_a_missing_one(app_client, signed, tmp_path):
    incident_id, _ = two_incidents(app_client)
    export = incident_export(app_client, incident_id)
    padded = without_event(export, 0)
    padded["events"].append(copy.deepcopy(padded["events"][-1]))
    assert len(padded["events"]) == export["manifest"]["events"]
    result = run_verifier(tmp_path, padded, "--public-key", signed)
    assert result.returncode == 1 and "listed out of order or twice" in result.stdout, result.stdout


def test_the_timeline_people_read_is_checked_against_the_events(app_client, signed, tmp_path):
    incident_id, _ = two_incidents(app_client)
    export = incident_export(app_client, incident_id)

    def fails(change, says: str) -> None:
        edited = copy.deepcopy(export)
        change(edited["timeline"])
        result = run_verifier(tmp_path, edited, "--public-key", signed)
        assert result.returncode == 1 and says in result.stdout, result.stdout

    fails(lambda timeline: timeline.pop(0), "timeline")
    fails(lambda timeline: timeline[0].update(summary="Nothing happened"), "timeline")
    fails(lambda timeline: timeline[0].update(actor="Somebody Else"), "timeline")
    fails(lambda timeline: timeline.append(timeline[0]), "timeline")
