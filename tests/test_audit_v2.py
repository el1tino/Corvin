"""Item 10: audit hash format version 2.

- Each new event gets a random salt and a body hash over its full content,
  the actor's name and the sequence number included. The chain hash covers
  the previous hash, the sequence number and the body hash.
- Events written before this change keep format 1 and still verify.
- A chain-head row records the newest event, so deleting the newest events
  is noticed, and concurrent appends queue instead of colliding.
"""

import hashlib
import json
import threading
from datetime import UTC, datetime

import pytest
from sqlalchemy import delete, select, update

from app.audit import GENESIS_HASH, AuditEventRecord, compute_event_hash, verify_chain
from app.audit.hashing import compute_body_hash_v2, compute_link_hash_v2
from app.audit.service import append_event, list_all_events, verify_full_trail
from app.models import AuditEvent
from app.models.audit_event import AuditChainHead


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _utc_iso(dt: datetime) -> str:
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC).isoformat()


def test_format_2_events_keep_their_documented_formula():
    """New events are format 3 (tests/test_audit_format_v3.py); format 2
    events written before that still verify by the format 2 formula."""
    created_at = datetime(2026, 12, 17, 9, 30, tzinfo=UTC)
    salt = "ab" * 16
    body = {
        "version": 2,
        "seq": 1,
        "event_type": "incident.created",
        "created_at": _utc_iso(created_at),
        "incident_id": None,
        "actor_id": None,
        "actor_label": "Alice (analyst)",
        "summary": "Alice created the incident",
        "payload": {"a": 1},
        "salt": salt,
    }
    # Recomputed independently: this is the documented format.
    body_hash = _sha256(json.dumps(body, sort_keys=True, separators=(",", ":")))
    stored = compute_body_hash_v2(
        seq=1,
        event_type="incident.created",
        created_at=created_at,
        incident_id=None,
        actor_id=None,
        actor_label="Alice (analyst)",
        summary="Alice created the incident",
        payload={"a": 1},
        salt=salt,
    )
    assert stored == body_hash
    link = compute_link_hash_v2(prev_hash=GENESIS_HASH, seq=1, body_hash=body_hash)
    assert link == _sha256(f"corvin-audit-v2|{GENESIS_HASH}|1|{body_hash}")
    record = AuditEventRecord(
        id="1",
        seq=1,
        event_type="incident.created",
        created_at=created_at,
        incident_id=None,
        actor_id=None,
        actor_label="Alice (analyst)",
        summary="Alice created the incident",
        payload={"a": 1},
        prev_hash=GENESIS_HASH,
        hash=link,
        hash_version=2,
        salt=salt,
        body_hash=body_hash,
    )
    assert verify_chain([record]).ok


def test_new_events_have_a_salt_of_their_own(db_session):
    first = append_event(db_session, event_type="incident.created", summary="one", payload={"a": 1})
    second = append_event(db_session, event_type="incident.updated", summary="edited")
    db_session.commit()
    assert first.seq == 1 and first.prev_hash == GENESIS_HASH
    assert len(first.salt) == 32 and first.salt != second.salt
    assert second.prev_hash == first.hash and second.seq == 2
    assert verify_full_trail(db_session).ok


@pytest.mark.parametrize(("column", "value"), [("actor_label", "Mallory (admin)"), ("seq", 7)])
def test_actor_name_and_sequence_number_are_covered(db_session, column, value):
    append_event(db_session, event_type="incident.created", summary="created", actor_label="Alice (analyst)")
    append_event(db_session, event_type="incident.updated", summary="edited", actor_label="Alice (analyst)")
    db_session.commit()
    assert verify_full_trail(db_session).ok

    db_session.execute(update(AuditEvent).where(AuditEvent.seq == 1).values({column: value}))
    db_session.commit()
    result = verify_full_trail(db_session)
    assert not result.ok


def _insert_v1_events(db, count: int) -> str:
    """Rows as written before this change, plus the chain head the
    migration fills in from them."""
    prev = GENESIS_HASH
    for seq in range(1, count + 1):
        created_at = datetime(2026, 3, 10, 8, seq, tzinfo=UTC)
        digest = compute_event_hash(
            prev_hash=prev,
            event_type="incident.updated",
            created_at=created_at,
            incident_id=None,
            actor_id=None,
            summary=f"old event {seq}",
            payload={"n": seq},
        )
        db.add(
            AuditEvent(
                seq=seq,
                event_type="incident.updated",
                created_at=created_at,
                actor_label="Old Admin (admin)",
                summary=f"old event {seq}",
                payload={"n": seq},
                prev_hash=prev,
                hash=digest,
                hash_version=1,
            )
        )
        prev = digest
    db.execute(update(AuditChainHead).values(seq=count, hash=prev))
    db.commit()
    return prev


def test_existing_format_1_events_still_verify_and_new_ones_chain_onto_them(db_session):
    last_v1 = _insert_v1_events(db_session, 2)
    new = append_event(db_session, event_type="incident.updated", summary="after the upgrade")
    db_session.commit()
    # Event 3 is the transition record that starts format 4 (brief item H5).
    transition = list_all_events(db_session)[2]
    assert (transition.event_type, transition.hash_version, transition.prev_hash) == (
        "audit.transition",
        4,
        last_v1,
    )
    assert new.hash_version == 4 and new.seq == 4 and new.prev_hash == transition.hash
    assert verify_full_trail(db_session).ok

    # Format 1 events are still checked the format 1 way.
    db_session.execute(update(AuditEvent).where(AuditEvent.seq == 1).values(summary_text="rewritten"))
    db_session.commit()
    result = verify_full_trail(db_session)
    assert not result.ok and result.first_broken_seq == 1


def _record(seq, prev, *, version, summary="s"):
    created_at = datetime(2026, 3, 10, 8, seq, tzinfo=UTC)
    common = {
        "event_type": "incident.updated",
        "created_at": created_at,
        "incident_id": None,
        "actor_id": None,
        "summary": summary,
        "payload": {},
    }
    if version == 1:
        digest = compute_event_hash(prev_hash=prev, **common)
        return AuditEventRecord(id=str(seq), seq=seq, actor_label="x", prev_hash=prev, hash=digest, **common)
    salt = f"{seq:032x}"
    body_hash = compute_body_hash_v2(seq=seq, actor_label="x", salt=salt, **common)
    digest = compute_link_hash_v2(prev_hash=prev, seq=seq, body_hash=body_hash)
    return AuditEventRecord(
        id=str(seq),
        seq=seq,
        actor_label="x",
        prev_hash=prev,
        hash=digest,
        hash_version=2,
        salt=salt,
        body_hash=body_hash,
        **common,
    )


def test_a_format_1_event_after_a_format_2_event_is_rejected():
    first = _record(1, GENESIS_HASH, version=2)
    downgraded = _record(2, first.hash, version=1)
    assert verify_chain([first]).ok
    result = verify_chain([first, downgraded])
    assert not result.ok and result.first_broken_seq == 2 and "format 1" in result.detail


def test_deleting_the_newest_events_is_noticed(db_session):
    for n in range(3):
        append_event(db_session, event_type="incident.updated", summary=f"event {n}")
    db_session.commit()
    db_session.execute(delete(AuditEvent).where(AuditEvent.seq == 3))
    db_session.commit()

    result = verify_full_trail(db_session)
    assert not result.ok and result.first_broken_seq == 3
    assert "newest" in result.detail


def test_concurrent_appends_get_consecutive_sequence_numbers(app_env):
    from app.database import Base, get_engine, get_session_factory

    Base.metadata.create_all(get_engine())
    writers = 8
    barrier = threading.Barrier(writers)
    errors: list[Exception] = []

    def write(n: int) -> None:
        db = get_session_factory()()
        try:
            barrier.wait()
            append_event(db, event_type="incident.updated", summary=f"writer {n}")
            db.commit()
        except Exception as exc:  # noqa: BLE001  (collected and asserted below)
            errors.append(exc)
        finally:
            db.close()

    threads = [threading.Thread(target=write, args=(n,)) for n in range(writers)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    db = get_session_factory()()
    try:
        assert [e.seq for e in list_all_events(db)] == list(range(1, writers + 1))
        assert verify_full_trail(db).ok
        head = db.scalars(select(AuditChainHead)).one()
        assert head.seq == writers
    finally:
        db.close()


def test_an_unknown_hash_format_is_reported(db_session):
    append_event(db_session, event_type="incident.updated", summary="one")
    db_session.commit()
    record = list_all_events(db_session)[0]
    from dataclasses import replace

    from app.audit.service import _to_record

    result = verify_chain([replace(_to_record(record), hash_version=5)])
    assert not result.ok and "unknown hash format" in result.detail


def test_a_chain_head_that_disagrees_with_the_events_is_reported(db_session):
    append_event(db_session, event_type="incident.updated", summary="one")
    db_session.commit()
    db_session.execute(update(AuditChainHead).values(hash="f" * 64))
    db_session.commit()
    result = verify_full_trail(db_session)
    assert not result.ok and "outside Corvin" in result.detail


def test_a_missing_chain_head_row_is_rebuilt_from_the_newest_event(db_session):
    first = append_event(db_session, event_type="incident.updated", summary="one")
    db_session.commit()
    db_session.execute(delete(AuditChainHead))
    db_session.commit()
    assert verify_full_trail(db_session).ok  # nothing to compare against

    second = append_event(db_session, event_type="incident.updated", summary="two")
    db_session.commit()
    assert (second.seq, second.prev_hash) == (2, first.hash)
    assert db_session.execute(select(AuditChainHead.seq, AuditChainHead.hash)).one() == (2, second.hash)
    assert verify_full_trail(db_session).ok


def test_checkpoint_signatures_cover_every_signed_field():
    from app.audit.checkpoint import (
        SigningKeyError,
        checkpoint_signature_valid,
        generate_signing_key,
        load_signing_key,
        public_key_text,
        sign_checkpoint,
    )

    key = load_signing_key(generate_signing_key())
    public = public_key_text(key)
    checkpoint = sign_checkpoint(
        key, seq=5, hash="a" * 64, events=5, issued_at=datetime(2026, 12, 17, tzinfo=UTC)
    )
    assert checkpoint_signature_valid(checkpoint, public)
    for field, value in (("seq", 4), ("hash", "b" * 64), ("events", 4), ("issued_at", "2026-12-18")):
        assert not checkpoint_signature_valid({**checkpoint, field: value}, public), field
    other = public_key_text(load_signing_key(generate_signing_key()))
    assert not checkpoint_signature_valid(checkpoint, other)
    assert not checkpoint_signature_valid({k: v for k, v in checkpoint.items() if k != "signature"}, public)

    for bad in ("not base64!", "c2hvcnQ="):
        with pytest.raises(SigningKeyError, match="AUDIT_SIGNING_KEY"):
            load_signing_key(bad)
