"""Database-facing half of the audit trail: appends and reads AuditEvent
rows, delegating the actual hashing/verification to the pure functions in
hashing.py / verify.py.

Route handlers must always go through `append_event` rather than
constructing `AuditEvent` rows themselves, so the hash chain can never be
built incorrectly by an ad-hoc insert.
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..models.audit_event import CHAIN_HEAD_ID, AuditChainHead, AuditEvent
from .hashing import (
    CURRENT_HASH_VERSION,
    GENESIS_HASH,
    HASH_ALG,
    canonical_timestamp,
    compute_body_hash_v3,
    compute_link_hash_v3,
)
from .jcs import canonicalize
from .models import AuditEventRecord
from .records import COMMIT_EVENT, check_records, export_records
from .verify import VerificationResult, verify_chain

# The JSON layout of both exports; scripts/verify_audit_export.py reads it.
# /4 adds the committed records and their keys (brief item H4).
EXPORT_FORMAT = "corvin-audit-export/4"
VERIFY_HINT = (
    "python scripts/verify_audit_export.py <this file> "
    "[--checkpoints <checkpoints.jsonl> --public-key <base64 key>]"
)


def _advance_head(db: Session) -> tuple[int, str]:
    """Take the next sequence number from the chain head; return it with the
    hash of the newest event so far.

    The UPDATE comes first on purpose: it locks the head row (on SQLite, the
    database) until this transaction ends, so a concurrent append waits here
    and then reads the head this one left, instead of both taking the same
    number. Reading the tail row with SELECT ... FOR UPDATE did not do that.
    """
    advanced = db.execute(
        update(AuditChainHead).where(AuditChainHead.id == CHAIN_HEAD_ID).values(seq=AuditChainHead.seq + 1)
    )
    if advanced.rowcount == 0:
        # A schema without the row (created outside create_all and the
        # migrations): rebuild it from the newest event, then advance it.
        last = db.execute(
            select(AuditEvent.seq, AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1)
        ).first()
        db.add(
            AuditChainHead(
                id=CHAIN_HEAD_ID, seq=(last.seq if last else 0) + 1, hash=last.hash if last else GENESIS_HASH
            )
        )
        db.flush()
    seq, prev_hash = db.execute(
        select(AuditChainHead.seq, AuditChainHead.hash).where(AuditChainHead.id == CHAIN_HEAD_ID)
    ).one()
    return seq, prev_hash


def append_event(
    db: Session,
    *,
    event_type: str,
    summary: str,
    payload: dict[str, Any] | None = None,
    incident_id: str | None = None,
    actor_id: str | None = None,
    actor_label: str = "system",
) -> AuditEvent:
    payload = payload or {}
    # A payload RFC 8785 cannot carry (NaN, a datetime, a huge integer) is a
    # bug in the caller: refuse it before a sequence number is taken.
    canonicalize(payload)
    seq, prev_hash = _advance_head(db)
    created_at = datetime.now(UTC)
    salt = secrets.token_hex(16)

    body_hash = compute_body_hash_v3(
        seq=seq,
        event_type=event_type,
        created_at=created_at,
        incident_id=incident_id,
        actor_id=actor_id,
        actor_label=actor_label,
        summary=summary,
        payload=payload,
        salt=salt,
    )
    event_hash = compute_link_hash_v3(prev_hash=prev_hash, seq=seq, body_hash=body_hash)

    event = AuditEvent(
        seq=seq,
        incident_id=incident_id,
        actor_id=actor_id,
        actor_label=actor_label,
        event_type=event_type,
        summary=summary,
        payload=payload,
        prev_hash=prev_hash,
        hash=event_hash,
        created_at=created_at,
        hash_version=CURRENT_HASH_VERSION,
        hash_alg=HASH_ALG,
        salt=salt,
        body_hash=body_hash,
    )
    db.add(event)
    db.flush()
    db.execute(update(AuditChainHead).where(AuditChainHead.id == CHAIN_HEAD_ID).values(hash=event_hash))
    return event


def _to_record(event: AuditEvent) -> AuditEventRecord:
    return AuditEventRecord(
        id=event.id,
        seq=event.seq,
        event_type=event.event_type,
        created_at=event.created_at,
        incident_id=event.incident_id,
        actor_id=event.actor_id,
        actor_label=event.actor_label,
        summary=event.summary,
        payload=event.payload,
        prev_hash=event.prev_hash,
        hash=event.hash,
        hash_version=event.hash_version,
        salt=event.salt,
        body_hash=event.body_hash,
        hash_alg=event.hash_alg,
    )


def list_events_for_incident(db: Session, incident_id: str) -> list[AuditEvent]:
    return list(
        db.execute(
            select(AuditEvent).where(AuditEvent.incident_id == incident_id).order_by(AuditEvent.seq)
        ).scalars()
    )


def list_all_events(db: Session) -> list[AuditEvent]:
    return list(db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars())


def _verify(db: Session, events: list[AuditEvent]) -> VerificationResult:
    result = _verify_chain(db, events)
    if not result.ok:
        return result
    # The chain is intact: now the records behind the decisions (brief item H4).
    problems = check_records(db, events)
    if problems:
        more = f" ({len(problems) - 1} more record problem(s) not shown)" if len(problems) > 1 else ""
        return VerificationResult(ok=False, events_checked=len(events), detail=problems[0] + more)
    return result


def _verify_chain(db: Session, events: list[AuditEvent]) -> VerificationResult:
    result = verify_chain([_to_record(e) for e in events])
    if not result.ok:
        return result
    head = db.execute(
        select(AuditChainHead.seq, AuditChainHead.hash).where(AuditChainHead.id == CHAIN_HEAD_ID)
    ).first()
    if head is None:
        return result
    last_seq, last_hash = (events[-1].seq, events[-1].hash) if events else (0, GENESIS_HASH)
    if head.seq > last_seq:
        return VerificationResult(
            ok=False,
            events_checked=len(events),
            first_broken_seq=last_seq + 1,
            detail=(
                f"The chain head records event #{head.seq} as the newest, but the newest stored event is "
                f"#{last_seq}; the newest events were deleted."
            ),
        )
    if (head.seq, head.hash) != (last_seq, last_hash):
        return VerificationResult(
            ok=False,
            events_checked=len(events),
            first_broken_seq=min(head.seq, last_seq) or None,
            detail=(
                f"The chain head (event #{head.seq}) does not match the newest stored event "
                f"(#{last_seq}); events were added or changed outside Corvin."
            ),
        )
    return result


def verify_full_trail(db: Session) -> VerificationResult:
    """Verify the *entire* chain, and that its newest event is the one the
    chain head recorded. An incident-scoped subsequence can look internally
    consistent even if a different incident's event was tampered with, since
    the chain links across incidents by design (one global, strictly ordered
    ledger).
    """
    return _verify(db, list_all_events(db))


def serialize_event(event: AuditEvent) -> dict[str, Any]:
    """Everything needed to recompute the event's hash, plus who did it."""
    return {
        "id": event.id,
        "seq": event.seq,
        "hash_version": event.hash_version,
        "hash_alg": event.hash_alg,
        "event_type": event.event_type,
        "created_at": canonical_timestamp(event.created_at),
        "incident_id": event.incident_id,
        "actor_id": event.actor_id,
        "actor_label": event.actor_label,
        "summary": event.summary,
        "payload": event.payload,
        "salt": event.salt,
        "prev_hash": event.prev_hash,
        "body_hash": event.body_hash,
        "hash": event.hash,
    }


def chain_link(event: AuditEvent) -> dict[str, Any]:
    """One link of the chain without the event's content: enough to check
    the chain, nothing about what happened or to which incident."""
    return {
        "seq": event.seq,
        "hash_version": event.hash_version,
        "hash_alg": event.hash_alg,
        "prev_hash": event.prev_hash,
        "body_hash": event.body_hash,
        "hash": event.hash,
    }


def _integrity(result: VerificationResult) -> dict[str, Any]:
    return {
        "verified_against": "full system-wide chain",
        "ok": result.ok,
        "events_checked": result.events_checked,
        "first_broken_seq": result.first_broken_seq,
        "detail": result.detail,
    }


def export_incident_trail(
    db: Session,
    incident_id: str,
    *,
    checkpoint: dict[str, Any] | None = None,
    public_key: str | None = None,
) -> dict[str, Any]:
    """One incident's trail, verifiable on its own.

    `timeline` is for people. `events` holds this incident's events in full
    (with their salts); `chain` holds every link of the system-wide chain
    without content, so a verifier can recompute the whole chain and check
    that each of this incident's events sits in it unchanged, without
    seeing other incidents. Format 1 links of other incidents can only be
    checked for linkage, since their hash needs their content; their number
    is given. `checkpoint` is the newest signed checkpoint, if any.
    """
    all_events = list_all_events(db)
    verification = _verify(db, all_events)
    incident_events = [e for e in all_events if e.incident_id == incident_id]
    timeline = [
        {
            "seq": e.seq,
            "timestamp": canonical_timestamp(e.created_at),
            "actor": e.actor_label,
            "event_type": e.event_type,
            "summary": e.summary,
        }
        for e in incident_events
        if e.event_type != COMMIT_EVENT  # keyed hashes, for the verifier: in `events` only
    ]
    return {
        "format": EXPORT_FORMAT,
        "scope": "incident",
        "incident_id": incident_id,
        "exported_at": datetime.now(UTC).isoformat(),
        "chain_integrity": _integrity(verification),
        "timeline": timeline,
        "events": [serialize_event(e) for e in incident_events],
        "chain": [chain_link(e) for e in all_events],
        "format_1_links_without_content": sum(
            1 for e in all_events if e.hash_version == 1 and e.incident_id != incident_id
        ),
        **export_records(db, incident_id),
        "checkpoint": checkpoint,
        "public_key": public_key,
        "how_to_verify": VERIFY_HINT,
    }


def export_full_trail(
    db: Session, *, checkpoint: dict[str, Any] | None = None, public_key: str | None = None
) -> dict[str, Any]:
    """The complete chain, oldest first, with a verification result taken at
    export time. Anyone can re-verify it offline from `events` alone."""
    events = list_all_events(db)
    return {
        "format": EXPORT_FORMAT,
        "scope": "full",
        "exported_at": datetime.now(UTC).isoformat(),
        "chain_integrity": _integrity(_verify(db, events)),
        "events": [serialize_event(e) for e in events],
        **export_records(db),
        "checkpoint": checkpoint,
        "public_key": public_key,
        "how_to_verify": VERIFY_HINT,
    }
