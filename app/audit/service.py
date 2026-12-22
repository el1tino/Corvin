"""Database-facing half of the audit trail: appends and reads AuditEvent
rows, delegating the actual hashing/verification to the pure functions in
hashing.py / verify.py.

Route handlers must always go through `append_event` rather than
constructing `AuditEvent` rows themselves, so the hash chain can never be
built incorrectly by an ad-hoc insert.
"""

from __future__ import annotations

import base64
import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session, object_session

from ..config import get_settings
from ..database import rows_changed
from ..models.audit_event import CHAIN_HEAD_ID, AuditChainHead, AuditEvent
from . import content
from .checkpoint import SIG_ALG, key_id, load_signing_key, public_key_text
from .hashing import (
    CURRENT_HASH_VERSION,
    GENESIS_HASH,
    HASH_ALG,
    canonical_timestamp,
    compute_body_hash_v4,
    compute_link_hash_v4,
)
from .jcs import canonicalize
from .models import AuditEventRecord
from .records import COMMIT_EVENT, check_records, export_records
from .verify import TRANSITION_FORMAT, VerificationResult, transition_message, verify_chain

# The JSON layout of both exports; scripts/verify_audit_export.py reads it.
# /4 adds the committed records and their keys (brief item H4); /5 the
# content of format 4 events, which the chain holds only as keyed hashes (H5);
# /6 the manifest (M5); /7 the timestamped checkpoints that cover one
# incident's events (M3; a full export has them in its audit.checkpoint events).
EXPORT_FORMAT = "corvin-audit-export/7"
VERIFY_HINT = (
    "python scripts/verify_audit_export.py <this file> "
    "[--checkpoints <checkpoints.jsonl> --public-key <base64 key> (once per key)] "
    "[--timestamp-ca <the timestamp authority's certificate, PEM>]"
)
# A checkpoint follows these once their transaction commits (brief item M2):
# the session hook in services/checkpoint_job.py reads this flag.
CHECKPOINT_TRIGGERS = frozenset({"classification.confirmed", "draft.submitted", "incident.closed"})
CHECKPOINT_DUE = "corvin_checkpoint_due"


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
    if rows_changed(advanced) == 0:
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
    """Append one event in the current format. An event about an incident
    keeps its content out of the chain (content.py); the returned event
    still reads it. The first event after ones in an older format is
    preceded by a transition record."""
    payload = payload or {}
    # A payload RFC 8785 cannot carry (NaN, a datetime, a huge integer) is a
    # bug in the caller: refuse it before a sequence number is taken.
    canonicalize(payload)
    _transition_if_needed(db)
    return _append(
        db,
        event_type=event_type,
        summary=summary,
        payload=payload,
        incident_id=incident_id,
        actor_id=actor_id,
        actor_label=actor_label,
    )


def _append(
    db: Session,
    *,
    event_type: str,
    summary: str,
    payload: dict[str, Any],
    incident_id: str | None,
    actor_id: str | None,
    actor_label: str,
) -> AuditEvent:
    seq, prev_hash = _advance_head(db)
    created_at = datetime.now(UTC)
    salt = secrets.token_hex(16)
    if event_type in CHECKPOINT_TRIGGERS:
        db.info[CHECKPOINT_DUE] = True

    stored_summary, stored_payload, mac, content_row = summary, payload, None, None
    if incident_id is not None and content.carries_content(event_type, incident_id):
        mac, content_row = content.seal_content(
            db, seq=seq, incident_id=incident_id, summary=summary, payload=payload
        )
        stored_summary, stored_payload = "", {}

    body_hash = compute_body_hash_v4(
        seq=seq,
        event_type=event_type,
        created_at=created_at,
        incident_id=incident_id,
        actor_id=actor_id,
        actor_label=actor_label,
        summary=stored_summary,
        payload=stored_payload,
        content_mac=mac,
        salt=salt,
    )
    event_hash = compute_link_hash_v4(prev_hash=prev_hash, seq=seq, body_hash=body_hash)

    event = AuditEvent(
        seq=seq,
        incident_id=incident_id,
        actor_id=actor_id,
        actor_label=actor_label,
        event_type=event_type,
        summary_text=stored_summary,
        payload_data=stored_payload,
        content_mac=mac,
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
    if content_row is not None:
        db.add(content_row)
        db.flush()
        event.remember_content(summary, payload)
    db.execute(update(AuditChainHead).where(AuditChainHead.id == CHAIN_HEAD_ID).values(hash=event_hash))
    return event


def _transition_if_needed(db: Session) -> None:
    """Before the first event in the current format, when the chain ends
    with older ones: a transition record (brief item H5). Events written
    before it are never rewritten; it states where the chain changes
    format, from which event, and is signed with the checkpoint key when
    one is set. The verifier requires it."""
    head = db.execute(
        select(AuditChainHead.seq, AuditChainHead.hash).where(AuditChainHead.id == CHAIN_HEAD_ID)
    ).first()
    if head is None or head.seq == 0:
        return
    newest = db.scalar(select(AuditEvent.hash_version).where(AuditEvent.seq == head.seq))
    if newest is None or newest >= CURRENT_HASH_VERSION:
        return
    transition: dict[str, Any] = {
        "format": TRANSITION_FORMAT,
        "from_format": newest,
        "to_format": CURRENT_HASH_VERSION,
        "previous_seq": head.seq,
        "previous_hash": head.hash,
    }
    signing_key = get_settings().audit_signing_key
    if signing_key:
        key = load_signing_key(signing_key)
        public = public_key_text(key)
        transition |= {
            "sig_alg": SIG_ALG,
            "key_id": key_id(public),
            "public_key": public,
            "signature": base64.b64encode(key.sign(transition_message(transition))).decode(),
        }
    signed = "signed with the checkpoint key" if signing_key else "unsigned: no checkpoint key is set"
    _append(
        db,
        event_type=content.TRANSITION_EVENT,
        summary=(
            f"The audit trail moves from format {newest} to format {CURRENT_HASH_VERSION} after event "
            f"#{head.seq}: from here on, events about an incident keep their content out of the chain "
            f"({signed}). Earlier events are unchanged."
        ),
        payload=transition,
        incident_id=None,
        actor_id=None,
        actor_label="system",
    )


def _to_record(event: AuditEvent) -> AuditEventRecord:
    return AuditEventRecord(
        id=event.id,
        seq=event.seq,
        event_type=event.event_type,
        created_at=event.created_at,
        incident_id=event.incident_id,
        actor_id=event.actor_id,
        actor_label=event.actor_label,
        summary=event.summary_text,
        payload=event.payload_data,
        prev_hash=event.prev_hash,
        hash=event.hash,
        hash_version=event.hash_version,
        salt=event.salt,
        body_hash=event.body_hash,
        hash_alg=event.hash_alg,
        content_mac=event.content_mac,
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
    # The chain is intact: now the content it holds as keyed hashes (brief
    # item H5) and the records behind the decisions (brief item H4).
    problems = content.check_content(db, events) + check_records(db, events)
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


def serialize_event(event: AuditEvent, db: Session | None = None) -> dict[str, Any]:
    """Everything needed to recompute the event's hash, plus who did it.

    `summary` and `payload` are as stored and hashed. A format 4 event about
    an incident also carries `content_mac` and its `content`, decrypted
    (null once the incident is erased, or if it cannot be read), which the
    standalone script checks against content_mac with the incident's key."""
    data = {
        "id": event.id,
        "seq": event.seq,
        "hash_version": event.hash_version,
        "hash_alg": event.hash_alg,
        "event_type": event.event_type,
        "created_at": canonical_timestamp(event.created_at),
        "incident_id": event.incident_id,
        "actor_id": event.actor_id,
        "actor_label": event.actor_label,
        "summary": event.summary_text,
        "payload": event.payload_data,
        "salt": event.salt,
        "prev_hash": event.prev_hash,
        "body_hash": event.body_hash,
        "hash": event.hash,
    }
    if event.hash_version >= 4:
        data["content_mac"] = event.content_mac
        if event.content_mac is not None:
            session = db if db is not None else object_session(event)
            data["content"] = content.stored_content(session, event) if session is not None else None
    return data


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
    public_keys: list[str] | None = None,
    timestamps: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """One incident's trail, verifiable on its own.

    `timeline` is for people. `events` holds this incident's events in full
    (with their salts); `chain` holds every link of the system-wide chain
    without content, so a verifier can recompute the whole chain and check
    that each of this incident's events sits in it unchanged, without
    seeing other incidents. Format 1 links of other incidents can only be
    checked for linkage, since their hash needs their content; their number
    is given. `checkpoint` is the newest signed checkpoint, if any;
    `public_keys` the current checkpoint key and those before a rotation;
    `timestamps` the first timestamped checkpoint to cover each event.
    services/audit_log_service.py adds the manifest, which completes it.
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
        "events": [serialize_event(e, db) for e in incident_events],
        "chain": [chain_link(e) for e in all_events],
        "format_1_links_without_content": sum(
            1 for e in all_events if e.hash_version == 1 and e.incident_id != incident_id
        ),
        **export_records(db, incident_id),
        "checkpoint": checkpoint,
        "timestamps": timestamps or [],
        "public_key": public_key,
        "public_keys": public_keys or [],
        "how_to_verify": VERIFY_HINT,
    }


def export_full_trail(
    db: Session,
    *,
    checkpoint: dict[str, Any] | None = None,
    public_key: str | None = None,
    public_keys: list[str] | None = None,
) -> dict[str, Any]:
    """The complete chain, oldest first, with a verification result taken at
    export time. Anyone can re-verify it offline from `events` alone.
    services/audit_log_service.py adds the manifest, which completes it."""
    events = list_all_events(db)
    return {
        "format": EXPORT_FORMAT,
        "scope": "full",
        "exported_at": datetime.now(UTC).isoformat(),
        "chain_integrity": _integrity(_verify(db, events)),
        "events": [serialize_event(e, db) for e in events],
        **export_records(db),
        "checkpoint": checkpoint,
        "public_key": public_key,
        "public_keys": public_keys or [],
        "how_to_verify": VERIFY_HINT,
    }
