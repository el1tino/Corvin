from __future__ import annotations

from dataclasses import dataclass

from .hashing import GENESIS_HASH, compute_body_hash_v2, compute_event_hash, compute_link_hash_v2
from .models import AuditEventRecord


@dataclass
class VerificationResult:
    ok: bool
    events_checked: int
    first_broken_seq: int | None = None
    detail: str = ""


def _recompute(event: AuditEventRecord) -> tuple[str | None, str]:
    """(recomputed body hash or None for format 1, recomputed chain hash)."""
    if event.hash_version == 1:
        return None, compute_event_hash(
            prev_hash=event.prev_hash,
            event_type=event.event_type,
            created_at=event.created_at,
            incident_id=event.incident_id,
            actor_id=event.actor_id,
            summary=event.summary,
            payload=event.payload,
        )
    body_hash = compute_body_hash_v2(
        seq=event.seq,
        event_type=event.event_type,
        created_at=event.created_at,
        incident_id=event.incident_id,
        actor_id=event.actor_id,
        actor_label=event.actor_label,
        summary=event.summary,
        payload=event.payload,
        salt=event.salt or "",
    )
    return body_hash, compute_link_hash_v2(prev_hash=event.prev_hash, seq=event.seq, body_hash=body_hash)


def verify_chain(events: list[AuditEventRecord]) -> VerificationResult:
    """Recompute every hash in sequence and confirm it matches what's stored.

    Any edit, deletion, reordering, or insertion in the middle of the chain
    changes a `prev_hash` or a `hash` and is caught here. Each event is
    checked by the formula of its own `hash_version`; format 1 is accepted
    only before the first format 2 event, so nobody can append old-format
    events that leave the actor's name and the sequence number unprotected.

    Deleting the newest events leaves a valid shorter chain; the chain head
    (service.verify_full_trail) and signed checkpoints catch that.
    """
    expected_prev = GENESIS_HASH
    previous_seq: int | None = None
    seen_format_2 = False
    for event in events:

        def broken(detail: str, event: AuditEventRecord = event) -> VerificationResult:
            return VerificationResult(
                ok=False, events_checked=event.seq, first_broken_seq=event.seq, detail=detail
            )

        if previous_seq is not None and event.seq != previous_seq + 1:
            return broken(
                f"Event seq={event.seq} follows seq={previous_seq}; events are missing or out of order."
            )
        if event.prev_hash != expected_prev:
            return broken(
                f"Event seq={event.seq} records prev_hash={event.prev_hash!r} but the "
                f"preceding event's hash was {expected_prev!r}; chain is broken or reordered."
            )
        if event.hash_version not in (1, 2):
            return broken(f"Event seq={event.seq} has unknown hash format {event.hash_version!r}.")
        if event.hash_version == 1 and seen_format_2:
            return broken(
                f"Event seq={event.seq} uses hash format 1 after a format 2 event; format 1 is only "
                "valid for events written before the upgrade."
            )
        seen_format_2 = seen_format_2 or event.hash_version == 2

        body_hash, recomputed = _recompute(event)
        if body_hash is not None and body_hash != event.body_hash:
            return broken(
                f"Event seq={event.seq} stored body hash={event.body_hash!r} does not match its "
                f"recomputed body hash={body_hash!r}; its contents were altered after logging."
            )
        if recomputed != event.hash:
            return broken(
                f"Event seq={event.seq} stored hash={event.hash!r} does not match "
                f"recomputed hash={recomputed!r}; its contents were altered after logging."
            )
        expected_prev = event.hash
        previous_seq = event.seq

    return VerificationResult(ok=True, events_checked=len(events))
