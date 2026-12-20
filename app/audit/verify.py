from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .hashing import (
    GENESIS_HASH,
    HASH_ALGS,
    compute_body_hash_v2,
    compute_body_hash_v3,
    compute_body_hash_v4,
    compute_event_hash,
    compute_link_hash_v2,
    compute_link_hash_v3,
    compute_link_hash_v4,
)
from .jcs import canonicalize
from .models import AuditEventRecord

KNOWN_VERSIONS = (1, 2, 3, 4)
# The record that starts format 4 after older events (brief item H5).
TRANSITION_EVENT = "audit.transition"
TRANSITION_FORMAT = "corvin-audit-transition/1"
TRANSITION_SIGNED_FIELDS = ("format", "from_format", "to_format", "previous_seq", "previous_hash")


def transition_message(transition: dict[str, Any]) -> bytes:
    """The bytes a transition record's Ed25519 signature covers."""
    return canonicalize({field: transition[field] for field in TRANSITION_SIGNED_FIELDS})


def transition_problem(event: AuditEventRecord, previous_seq: int, previous_hash: str, previous_version: int):
    """Why `event` is not a valid transition from the events before it, or None."""
    if event.event_type != TRANSITION_EVENT:
        return (
            f"Event seq={event.seq} is the first format {event.hash_version} event after format "
            f"{previous_version} events, but it is not a transition record."
        )
    t = event.payload or {}
    expected = {
        "format": TRANSITION_FORMAT,
        "from_format": previous_version,
        "to_format": event.hash_version,
        "previous_seq": previous_seq,
        "previous_hash": previous_hash,
    }
    if any(t.get(k) != v for k, v in expected.items()):
        return f"The transition record seq={event.seq} does not describe the events before it."
    if "signature" in t:
        try:
            key = Ed25519PublicKey.from_public_bytes(base64.b64decode(t["public_key"]))
            key.verify(base64.b64decode(t["signature"]), transition_message(t))
        except (InvalidSignature, KeyError, ValueError, binascii.Error):
            return f"The transition record seq={event.seq} has an invalid signature."
    return None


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
    if event.hash_version >= 4:
        body_hash = compute_body_hash_v4(
            seq=event.seq,
            event_type=event.event_type,
            created_at=event.created_at,
            incident_id=event.incident_id,
            actor_id=event.actor_id,
            actor_label=event.actor_label,
            summary=event.summary,
            payload=event.payload,
            content_mac=event.content_mac,
            salt=event.salt or "",
        )
        return body_hash, compute_link_hash_v4(prev_hash=event.prev_hash, seq=event.seq, body_hash=body_hash)
    body, link = (
        (compute_body_hash_v2, compute_link_hash_v2)
        if event.hash_version == 2
        else (compute_body_hash_v3, compute_link_hash_v3)
    )
    body_hash = body(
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
    return body_hash, link(prev_hash=event.prev_hash, seq=event.seq, body_hash=body_hash)


def verify_chain(events: list[AuditEventRecord]) -> VerificationResult:
    """Recompute every hash in sequence and confirm it matches what's stored.

    Any edit, deletion, reordering, or insertion in the middle of the chain
    changes a `prev_hash` or a `hash` and is caught here. Each event is
    checked by the formula of its own `hash_version`. Versions never go
    down: an older format is accepted only before the first event of a
    newer one, so nobody can append events in a format that protects less
    (format 1 leaves the actor's name and the sequence number out).

    The first format 4 event after older ones must be the transition record
    that names the last of them (and, if signed, carries a valid signature).

    Deleting the newest events leaves a valid shorter chain; the chain head
    (service.verify_full_trail) and signed checkpoints catch that.
    """
    expected_prev = GENESIS_HASH
    previous_seq: int | None = None
    newest_version = 1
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
        if event.hash_version not in KNOWN_VERSIONS:
            return broken(f"Event seq={event.seq} has unknown hash format {event.hash_version!r}.")
        if event.hash_version < newest_version:
            return broken(
                f"Event seq={event.seq} uses hash format {event.hash_version} after a format "
                f"{newest_version} event; an older format is only valid for events written before the "
                "upgrade."
            )
        if event.hash_version >= 4 and newest_version < 4 and previous_seq is not None:
            problem = transition_problem(event, previous_seq, expected_prev, newest_version)
            if problem:
                return broken(problem)
        if event.hash_version < 4 and event.content_mac is not None:
            return broken(
                f"Event seq={event.seq} is format {event.hash_version}, which keeps no content out."
            )
        newest_version = event.hash_version
        if event.hash_version >= 3 and event.hash_alg not in HASH_ALGS:
            return broken(f"Event seq={event.seq} names an unknown hash algorithm {event.hash_alg!r}.")
        if event.hash_version < 3 and event.hash_alg is not None:
            return broken(
                f"Event seq={event.seq} is format {event.hash_version}, which names no algorithm, but "
                f"records {event.hash_alg!r}."
            )

        try:
            body_hash, recomputed = _recompute(event)
        except (TypeError, ValueError) as exc:
            return broken(f"Event seq={event.seq} cannot be canonicalized: {exc}.")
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
