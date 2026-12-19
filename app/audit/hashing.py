"""Hash-chaining primitives for the tamper-evident audit trail.

Pure functions, no database or web dependencies: each event's hash is a
deterministic digest of its own fields plus the previous event's hash, so
altering or removing any past event breaks every hash after it. This module
only computes and checks digests; `service.py` wires it to the database.

Four formats exist, recorded per event in `hash_version` (and, from format
3, the hash algorithm in `hash_alg`):

- Format 1 (events written before format 2 existed): one SHA-256 over the
  previous hash and the event's fields. The actor's name and the sequence
  number are not covered. Kept only so those events still verify.
- Format 2: a salted body hash over sorted-key JSON (Python's json.dumps,
  ASCII escapes, str() for anything else) and a chain link
      hash = SHA-256("corvin-audit-v2|" + prev_hash + "|" + seq + "|" + body_hash)
  Kept so events written in format 2 still verify.
- Format 3 (every new event, brief item M1): the same fields, canonicalized
  with RFC 8785 (`jcs.py`), and the format and algorithm named inside what
  is hashed:
      body_hash = SHA-256(JCS({"format": "corvin-audit/3", "hash_alg": "sha-256",
                  seq, event_type, created_at, incident_id, actor_id,
                  actor_label, summary, payload, salt}))
      hash      = SHA-256(JCS({"format": "corvin-audit-link/3", "hash_alg": "sha-256",
                  prev_hash, seq, body_hash}))
  Hex digests are lowercase; created_at is UTC ISO 8601 with "+00:00".
- Format 4 (every new event, brief item H5): format 3 with "corvin-audit/4"
  and "corvin-audit-link/4", and one more field in the body, content_mac.
  An event about an incident keeps its summary and payload out of the
  event: it stores "" and {} and the keyed hash of its content,
      content_mac = HMAC-SHA-256(incident hash key, JCS({"format": "corvin-audit-content/1",
                    seq, incident_id, summary, payload}))
  with the content itself encrypted in a separate store (`content.py`).
  Other events (no incident, record commitments, erasures, transitions)
  keep their summary and payload and have content_mac null. The first
  format 4 event after older ones is an `audit.transition` record
  (`service.py`).

From format 2 on, the chain can be checked from (seq, prev_hash, body_hash,
hash) alone, so one incident's export can carry the whole chain without the
content of other incidents' events. The random 16-byte salt stops anyone
holding such an export from confirming a guess at another event's content.

scripts/verify_audit_export.py repeats these formulas with the standard
library only, and scripts/check_audit_vectors.mjs repeats format 3 in
JavaScript against tests/fixtures/audit_vectors.json; tests run both.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from .jcs import canonicalize

GENESIS_HASH = "0" * 64
CURRENT_HASH_VERSION = 4
LINK_PREFIX = "corvin-audit-v2"
# Format 3 names its algorithm in every record. One is supported so far.
HASH_ALG = "sha-256"
HASH_ALGS = {HASH_ALG}
BODY_FORMAT_V3 = "corvin-audit/3"
LINK_FORMAT_V3 = "corvin-audit-link/3"
BODY_FORMAT_V4 = "corvin-audit/4"
LINK_FORMAT_V4 = "corvin-audit-link/4"


def canonical_json(data: dict[str, Any]) -> str:
    """The serialization of formats 1 and 2 (and checkpoint format 1). New
    records use RFC 8785 (`jcs.canonicalize`) instead."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)


def canonical_timestamp(dt: datetime) -> str:
    """Canonicalize to a UTC ISO-8601 string before hashing.

    Some storage backends (notably SQLite, used in tests; production
    runs Postgres) don't round-trip a timezone-aware datetime's tzinfo, so
    a value read back from the database can come back naive even though it
    was written as UTC. Rather than let the hash depend on a Python
    tzinfo object's identity, every timestamp is normalized the same way
    before hashing: naive is assumed to already be UTC (true for every
    timestamp this app writes), aware is converted to UTC.
    """
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat()


def compute_event_hash(
    *,
    prev_hash: str,
    event_type: str,
    created_at: datetime,
    incident_id: str | None,
    actor_id: str | None,
    summary: str,
    payload: dict[str, Any],
) -> str:
    body = canonical_json(
        {
            "prev_hash": prev_hash,
            "event_type": event_type,
            "created_at": canonical_timestamp(created_at),
            "incident_id": incident_id,
            "actor_id": actor_id,
            "summary": summary,
            "payload": payload,
        }
    )
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_body_hash_v2(
    *,
    seq: int,
    event_type: str,
    created_at: datetime,
    incident_id: str | None,
    actor_id: str | None,
    actor_label: str,
    summary: str,
    payload: dict[str, Any],
    salt: str,
) -> str:
    """Format 2: the digest of everything the event says, salted."""
    return _sha256(
        canonical_json(
            {
                "version": 2,
                "seq": seq,
                "event_type": event_type,
                "created_at": canonical_timestamp(created_at),
                "incident_id": incident_id,
                "actor_id": actor_id,
                "actor_label": actor_label,
                "summary": summary,
                "payload": payload,
                "salt": salt,
            }
        )
    )


def compute_link_hash_v2(*, prev_hash: str, seq: int, body_hash: str) -> str:
    """Format 2: the chain link, checkable without the event's content."""
    return _sha256(f"{LINK_PREFIX}|{prev_hash}|{seq}|{body_hash}")


def compute_body_hash_v3(
    *,
    seq: int,
    event_type: str,
    created_at: datetime,
    incident_id: str | None,
    actor_id: str | None,
    actor_label: str,
    summary: str,
    payload: dict[str, Any],
    salt: str,
) -> str:
    """Format 3: the digest of everything the event says, salted, in RFC
    8785 form. Raises ValueError or TypeError for a payload RFC 8785 cannot
    carry."""
    body = {
        "format": BODY_FORMAT_V3,
        "hash_alg": HASH_ALG,
        "seq": seq,
        "event_type": event_type,
        "created_at": canonical_timestamp(created_at),
        "incident_id": incident_id,
        "actor_id": actor_id,
        "actor_label": actor_label,
        "summary": summary,
        "payload": payload,
        "salt": salt,
    }
    return hashlib.sha256(canonicalize(body)).hexdigest()


def compute_link_hash_v3(
    *, prev_hash: str, seq: int, body_hash: str, link_format: str = LINK_FORMAT_V3
) -> str:
    """Format 3: the chain link, checkable without the event's content."""
    link = {
        "format": link_format,
        "hash_alg": HASH_ALG,
        "prev_hash": prev_hash,
        "seq": seq,
        "body_hash": body_hash,
    }
    return hashlib.sha256(canonicalize(link)).hexdigest()


def compute_body_hash_v4(
    *,
    seq: int,
    event_type: str,
    created_at: datetime,
    incident_id: str | None,
    actor_id: str | None,
    actor_label: str,
    summary: str,
    payload: dict[str, Any],
    content_mac: str | None,
    salt: str,
) -> str:
    """Format 4: format 3's body plus the keyed hash of content kept out of
    the event (None when the event keeps its content)."""
    body = {
        "format": BODY_FORMAT_V4,
        "hash_alg": HASH_ALG,
        "seq": seq,
        "event_type": event_type,
        "created_at": canonical_timestamp(created_at),
        "incident_id": incident_id,
        "actor_id": actor_id,
        "actor_label": actor_label,
        "summary": summary,
        "payload": payload,
        "content_mac": content_mac,
        "salt": salt,
    }
    return hashlib.sha256(canonicalize(body)).hexdigest()


def compute_link_hash_v4(*, prev_hash: str, seq: int, body_hash: str) -> str:
    """Format 4: the chain link, as format 3 with its own format name."""
    return compute_link_hash_v3(prev_hash=prev_hash, seq=seq, body_hash=body_hash, link_format=LINK_FORMAT_V4)
