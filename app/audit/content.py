"""Incident content kept out of the audit chain (brief item H5).

The audit table is append-only, so anything written into an event stays
there for good. From format 4 on, an event about an incident therefore
holds no content of its own:

- its summary and payload are encrypted with AES-256-GCM under the
  incident's content key and stored in audit_content, one row per event;
- the event stores "" and {} instead, plus the keyed hash of the content
      content_mac = HMAC-SHA-256(incident hash key, JCS({"format": "corvin-audit-content/1",
                    "seq", "incident_id", "summary", "payload"}))
  which the event's chain hash covers.

Both keys of an incident live in incident_keys (IncidentKey). Erasing the
incident deletes that row and the incident's content rows: the chain still
verifies, nothing can decrypt the content, and the keyed hashes left in the
chain cannot confirm a guess at it. Verification checks every other
incident's content against its keyed hash, so changing, moving or deleting
a content row is reported.

Events that stay readable in the chain: those about no incident (accounts,
settings, verifications), the record commitments (keyed hashes only), the
erasure records (which must say what was erased and why) and the format
transition record.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models.audit_event import AuditContent
from ..models.incident import Incident
from ..models.incident_key import IncidentKey
from .jcs import canonicalize

CONTENT_FORMAT = "corvin-audit-content/1"
ERASED_EVENT = "incident.erased"
TRANSITION_EVENT = "audit.transition"
COMMIT_EVENT = "records.committed"  # records.py; repeated so neither imports the other
EXPORT_EVENT = "audit.exported"
# Incident events that keep their content in the chain. Who took a copy of an
# incident's trail must outlast its erasure, and says nothing about the incident.
CLEAR_EVENTS = frozenset({COMMIT_EVENT, ERASED_EVENT, TRANSITION_EVENT, EXPORT_EVENT})
ERASED_SUMMARY = "(erased with the incident)"  # the standalone verifier expects these words
UNREADABLE_SUMMARY = "(this content cannot be read: it was changed outside Corvin; verify the trail)"


class IncidentErased(Exception):
    """The incident was erased: nothing more is written about it."""


def carries_content(event_type: str, incident_id: str | None) -> bool:
    """Whether a new event keeps its content out of the chain."""
    return incident_id is not None and event_type not in CLEAR_EVENTS


# --- keys ------------------------------------------------------------------------------


def key_row(db: Session, incident_id: str, *, create: bool = False) -> IncidentKey | None:
    """The incident's keys, made on first use when `create`. Refuses to make
    new keys for an erased incident."""
    row = db.get(IncidentKey, incident_id)
    if create:
        if row is None:
            incident = db.get(Incident, incident_id)
            if incident is not None and incident.erased_at is not None:
                raise IncidentErased(f"Incident {incident_id} was erased")
            row = IncidentKey(incident_id=incident_id, hash_key=secrets.token_bytes(32).hex())
            db.add(row)
        if row.content_key is None:  # a row made before migration 0020
            row.content_key = secrets.token_bytes(32).hex()
        db.flush()
    return row


# --- the formulas ----------------------------------------------------------------------


def content_mac(hash_key: bytes, *, seq: int, incident_id: str, summary: str, payload: dict) -> str:
    message = canonicalize(
        {
            "format": CONTENT_FORMAT,
            "seq": seq,
            "incident_id": incident_id,
            "summary": summary,
            "payload": payload,
        }
    )
    return hmac.new(hash_key, message, hashlib.sha256).hexdigest()


def _aad(seq: int, incident_id: str) -> bytes:
    # Binds the ciphertext to its event: a row copied to another event fails to decrypt.
    return f"{CONTENT_FORMAT}|{seq}|{incident_id}".encode()


def seal(content_key: bytes, *, seq: int, incident_id: str, summary: str, payload: dict) -> tuple[str, str]:
    """(nonce hex, ciphertext base64) of the event's content."""
    nonce = secrets.token_bytes(12)
    plaintext = canonicalize({"summary": summary, "payload": payload})
    ciphertext = AESGCM(content_key).encrypt(nonce, plaintext, _aad(seq, incident_id))
    return nonce.hex(), base64.b64encode(ciphertext).decode()


def unseal(content_key: bytes, row: AuditContent) -> dict[str, Any]:
    """The content of one row; ValueError when it does not decrypt (changed,
    moved to another event, or under another key)."""
    try:
        plaintext = AESGCM(content_key).decrypt(
            bytes.fromhex(row.nonce),
            base64.b64decode(row.ciphertext, validate=True),
            _aad(row.seq, row.incident_id),
        )
        content = json.loads(plaintext)
    except (InvalidTag, ValueError, binascii.Error) as exc:
        raise ValueError(f"the content of event #{row.seq} cannot be decrypted") from exc
    return {"summary": content["summary"], "payload": content["payload"]}


# --- writing and reading ---------------------------------------------------------------


def seal_content(
    db: Session, *, seq: int, incident_id: str, summary: str, payload: dict
) -> tuple[str, AuditContent]:
    """The keyed hash for event `seq` and its encrypted content row, to add
    once the event is written. IncidentErased for an erased incident."""
    keys = key_row(db, incident_id, create=True)
    nonce, ciphertext = seal(
        bytes.fromhex(keys.content_key), seq=seq, incident_id=incident_id, summary=summary, payload=payload
    )
    mac = content_mac(
        bytes.fromhex(keys.hash_key), seq=seq, incident_id=incident_id, summary=summary, payload=payload
    )
    return mac, AuditContent(seq=seq, incident_id=incident_id, nonce=nonce, ciphertext=ciphertext)


def stored_content(db: Session, event: Any) -> dict[str, Any] | None:
    """The decrypted content of a format 4 event, or None when its incident
    was erased or the content cannot be read (verification says why)."""
    keys = db.get(IncidentKey, event.incident_id)
    row = db.get(AuditContent, event.seq)
    if keys is None or keys.content_key is None or row is None:
        return None
    try:
        return unseal(bytes.fromhex(keys.content_key), row)
    except ValueError:
        return None


def read_content(db: Session | None, event: Any) -> dict[str, Any]:
    """The content of a format 4 event for people: decrypted, or a note that
    its incident was erased or that it cannot be read. Never raises, so a
    page still shows the rest of the trail."""
    found = stored_content(db, event) if db is not None else None
    if found is not None:
        return found
    incident = db.get(Incident, event.incident_id) if db is not None else None
    erased = incident is not None and incident.erased_at is not None
    return {"summary": ERASED_SUMMARY if erased else UNREADABLE_SUMMARY, "payload": {}}


def erased_incidents(events: list[Any]) -> set[str]:
    """The incidents the trail records as erased."""
    return {e.incident_id for e in events if e.event_type == ERASED_EVENT and e.incident_id}


def matching_seqs(db: Session, term: str) -> list[int]:
    """The format 4 events whose summary contains `term` (any case), for the
    Audit page search. Decrypts every stored summary: the database cannot
    search ciphertext."""
    term = term.casefold()
    keys = {row.incident_id: row for row in db.scalars(select(IncidentKey))}
    found = []
    for row in db.scalars(select(AuditContent)):
        key = keys.get(row.incident_id)
        if key is None or key.content_key is None:
            continue
        try:
            summary = unseal(bytes.fromhex(key.content_key), row)["summary"]
        except ValueError:
            continue  # verification reports it
        if term in summary.casefold():
            found.append(row.seq)
    return found


# --- verification ----------------------------------------------------------------------


def check_content(db: Session, events: list[Any]) -> list[str]:
    """Check the stored content of every format 4 incident event against the
    keyed hash its event committed. Incidents the trail records as erased
    are skipped: their keys and content are gone by design."""
    erased = erased_incidents(events)
    keys = {row.incident_id: row for row in db.scalars(select(IncidentKey))}
    rows = {row.seq: row for row in db.scalars(select(AuditContent))}
    problems: list[str] = []
    missing_keys: set[str] = set()
    for event in events:
        if event.content_mac is None or event.incident_id in erased:
            continue
        key = keys.get(event.incident_id)
        if key is None or key.content_key is None:
            if event.incident_id not in missing_keys:
                missing_keys.add(event.incident_id)
                problems.append(
                    f"incident {event.incident_id}: its keys are missing, but the trail records no erasure: "
                    "they were deleted outside Corvin"
                )
            continue
        row = rows.get(event.seq)
        if row is None:
            problems.append(f"the content of event #{event.seq} is missing: it was deleted outside Corvin")
            continue
        if row.incident_id != event.incident_id:
            problems.append(
                f"the content of event #{event.seq} names another incident: changed outside Corvin"
            )
            continue
        try:
            content = unseal(bytes.fromhex(key.content_key), row)
        except ValueError as exc:
            problems.append(f"{exc}: it was changed outside Corvin")
            continue
        recomputed = content_mac(
            bytes.fromhex(key.hash_key), seq=event.seq, incident_id=event.incident_id, **content
        )
        if not hmac.compare_digest(recomputed, event.content_mac):
            problems.append(
                f"the content of event #{event.seq} differs from what the chain committed: "
                "it was changed outside Corvin"
            )
    return problems
