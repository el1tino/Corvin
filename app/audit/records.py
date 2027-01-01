"""Commit the records behind decisions to the audit chain (brief item H4).

Audit events say what people did, but the decisions rest on rows that live
outside the chain: an incident's facts, raw alert and times, the snapshots
a classification run decided on, drafts and second-person checks. Without
this module a direct database edit to those rows would still verify.

How it works:

- A session hook notes every insert, change or delete of a committed
  record during a transaction. Just before the transaction commits, it
  appends one `records.committed` event per incident, listing each record
  it touched with an HMAC-SHA-256 per field, keyed with the incident's own
  secret (IncidentKey). The values themselves never enter the trail.
- Every ORM write goes through the hook, so the app cannot forget to
  commit a record. A raw SQL write bypasses it, which is the point.
- Verification recomputes the field hashes from the database and compares
  them with the newest commitment of each record. A difference, a record
  the trail never saw, or a committed record that is gone fails it and
  names the record and the field.

    mac = HMAC-SHA-256(incident key, JCS({"format": "corvin-record/1",
                       "type": ..., "id": ..., "field": ..., "value": ...}))

Values are the database's own representation, read back after the flush:
timestamps as UTC ISO 8601 strings, enums as their value, JSON as stored.
A column added later is checked from the next change of each record. A
migration that rewrites a committed column must commit the records again
(commit_records), or verification will report them.
"""

from __future__ import annotations

import hashlib
import hmac
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import date, datetime
from enum import Enum
from typing import Any

from sqlalchemy import event, inspect, select
from sqlalchemy.orm import Session

from ..models.approval import Approval
from ..models.audit_event import AuditEvent
from ..models.classification import ClassificationRun
from ..models.draft import Draft
from ..models.incident import Incident
from ..models.incident_key import IncidentKey
from . import content as _content  # a module import: content imports the models, which import this
from .hashing import canonical_timestamp
from .jcs import canonicalize

RECORD_FORMAT = "corvin-record/1"
MAC_ALG = "hmac-sha-256"
COMMIT_EVENT = "records.committed"


@dataclass(frozen=True)
class RecordType:
    name: str  # in the trail and exports
    label: str  # in messages
    model: Any  # the ORM class


RECORD_TYPES = (
    RecordType("incident", "incident", Incident),
    RecordType("classification_run", "classification run", ClassificationRun),
    RecordType("draft", "draft", Draft),
    RecordType("approval", "second-person check", Approval),
)
_BY_MODEL = {t.model: t for t in RECORD_TYPES}
LABELS = {t.name: t.label for t in RECORD_TYPES}

_PENDING = "corvin_records_pending"
_BUSY = "corvin_records_committing"


def incident_of(obj: Any) -> str | None:
    """The incident a record belongs to; None for a check with no incident
    (a settings change), which is not committed here."""
    return obj.id if isinstance(obj, Incident) else obj.incident_id


def _json_value(value: Any) -> Any:
    if isinstance(value, datetime):
        return canonical_timestamp(value)
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, tuple):
        return list(value)
    return value


def field_values(obj: Any) -> dict[str, Any]:
    """Every column of the record, as JSON values."""
    return {attr.key: _json_value(getattr(obj, attr.key)) for attr in inspect(type(obj)).column_attrs}


def field_mac(key: bytes, record_type: str, record_id: str, field: str, value: Any) -> str:
    message = canonicalize(
        {"format": RECORD_FORMAT, "type": record_type, "id": record_id, "field": field, "value": value}
    )
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def commit_records(
    db: Session, incident_id: str, records: Iterable[Any], deleted: Iterable[tuple[str, str]] = ()
) -> AuditEvent | None:
    """Append one event committing `records` (ORM objects, as stored) and
    the `deleted` (type, id) pairs of one incident."""
    _, key = _content.writing_keys(db, incident_id)
    entries = []
    for obj in sorted(records, key=lambda o: (_BY_MODEL[type(o)].name, o.id)):
        name = _BY_MODEL[type(obj)].name
        fields = {f: field_mac(key, name, obj.id, f, v) for f, v in sorted(field_values(obj).items())}
        entries.append({"type": name, "id": obj.id, "fields": fields})
    entries += [{"type": name, "id": record_id, "deleted": True} for name, record_id in sorted(deleted)]
    if not entries:
        return None
    from .service import append_event  # service imports nothing from here; avoids a cycle at import

    kinds = sorted({LABELS[e["type"]] for e in entries})
    return append_event(
        db,
        event_type=COMMIT_EVENT,
        summary=f"Committed {len(entries)} record(s) to the trail: {', '.join(kinds)}",
        payload={"format": RECORD_FORMAT, "mac_alg": MAC_ALG, "records": entries},
        incident_id=incident_id,
    )


def commit_existing(db: Session) -> int:
    """Commit every record once, when the schema gets commitments and the
    database already holds records (the first start after migration 0019).
    Does nothing once any commitment exists or when there are no records."""
    if db.scalar(select(AuditEvent.id).where(AuditEvent.event_type == COMMIT_EVENT).limit(1)):
        return 0
    by_incident: dict[str, list[Any]] = defaultdict(list)
    for record_type in RECORD_TYPES:
        stored: Iterable[Any] = db.scalars(select(record_type.model))
        for obj in stored:
            if (incident_id := incident_of(obj)) is not None:
                by_incident[incident_id].append(obj)
    for incident_id in sorted(by_incident):
        commit_records(db, incident_id, by_incident[incident_id])
    return sum(len(v) for v in by_incident.values())


# --- the session hook ------------------------------------------------------------------


def _note_changes(session: Session, _flush_context, _instances) -> None:
    pending = session.info.setdefault(_PENDING, {})
    for obj in session.new:
        if type(obj) in _BY_MODEL:
            pending[id(obj)] = obj
    for obj in session.dirty:
        if type(obj) in _BY_MODEL and session.is_modified(obj, include_collections=False):
            pending[id(obj)] = obj
    for obj in session.deleted:
        if type(obj) in _BY_MODEL:
            pending[id(obj)] = obj


def _commit_pending(session: Session) -> None:
    if session.info.get(_BUSY):
        return
    session.flush()
    pending = session.info.pop(_PENDING, None)
    if not pending:
        return
    session.info[_BUSY] = True
    try:
        changed: dict[str, list[Any]] = defaultdict(list)
        gone: dict[str, list[tuple[str, str]]] = defaultdict(list)
        for obj in pending.values():
            state = inspect(obj)
            if state.transient or state.pending:
                continue  # never written
            incident_id = incident_of(obj)
            if incident_id is None or _erased(session, incident_id):
                continue  # an erased incident is committed no more (brief item H5)
            if state.was_deleted or state.deleted:
                gone[incident_id].append((_BY_MODEL[type(obj)].name, obj.id))
            else:
                session.refresh(obj)  # commit what the database holds, as verification will read it
                changed[incident_id].append(obj)
        for incident_id in sorted(changed.keys() | gone.keys()):
            commit_records(session, incident_id, changed[incident_id], gone[incident_id])
        session.flush()
    finally:
        session.info.pop(_BUSY, None)


def _erased(session: Session, incident_id: str) -> bool:
    incident = session.get(Incident, incident_id)
    return incident is not None and incident.erased_at is not None


def _forget_pending(session: Session, *_args) -> None:
    session.info.pop(_PENDING, None)


event.listen(Session, "before_flush", _note_changes)
event.listen(Session, "before_commit", _commit_pending)
event.listen(Session, "after_soft_rollback", _forget_pending)


# --- verification ----------------------------------------------------------------------


def latest_commitments(events: list[Any]) -> dict[tuple[str, str], tuple[int, dict, str | None]]:
    """(type, id) -> (seq, entry, incident id) of the newest commitment."""
    latest: dict[tuple[str, str], tuple[int, dict, str | None]] = {}
    for e in events:
        if e.event_type == COMMIT_EVENT:
            for entry in (e.payload or {}).get("records", []):
                latest[(entry["type"], entry["id"])] = (e.seq, entry, e.incident_id)
    return latest


def compare(
    latest: dict[tuple[str, str], tuple[int, dict, str | None]],
    rows: dict[tuple[str, str], dict[str, Any]],
    keys: dict[str, bytes],
) -> list[str]:
    """What differs between the newest commitments and the records as stored.
    `rows` maps (type, id) to the record's field values."""
    problems = []
    for (name, record_id), values in rows.items():
        what = f"{LABELS.get(name, name)} {record_id}"
        committed = latest.get((name, record_id))
        if committed is None:
            problems.append(f"{what} is not in the audit trail: it was written outside Corvin")
            continue
        seq, entry, incident_id = committed
        if entry.get("deleted"):
            problems.append(f"{what} exists, but event #{seq} recorded it as deleted")
            continue
        key = keys.get(incident_id or "")
        if key is None:
            problems.append(f"{what}: the hash key of incident {incident_id} is missing")
            continue
        differ = [
            field
            for field, mac in entry["fields"].items()
            if field not in values
            or not hmac.compare_digest(field_mac(key, name, record_id, field, values[field]), mac)
        ]
        if differ:
            problems.append(f"{what}: {', '.join(differ)} differ from what event #{seq} committed")
    for (name, record_id), (seq, entry, _) in latest.items():
        if (name, record_id) not in rows and not entry.get("deleted"):
            problems.append(
                f"{LABELS.get(name, name)} {record_id}, committed by event #{seq}, is missing: "
                "it was deleted outside Corvin"
            )
    return problems


def stored_records(db: Session, incident_id: str | None = None) -> dict[tuple[str, str], Any]:
    """The committed records as the database holds them now (all, or one incident's)."""
    rows: dict[tuple[str, str], Any] = {}
    for record_type in RECORD_TYPES:
        query = select(record_type.model).execution_options(populate_existing=True)
        if incident_id is not None:
            column = record_type.model.id if record_type.model is Incident else record_type.model.incident_id
            query = query.where(column == incident_id)
        stored: Iterable[Any] = db.scalars(query)
        for obj in stored:
            if incident_of(obj) is not None:
                rows[(record_type.name, obj.id)] = obj
    return rows


def stored_keys(db: Session, incident_id: str | None = None) -> dict[str, bytes]:
    query = select(IncidentKey)
    if incident_id is not None:
        query = query.where(IncidentKey.incident_id == incident_id)
    return {row.incident_id: bytes.fromhex(row.hash_key) for row in db.scalars(query)}


def check_records(db: Session, events: list[Any]) -> list[str]:
    """Compare every committed record with the database. The records of an
    incident the trail records as erased are skipped: erasing it cleared
    their text and destroyed the key of their commitments (brief item H5)."""
    erased = _content.erased_incidents(events)
    try:
        stored = stored_records(db)
        rows = {ref: field_values(obj) for ref, obj in stored.items() if incident_of(obj) not in erased}
    except (LookupError, ValueError, TypeError) as exc:
        # A value written outside Corvin that the app cannot even load (an
        # unknown status, a malformed date): that alone fails verification.
        db.rollback()
        return [f"the committed records could not be read, so one was changed outside Corvin: {exc}"]
    latest = {ref: c for ref, c in latest_commitments(events).items() if c[2] not in erased}
    return compare(latest, rows, stored_keys(db))


def export_records(db: Session, incident_id: str | None = None) -> dict[str, Any]:
    """The records and keys an export carries, so the standalone script can
    recompute the commitments. The keys are secrets: an export holds them,
    and the content they protect, only for the incidents it covers."""
    rows = stored_records(db, incident_id)
    return {
        "records": [
            {"type": name, "id": record_id, "incident_id": incident_of(obj), "fields": field_values(obj)}
            for (name, record_id), obj in sorted(rows.items())
        ],
        "record_keys": {k: v.hex() for k, v in sorted(stored_keys(db, incident_id).items())},
    }
