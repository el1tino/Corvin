"""The whole audit trail, for the Audit page and its API: browsing every event
(including the ones that belong to no incident, such as account and settings
changes), verifying the full hash chain on demand, exporting it, and issuing
signed checkpoints.

Verification, checkpoints and exports are themselves recorded, so the trail
shows who checked it or took a copy, when, and what they found or took.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import ColumnElement, func, or_, select, true
from sqlalchemy.orm import Session

from ..audit import content
from ..audit import service as audit_service
from ..audit.checkpoint import key_id
from ..audit.content import EXPORT_EVENT
from ..audit.hashing import GENESIS_HASH
from ..audit.manifest import claims_of, unsigned_manifest
from ..audit.service import append_event, verify_full_trail
from ..audit.signer import SignerError, public_keys, signer_for
from ..audit.timestamp import TimestampConfigError, TimestampError, authority_for
from ..audit.verify import VerificationResult
from ..config import Settings
from ..models import AuditEvent, User
from . import permissions
from .permissions import Action

logger = logging.getLogger("corvin.audit")

PAGE_SIZE = 100
MAX_QUERY_LENGTH = 200

# What the filter tabs mean, by event-type prefix.
KINDS: dict[str, tuple[str, tuple[str, ...]]] = {
    # What the Audit page opens on: everything but the record commitments,
    # which are half the trail and say nothing to a reader.
    "activity": ("Activity", ()),
    "incidents": ("Incidents", ("incident.", "classification.", "draft.", "reminder.")),
    "accounts": ("Accounts", ("user.",)),
    "settings": ("Settings", ("config.", "rules.")),
    "verifications": ("Verifications", ("audit.verified", "audit.checkpoint", "audit.transition")),
    # Who took a copy of what, and when (brief item M6).
    "exports": ("Exports", ("audit.exported", "draft.exported", "breaches.exported")),
    # The keyed hashes committing incidents, classification runs, drafts
    # and checks to the chain (brief item H4).
    "records": ("Record commitments", ("records.",)),
    "all": ("Everything", ()),
}
DEFAULT_KIND = "all"
PAGE_KIND = "activity"

# The daily check from another host (scripts/daily_verify.py). It has a token,
# not an account.
VERIFIER_LABEL = "independent verifier"


@dataclass(frozen=True)
class AuditPage:
    events: list[AuditEvent]
    number: int
    pages: int
    total: int
    size: int = PAGE_SIZE

    @property
    def first_item(self) -> int:
        return (self.number - 1) * self.size + 1 if self.total else 0

    @property
    def last_item(self) -> int:
        return min(self.number * self.size, self.total)


def normalize_kind(kind: str | None, default: str = DEFAULT_KIND) -> str:
    return kind if kind in KINDS else default


def filter_clause(db: Session, kind: str, query: str) -> ColumnElement[bool]:
    clauses = []
    kind = normalize_kind(kind)
    prefixes = KINDS[kind][1]
    if kind == "activity":
        clauses.append(~AuditEvent.event_type.startswith("records.", autoescape=True))
    if prefixes:
        clauses.append(or_(*(AuditEvent.event_type.startswith(p, autoescape=True) for p in prefixes)))
    term = query.strip()[:MAX_QUERY_LENGTH]
    if term:
        clauses.append(
            or_(
                AuditEvent.summary_text.icontains(term, autoescape=True),
                # Summaries kept out of the chain are encrypted (brief item H5).
                AuditEvent.seq.in_(content.matching_seqs(db, term)),
                AuditEvent.actor_label.icontains(term, autoescape=True),
                AuditEvent.event_type.icontains(term, autoescape=True),
                AuditEvent.incident_id == term,
                AuditEvent.hash == term,
            )
        )
    if not clauses:
        return true()
    return clauses[0] if len(clauses) == 1 else clauses[0] & clauses[1]


def count_events(db: Session, kind: str = DEFAULT_KIND, query: str = "") -> int:
    stmt = select(func.count()).select_from(AuditEvent).where(filter_clause(db, kind, query))
    return db.scalar(stmt) or 0


def list_events(
    db: Session, kind: str = DEFAULT_KIND, query: str = "", *, limit: int = PAGE_SIZE, offset: int = 0
) -> list[AuditEvent]:
    """Newest first; only the requested slice is loaded."""
    stmt = (
        select(AuditEvent)
        .where(filter_clause(db, kind, query))
        .order_by(AuditEvent.seq.desc())
        .limit(limit)
        .offset(offset)
    )
    return list(db.execute(stmt).scalars())


def load_page(db: Session, kind: str = DEFAULT_KIND, query: str = "", page: int = 1) -> AuditPage:
    total = count_events(db, kind, query)
    pages = max(1, -(-total // PAGE_SIZE))
    number = min(max(page, 1), pages)
    events = list_events(db, kind, query, limit=PAGE_SIZE, offset=(number - 1) * PAGE_SIZE)
    return AuditPage(events=events, number=number, pages=pages, total=total)


def last_verification(db: Session) -> AuditEvent | None:
    stmt = select(AuditEvent).where(AuditEvent.event_type == "audit.verified").order_by(AuditEvent.seq.desc())
    return db.execute(stmt.limit(1)).scalar_one_or_none()


def last_verifier_export(db: Session) -> AuditEvent | None:
    """When the independent verifier last collected the trail. Its result
    stays on its own host: a page this app serves could not vouch for it."""
    stmt = select(AuditEvent).where(
        AuditEvent.event_type == EXPORT_EVENT, AuditEvent.actor_label == VERIFIER_LABEL
    )
    return db.execute(stmt.order_by(AuditEvent.seq.desc()).limit(1)).scalar_one_or_none()


def verify_and_record(db: Session, actor: User) -> VerificationResult:
    """Check the entire chain, then append the outcome as an event, so the
    trail itself shows when it was last checked and by whom. Commits."""
    permissions.require(actor, Action.VERIFY_AUDIT_TRAIL)
    result = verify_full_trail(db)
    if result.ok:
        outcome = f"intact, {result.events_checked} events checked"
    else:
        outcome = f"BROKEN at event #{result.first_broken_seq}"
    append_event(
        db,
        event_type="audit.verified",
        summary=f"{actor.display_label()} verified the audit trail: {outcome}",
        payload={
            "ok": result.ok,
            "events_checked": result.events_checked,
            "first_broken_seq": result.first_broken_seq,
            "detail": result.detail,
        },
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return result


serialize_event = audit_service.serialize_event


class CheckpointRefused(Exception):
    """No checkpoint was signed: checkpoints are off, the chain does not
    verify (a signature must never vouch for a broken chain), or the signer
    refused or could not be trusted."""


# Not part of a checkpoint: what its log entry adds when the key changed.
KEY_CHANGE_FIELD = "previous_key_id"


@dataclass(frozen=True)
class CheckpointStatus:
    on: bool
    public_key: str | None = None
    key_id: str | None = None
    last: dict[str, Any] | None = None
    signer: str | None = None
    previous_public_keys: tuple[str, ...] = ()
    timestamps_from: str | None = None  # the timestamp authority's host
    unsigned: int = 0  # events after the last checkpoint
    unsigned_since: datetime | None = None  # the oldest of them
    stopped: bool = False  # the app should have signed them by now

    @property
    def last_stamped_at(self) -> datetime | None:
        stamp = (self.last or {}).get("timestamp")
        return datetime.fromisoformat(stamp["time"]) if stamp else None

    @property
    def last_issued_at(self) -> datetime | None:
        return datetime.fromisoformat(self.last["issued_at"]) if self.last else None


def latest_checkpoint(db: Session) -> dict[str, Any] | None:
    stmt = (
        select(AuditEvent).where(AuditEvent.event_type == "audit.checkpoint").order_by(AuditEvent.seq.desc())
    )
    event = db.execute(stmt.limit(1)).scalar_one_or_none()
    return None if event is None else _logged_checkpoint(event)


def _logged_checkpoint(event: AuditEvent) -> dict[str, Any]:
    return {k: v for k, v in event.payload.items() if k != KEY_CHANGE_FIELD}


def first_timestamps(db: Session, incident_id: str) -> list[dict[str, Any]]:
    """For each event of an incident, the first timestamped checkpoint that
    covers it: together they show since when those events exist."""
    seqs = db.scalars(
        select(AuditEvent.seq).where(AuditEvent.incident_id == incident_id).order_by(AuditEvent.seq)
    ).all()
    found: list[dict[str, Any]] = []
    for seq in seqs:
        if found and found[-1]["seq"] >= seq:
            continue
        later = db.scalars(
            select(AuditEvent)
            .where(AuditEvent.event_type == "audit.checkpoint", AuditEvent.seq > seq)
            .order_by(AuditEvent.seq)
            .execution_options(yield_per=20)
        )
        checkpoint = next(
            (c for c in map(_logged_checkpoint, later) if c["seq"] >= seq and "timestamp" in c), None
        )
        later.close()
        if checkpoint is None:
            break
        found.append(checkpoint)
    return found


def _unsigned(db: Session, last: dict[str, Any] | None) -> tuple[int, datetime | None]:
    """How many events no checkpoint covers yet, and since when. A
    checkpoint's own log entry comes after what it covers and doesn't count."""
    later = (AuditEvent.seq > (last["seq"] if last else 0), AuditEvent.event_type != "audit.checkpoint")
    count = db.scalar(select(func.count()).select_from(AuditEvent).where(*later)) or 0
    since = db.scalar(select(AuditEvent.created_at).where(*later).order_by(AuditEvent.seq).limit(1))
    return count, since


def checkpoint_status(db: Session, settings: Settings, *, now: datetime | None = None) -> CheckpointStatus:
    signer = signer_for(settings)
    last = latest_checkpoint(db)
    if signer is None:
        return CheckpointStatus(on=False, last=last)
    keys = public_keys(settings)
    unsigned, since = _unsigned(db, last)
    stored = (
        settings.audit_checkpoint_file or settings.audit_checkpoint_webhook_url or settings.audit_signer_url
    )
    interval = settings.audit_checkpoint_interval_seconds
    overdue = since is not None and (now or datetime.now(UTC)) - since > timedelta(seconds=3 * interval)
    return CheckpointStatus(
        on=True,
        unsigned=unsigned,
        unsigned_since=since,
        # Without somewhere to keep checkpoints, or run by cron, the app does
        # not sign by itself, so it cannot be late.
        stopped=bool(interval and overdue and stored),
        public_key=signer.public_key,
        key_id=key_id(signer.public_key),
        last=last,
        signer=signer.description,
        previous_public_keys=tuple(keys[1:]),
        timestamps_from=urlsplit(settings.audit_timestamp_url).hostname,
    )


def issue_checkpoint(
    db: Session, settings: Settings, *, actor_label: str, actor_id: str | None = None
) -> dict[str, Any]:
    """Sign the current end of the chain, after checking the whole chain, and
    log that a checkpoint was issued. Commits. The caller stores the returned
    checkpoint outside the database; that copy is what catches tampering.

    With a timestamp authority set, the checkpoint carries its stamp (brief
    item M3). One that could not be stamped is still issued: the log and the
    trail say why, and the scheduled job tries again."""
    signer = signer_for(settings)
    if signer is None:
        raise CheckpointRefused(
            "Signed checkpoints are off: set AUDIT_SIGNING_KEY (make one with "
            "python -m scripts.audit_checkpoint --generate-key) or AUDIT_SIGNER_URL."
        )
    result = verify_full_trail(db)
    if not result.ok:
        raise CheckpointRefused(
            f"The audit trail does not verify (event #{result.first_broken_seq}), so no checkpoint "
            f"was signed. {result.detail}"
        )
    last = db.execute(
        select(AuditEvent.seq, AuditEvent.hash).order_by(AuditEvent.seq.desc()).limit(1)
    ).first()
    seq, digest = (last.seq, last.hash) if last else (0, GENESIS_HASH)
    previous = latest_checkpoint(db)
    try:
        checkpoint = signer.sign(seq=seq, hash=digest, events=result.events_checked)
    except SignerError as exc:
        raise CheckpointRefused(f"No checkpoint was signed: {exc}.") from exc
    summary = f"{actor_label} issued a signed checkpoint at event #{seq}"
    try:
        if authority := authority_for(settings):
            checkpoint["timestamp"] = authority.stamp(checkpoint)
            summary += f", timestamped by {checkpoint['timestamp']['authority']}"
    except (TimestampConfigError, TimestampError) as exc:
        logger.error("The checkpoint at event #%s was not timestamped: %s", seq, exc)
        summary += f", not timestamped: {exc}"
    logged = dict(checkpoint)
    # A rotation shows in the trail: the first checkpoint under a new key
    # names the one before (brief item M2).
    if previous and previous.get("key_id") != checkpoint["key_id"]:
        summary += f", with a new signing key ({checkpoint['key_id']}; before: {previous.get('key_id')})"
        logged[KEY_CHANGE_FIELD] = previous.get("key_id")
    append_event(
        db,
        event_type="audit.checkpoint",
        summary=summary,
        payload=logged,
        actor_id=actor_id,
        actor_label=actor_label,
    )
    db.commit()
    return checkpoint


def _signing_context(db: Session, settings: Settings) -> dict[str, Any]:
    status = checkpoint_status(db, settings)
    return {"checkpoint": status.last, "public_key": status.public_key, "public_keys": public_keys(settings)}


def export_full_trail(db: Session, settings: Settings) -> dict[str, Any]:
    """The complete chain, oldest first, with its manifest, and with the
    newest checkpoint and the public key when checkpoints are on."""
    return _with_manifest(
        db, settings, lambda: audit_service.export_full_trail(db, **_signing_context(db, settings))
    )


def export_incident_trail(db: Session, settings: Settings, incident_id: str) -> dict[str, Any]:
    """One incident's trail with the content-free chain and its manifest,
    verifiable alone."""
    return _with_manifest(
        db,
        settings,
        lambda: audit_service.export_incident_trail(
            db,
            incident_id,
            timestamps=first_timestamps(db, incident_id),
            **_signing_context(db, settings),
        ),
    )


def _with_manifest(db: Session, settings: Settings, build: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """The export with a signed manifest of what it holds (brief item M5).
    An export is never refused for want of a signature: without one, the
    manifest says why."""
    signer = signer_for(settings)
    export = build()
    why = "signed checkpoints are off, so there is no key to sign with"
    if not export["chain_integrity"]["ok"]:
        why = "the audit trail does not verify, and a signature must not vouch for it"
    elif signer is not None:
        why = "the signer did not sign it when this was exported"
        for last_try in (False, True):
            claims = claims_of(export)
            try:
                return export | {"manifest": signer.sign_manifest(claims)}
            except SignerError as exc:
                # A checkpoint signed while the export was being read looks to
                # the signer like a chain that moved back: read it once more.
                end = db.scalar(select(func.max(AuditEvent.seq))) or 0
                if last_try or end <= claims["chain_seq"]:
                    logger.error("The manifest of an audit export was not signed: %s", exc)
                    break
                export = build()
    return export | {"manifest": unsigned_manifest(claims_of(export), issued_at=datetime.now(UTC), why=why)}


def export_file(
    db: Session, settings: Settings, *, actor: User | None, incident_id: str | None = None
) -> bytes:
    """The full trail, or one incident's, as the JSON file handed over, after
    logging who took it (brief item M6). `actor` is None for the independent
    verifier. The logged SHA-256 ties a copy found later to its export. Commits."""
    if actor is not None:
        permissions.require(actor, Action.VIEW if incident_id else Action.EXPORT_AUDIT_TRAIL)
    if incident_id:
        export, what = export_incident_trail(db, settings, incident_id), "this incident's audit trail"
        chain = export["chain"]
    else:
        export, what = export_full_trail(db, settings), "the full audit trail"
        chain = export["events"]
    data = json.dumps(export, indent=2, sort_keys=True).encode()
    who = actor.display_label() if actor is not None else VERIFIER_LABEL
    count = len(export["events"])
    append_event(
        db,
        event_type=EXPORT_EVENT,
        summary=f"{who} exported {what} ({count} events)",
        payload={
            "scope": export["scope"],
            "events": count,
            "last_seq": chain[-1]["seq"] if chain else 0,
            "file_sha256": hashlib.sha256(data).hexdigest(),
        },
        incident_id=incident_id,
        actor_id=actor.id if actor is not None else None,
        actor_label=who,
    )
    db.commit()
    return data
