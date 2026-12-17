"""The whole audit trail, for the Audit page and its API: browsing every event
(including the ones that belong to no incident, such as account and settings
changes), verifying the full hash chain on demand, and exporting it.

Verification is itself recorded, so the trail shows who checked it, when,
and what they found.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import ColumnElement, func, or_, select, true
from sqlalchemy.orm import Session

from ..audit.service import append_event, list_all_events, verify_full_trail
from ..audit.verify import VerificationResult
from ..models import AuditEvent, User

PAGE_SIZE = 100
MAX_QUERY_LENGTH = 200

# What the filter tabs mean, by event-type prefix.
KINDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "all": ("All", ()),
    "incidents": ("Incidents", ("incident.", "classification.", "draft.", "reminder.")),
    "accounts": ("Accounts", ("user.",)),
    "settings": ("Settings", ("config.",)),
    "verifications": ("Verifications", ("audit.",)),
}
DEFAULT_KIND = "all"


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


def normalize_kind(kind: str | None) -> str:
    return kind if kind in KINDS else DEFAULT_KIND


def filter_clause(kind: str, query: str) -> ColumnElement[bool]:
    clauses = []
    prefixes = KINDS[normalize_kind(kind)][1]
    if prefixes:
        clauses.append(or_(*(AuditEvent.event_type.startswith(p, autoescape=True) for p in prefixes)))
    term = query.strip()[:MAX_QUERY_LENGTH]
    if term:
        clauses.append(
            or_(
                AuditEvent.summary.icontains(term, autoescape=True),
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
    stmt = select(func.count()).select_from(AuditEvent).where(filter_clause(kind, query))
    return db.scalar(stmt) or 0


def list_events(
    db: Session, kind: str = DEFAULT_KIND, query: str = "", *, limit: int = PAGE_SIZE, offset: int = 0
) -> list[AuditEvent]:
    """Newest first; only the requested slice is loaded."""
    stmt = (
        select(AuditEvent)
        .where(filter_clause(kind, query))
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


def verify_and_record(db: Session, actor: User) -> VerificationResult:
    """Check the entire chain, then append the outcome as an event, so the
    trail itself shows when it was last checked and by whom. Commits."""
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


def serialize_event(event: AuditEvent) -> dict[str, Any]:
    """Everything needed to recompute the event's hash, plus who did it."""
    return {
        "id": event.id,
        "seq": event.seq,
        "event_type": event.event_type,
        "created_at": event.created_at.isoformat(),
        "incident_id": event.incident_id,
        "actor_id": event.actor_id,
        "actor_label": event.actor_label,
        "summary": event.summary,
        "payload": event.payload,
        "prev_hash": event.prev_hash,
        "hash": event.hash,
    }


def export_full_trail(db: Session) -> dict[str, Any]:
    """The complete chain, oldest first, with a verification result taken at
    export time. Anyone can re-verify it offline from `events` alone."""
    result = verify_full_trail(db)
    return {
        "exported_at": datetime.now(UTC).isoformat(),
        "chain_integrity": {
            "ok": result.ok,
            "events_checked": result.events_checked,
            "first_broken_seq": result.first_broken_seq,
            "detail": result.detail,
        },
        "events": [serialize_event(e) for e in list_all_events(db)],
    }
