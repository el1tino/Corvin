"""The webhook delivery log and what an accepted call does (brief item H2).

Every call is written to webhook_deliveries with its outcome, source, time
and body hash. The per-source rate limit counts there, so it survives a
restart and holds across workers. An accepted message's [source, ID] key
is unique: a replay of it finds the first delivery and changes nothing.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..models import Incident
from ..models.webhook_delivery import DeliveryOutcome, WebhookDelivery
from ..schemas.webhook import WebhookIncidentIn
from . import incident_service

RATE_WINDOW = timedelta(minutes=1)


def body_sha256(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


def _accepted_key(source: str, message_id: str) -> str:
    return hashlib.sha256(json.dumps([source, message_id]).encode("utf-8")).hexdigest()


def _as_text(body: bytes) -> str:
    """A body that could not be used, to look at. Postgres text holds no NUL."""
    return body.decode("utf-8", errors="replace").replace("\x00", "\ufffd")


def log(
    db: Session,
    *,
    outcome: DeliveryOutcome,
    status_code: int,
    now: datetime,
    body: bytes | None = None,
    source: str | None = None,
    message_id: str | None = None,
    detail: str = "",
    incident_id: str | None = None,
    quarantine: bool = False,
) -> WebhookDelivery:
    """Record one call that was not accepted (or a replay of one that was).
    The body itself is kept only when `quarantine` is set: an invalid
    payload from a source that proved who it is."""
    delivery = WebhookDelivery(
        received_at=now,
        outcome=outcome,
        status_code=status_code,
        source=source,
        message_id=message_id,
        body_sha256=body_sha256(body) if body is not None else None,
        body_bytes=len(body) if body is not None else None,
        detail=detail,
        incident_id=incident_id,
        quarantined_body=_as_text(body) if quarantine and body is not None else None,
    )
    db.add(delivery)
    db.commit()
    return delivery


def calls_in_window(db: Session, source: str, now: datetime) -> int:
    """The source's calls in the last minute that count against its limit
    (refused ones do not, so a sender that backs off gets through)."""
    return db.execute(
        select(func.count())
        .select_from(WebhookDelivery)
        .where(
            WebhookDelivery.source == source,
            WebhookDelivery.received_at > now - RATE_WINDOW,
            WebhookDelivery.outcome != DeliveryOutcome.RATE_LIMITED,
        )
    ).scalar_one()


def accepted_delivery(db: Session, source: str, message_id: str) -> WebhookDelivery | None:
    return db.execute(
        select(WebhookDelivery).where(WebhookDelivery.accepted_key == _accepted_key(source, message_id))
    ).scalar_one_or_none()


def replay(db: Session, first: WebhookDelivery, *, body: bytes, now: datetime) -> Incident | None:
    """Log a replay of an accepted message; the incident it led to."""
    log(
        db,
        outcome=DeliveryOutcome.DUPLICATE,
        status_code=200,
        now=now,
        body=body,
        source=first.source,
        message_id=first.message_id,
        detail=f"A replay of message {first.message_id}, first accepted {first.received_at.isoformat()}",
        incident_id=first.incident_id,
    )
    return first.incident


def accept(
    db: Session,
    *,
    source: str,
    message_id: str | None,
    payload: WebhookIncidentIn,
    body: bytes,
    now: datetime,
) -> tuple[Incident, bool] | WebhookDelivery:
    """Process an accepted call: (incident, created), logged as accepted.

    If another copy of the same message was accepted first (two arrived at
    once), nothing is processed and that first delivery is returned."""
    fields = {
        "received_at": now,
        "outcome": DeliveryOutcome.ACCEPTED,
        "status_code": 201,
        "source": source,
        "message_id": message_id,
        "accepted_key": _accepted_key(source, message_id) if message_id else None,
        "body_sha256": body_sha256(body),
        "body_bytes": len(body),
    }
    delivery = WebhookDelivery(**fields)
    db.add(delivery)
    try:
        # Takes the unique key now: a concurrent copy waits here, then fails.
        db.flush()
    except IntegrityError:
        db.rollback()
        first = accepted_delivery(db, source, message_id) if message_id else None
        if first is None:  # pragma: no cover - the conflicting row cannot vanish
            raise
        return first
    incident, created = incident_service.receive_webhook_incident(
        db,
        title=payload.title,
        description=payload.description,
        source_system=source,
        source_reference=payload.source_reference,
        raw_payload=json.loads(body),
        facts=payload.facts.to_engine_dict(),
        received_at=now,
        claimed_detected_at=payload.detected_at,
        claimed_awareness_at=payload.awareness_at,
    )
    if delivery not in db:
        # The incident service lost a race for the alert and rolled back,
        # taking this row with it; record it again.
        delivery = WebhookDelivery(**fields)
        db.add(delivery)
    delivery.incident_id = incident.id
    if not created:
        delivery.status_code = 200
        delivery.detail = (
            f"A repeat of alert {payload.source_reference!r}, already received; the incident is unchanged"
        )
    elif incident_service.same_alert(db, incident):
        delivery.detail = (
            f"Alert {payload.source_reference!r} came back after its incident was closed; "
            "a new incident was opened"
        )
    db.commit()
    return incident, created


def deliveries(
    db: Session, *, outcome: DeliveryOutcome | None = None, source: str | None = None, limit: int = 100
) -> list[WebhookDelivery]:
    """The newest deliveries first."""
    query = select(WebhookDelivery).order_by(WebhookDelivery.received_at.desc()).limit(limit)
    if outcome is not None:
        query = query.where(WebhookDelivery.outcome == outcome)
    if source is not None:
        query = query.where(WebhookDelivery.source == source)
    return list(db.execute(query).scalars())
