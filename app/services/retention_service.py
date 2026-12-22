"""Records past their retention period (brief item H5, owner answer 15).

Settings holds a period per record type (CustomerConfig.retention_days),
unset until the owner or compliance fills it in. This module only lists
what is past it, for a person to ask for its erasure (erasure_service).
Nothing is erased automatically.

An incident's period runs from when it was closed. A quarantined webhook
payload's runs from when it was received.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..models import Approval, ApprovalStatus, CustomerConfig, Incident, IncidentStatus, WebhookDelivery
from ..schemas.config import RETENTION_TYPES
from . import approval_service


def _now() -> datetime:
    return datetime.now(UTC)


def cutoff(config: CustomerConfig, record_type: str) -> datetime | None:
    """Records of this type older than this are past their period; None
    when no period is set."""
    days = (config.retention_days or {}).get(record_type)
    return _now() - timedelta(days=days) if days else None


def payloads_before(db: Session, before: datetime) -> int:
    """Quarantined webhook payloads received before `before` and not erased."""
    return db.scalars(
        select(func.count())
        .select_from(WebhookDelivery)
        .where(WebhookDelivery.received_at < before, WebhookDelivery.quarantined_body.is_not(None))
    ).one()


@dataclass
class Due:
    record_type: str
    label: str
    days: int | None
    cutoff: datetime | None
    incidents: list[Incident] = field(default_factory=list)
    payloads: int = 0


def due(db: Session, config: CustomerConfig) -> dict[str, Due]:
    """Per record type: its period and what is past it."""
    periods = config.retention_days or {}
    result = {
        name: Due(name, label, periods.get(name), cutoff(config, name))
        for name, label in RETENTION_TYPES.items()
    }
    incidents = result["incidents"]
    if incidents.cutoff is not None:
        incidents.incidents = list(
            db.scalars(
                select(Incident)
                .where(
                    Incident.status == IncidentStatus.CLOSED,
                    Incident.erased_at.is_(None),
                    Incident.closed_at < incidents.cutoff,
                )
                .order_by(Incident.closed_at)
            )
        )
    payloads = result["webhook_payloads"]
    if payloads.cutoff is not None:
        payloads.payloads = payloads_before(db, payloads.cutoff)
    return result


def payload_checks(db: Session) -> list[Approval]:
    """Payload erasures waiting for a second person, and the latest decided."""
    return list(
        db.scalars(
            select(Approval)
            .where(Approval.kind == approval_service.KIND_PAYLOAD_ERASURE)
            .order_by(Approval.status != ApprovalStatus.PENDING.value, Approval.requested_at.desc())
            .limit(5)
        )
    )


def serialize(listing: dict[str, Due]) -> dict:
    incidents, payloads = listing["incidents"], listing["webhook_payloads"]
    return {
        "incidents": {
            "days": incidents.days,
            "due": [
                {"id": i.id, "title": i.title, "closed_at": i.closed_at.isoformat() if i.closed_at else None}
                for i in incidents.incidents
            ],
        },
        "webhook_payloads": {"days": payloads.days, "due": payloads.payloads},
    }
