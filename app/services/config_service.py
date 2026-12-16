"""Updating the customer configuration: one path for the JSON API and the
admin settings page, so both validate and audit the change the same way."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..models import CustomerConfig, User


def update_customer_config(db: Session, config: CustomerConfig, values: dict[str, Any], actor: User) -> dict:
    """Apply already-validated values; audit only what actually changed.

    Returns the changes as {field: {"from": old, "to": new}}, empty when the
    submission matched what was stored (no audit event is written then).
    """
    changes = {
        field: {"from": getattr(config, field), "to": value}
        for field, value in values.items()
        if getattr(config, field) != value
    }
    if not changes:
        return changes
    for field, change in changes.items():
        setattr(config, field, change["to"])
    db.flush()
    append_event(
        db,
        event_type="config.updated",
        summary=f"{actor.display_label()} updated customer configuration: {', '.join(sorted(changes))}",
        payload={"changes": changes},
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return changes
