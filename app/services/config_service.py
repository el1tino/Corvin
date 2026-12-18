"""Updating the customer configuration: one path for the JSON API and the
admin settings page, so both validate and audit the change the same way."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..models import CustomerConfig, User
from . import applicability_service, permissions
from .permissions import Action


class ConfigValidationError(ValueError):
    """Values that are each valid but do not fit together (or with what is
    already stored), e.g. a credit institution without DORA selected."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


def update_customer_config(db: Session, config: CustomerConfig, values: dict[str, Any], actor: User) -> dict:
    """Apply already-validated values; audit only what actually changed.

    Returns the changes as {field: {"from": old, "to": new}}, empty when the
    submission matched what was stored (no audit event is written then).
    Raises ConfigValidationError, changing nothing, when the entity type and
    regimes would disagree.
    """
    permissions.require(actor, Action.CHANGE_SETTINGS)
    error = applicability_service.validate(
        values.get("entity_type", config.entity_type), values.get("regimes", config.regimes or [])
    )
    if error:
        raise ConfigValidationError("regimes", error)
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
    summary = f"{actor.display_label()} updated customer configuration: {', '.join(sorted(changes))}"
    if "nis2_override_reason" in changes:
        # Spelled out because it changes which regime an incident is assessed under.
        reason = changes["nis2_override_reason"]["to"]
        summary += (
            f". NIS2 override set, NIS2 is evaluated although DORA applies: {reason}"
            if reason
            else ". NIS2 override removed, DORA applies instead of NIS2"
        )
    append_event(
        db,
        event_type="config.updated",
        summary=summary,
        payload={"changes": changes},
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return changes
