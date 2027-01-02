"""Updating the customer configuration: one path for the JSON API and the
admin settings page, so both validate and audit the change the same way."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, NamedTuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import laws
from ..audit.service import append_event
from ..laws import law_name
from ..models import Approval, ApprovalStatus, CustomerConfig, User
from ..schemas.config import REGIMES
from . import applicability_service, approval_service, incident_lock, permissions, profile_service
from .permissions import Action


class ConfigValidationError(ValueError):
    """Values that are each valid but do not fit together (or with what is
    already stored), e.g. a credit institution without DORA selected."""

    def __init__(self, field: str, message: str) -> None:
        super().__init__(message)
        self.field = field


# The fields that decide which regimes apply, whether repeats are checked, and
# whether trust services have their shorter limit.
APPLICABILITY_FIELDS = (
    "entity_type",
    "regimes",
    "nis2_override_reason",
    "repeats_exempt",
    "nis2_trust_services",
)
# Held with them when the entity is or becomes a firm of a country with its own
# laws: half of such a change would leave it under one country's law and another
# country's time.
COUNTRY_FIELDS = ("member_state", *laws.PROFILE_FIELDS)


class ConfigUpdate(NamedTuple):
    """What was applied, as {field: {"from": old, "to": new}}, and the
    check holding any change that stops a regime applying."""

    changes: dict
    held: Approval | None = None


def _filled_in(config: CustomerConfig, values: dict[str, Any]) -> dict[str, Any]:
    """`values` with what the firm type of a country with its own laws settles
    by itself: those laws and, if none is set, the country."""
    entity_type = values.get("entity_type", config.entity_type)
    if country := laws.country_of(entity_type):
        regimes = laws.laws_of(entity_type)
        if values.get("regimes") not in (None, [], regimes):
            raise ConfigValidationError(
                "regimes",
                f"The laws of a {country.adjective} firm follow from the firm type: leave them out",
            )
        values = {**values, "regimes": regimes}
        if not values.get("member_state", config.member_state):
            values["member_state"] = country.code
    member_state = values.get("member_state", config.member_state)
    if (entity_type, member_state) != (config.entity_type, config.member_state) and (
        problem := laws.mismatch(entity_type, member_state)
    ):
        raise ConfigValidationError("member_state", problem)
    return values


def update_customer_config(
    db: Session, config: CustomerConfig, values: dict[str, Any], actor: User, *, reason: str | None = None
) -> ConfigUpdate:
    """Apply already-validated values; audit only what actually changed.

    Raises ConfigValidationError, changing nothing, when the entity type and
    regimes would disagree. Once applicability is set up, a change that
    stops a regime applying is held for a second person's check (brief item
    C6) and needs a reason, without which nothing is saved; the other
    fields apply at once. Setting applicability up the first time is not
    held: until then every regime is evaluated in case it applies.
    """
    permissions.require(actor, Action.CHANGE_SETTINGS)
    incident_lock.hold_settings(db)
    values = _filled_in(config, values)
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
        return ConfigUpdate(changes)

    before = applicability_service.for_config(config)
    after = applicability_service.assess(
        values.get("entity_type", config.entity_type),
        values.get("regimes", config.regimes or []),
        values.get("nis2_override_reason", config.nis2_override_reason),
    )
    dropped = [fw for fw in REGIMES if before.configured and before.applies(fw) and not after.applies(fw)]
    effects = [
        f"{law_name(fw)} would stop applying: new incidents, and incidents not yet confirmed, would no "
        "longer be assessed under it. Confirmed incidents keep their frozen profile."
        for fw in dropped
    ]
    stops = " and ".join(law_name(fw) for fw in dropped)
    loosened = []
    if before.configured and before.applies("dora") and changes.get("repeats_exempt", {}).get("to"):
        effects.append("DORA's monthly check for repeat incidents (2024/1772 Article 8(2)) would stop.")
        stops = stops or "DORA's repeat-incident check"
        loosened.append("dora")
    if before.configured and after.applies("nis2") and changes.get("nis2_trust_services", {}).get("from"):
        effects.append(
            "The 24-hour limit for trust services would stop: NIS2 incident notifications would be due "
            "within 72 hours (Article 23(4))."
        )
        stops = stops or "the 24-hour limit for trust services"
        loosened.append("nis2")
    profile_before = profile_service.from_config(config)
    eased = laws.eased(profile_before, {**profile_before, **values})
    if eased:
        effects += eased
        stops = stops or "part of FCA and PRA incident reporting"
    held_values = {}
    if effects:
        reason = approval_service.required_reason(
            {"settings": f"This would stop {stops} applying"}, reason, held=True
        )
        own_laws = laws.country_of(config.entity_type) or laws.country_of(values.get("entity_type"))
        held_fields = APPLICABILITY_FIELDS + (COUNTRY_FIELDS if own_laws else ())
        held_values = {field: changes.pop(field) for field in held_fields if field in changes}

    if changes:
        _set(db, config, {field: change["to"] for field, change in changes.items()}, actor=actor)
    check = None
    if held_values:
        check = approval_service.request_change(
            db,
            None,
            kind=approval_service.KIND_SETTINGS,
            subject_id=config.id,
            summary="Settings change: "
            + "; ".join(
                f"{field.replace('_', ' ')} {_shown(field, change['from'])} to {_shown(field, change['to'])}"
                for field, change in held_values.items()
            ),
            before={field: _plain(change["from"]) for field, change in held_values.items()},
            after={field: _plain(change["to"]) for field, change in held_values.items()},
            effects=effects,
            frameworks=dropped or ([laws.UK_INCIDENT] if eased else loosened),
            actor=actor,
            reason=reason or "",
            now=datetime.now(UTC),
        )
    db.commit()
    return ConfigUpdate(changes, check)


def _plain(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    return list(value) if isinstance(value, list | tuple) else (value or "")


def _shown(field: str, value: Any) -> str:
    if field == "entity_type":
        return applicability_service.entity_type_label(value) or "none"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list | tuple):
        return ", ".join(law_name(v) for v in value) or "none"
    return str(value) if value else "none"


def _set(db: Session, config: CustomerConfig, values: dict[str, Any], *, actor: User, how: str = "") -> None:
    changes = {
        field: {"from": getattr(config, field), "to": value}
        for field, value in values.items()
        if getattr(config, field) != value
    }
    if not changes:
        return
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
    if how:
        summary += f" ({how})"
    append_event(
        db,
        event_type="config.updated",
        summary=summary,
        payload={"changes": changes},
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )


def _held_current(db: Session, check: Approval) -> dict[str, Any]:
    config = db.get_one(CustomerConfig, check.subject_id)
    return {field: _plain(getattr(config, field)) for field in check.payload["from"]}


def _held_apply(db: Session, check: Approval, values: dict[str, Any], actor: User, how: str) -> None:
    _set(db, db.get_one(CustomerConfig, check.subject_id), values, actor=actor, how=how)


approval_service.register(approval_service.KIND_SETTINGS, current=_held_current, apply=_held_apply)


def settings_checks(db: Session) -> list[Approval]:
    """Settings changes waiting for a second person, or applied alone on the
    emergency path and waiting for review."""
    return list(
        db.execute(
            select(Approval)
            .where(
                Approval.kind == approval_service.KIND_SETTINGS,
                Approval.status == ApprovalStatus.PENDING.value,
            )
            .order_by(Approval.requested_at)
        ).scalars()
    )
