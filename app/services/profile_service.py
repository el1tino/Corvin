"""The regulatory profile an incident is judged under (brief item C2).

A profile is the part of the settings that decides which regimes apply and
how deadlines fall: entity type, member state, regimes, the NIS2 override
reason and NIS2 identification. Until an incident's classification is first
confirmed it follows today's settings. At that confirmation the profile the
confirmed run used is frozen on the incident, and from then on re-runs and
deadline clocks use the frozen copy, so a later settings edit never moves an
existing deadline.

Correcting a frozen profile (it was wrong at the time) is a separate act: a
compliance user gives a reason, the version goes up, the change is audited
and a new deadline version is recorded.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..models import ClassificationRun, CustomerConfig, Incident, User
from ..models.customer_config import SINGLETON_ID
from ..schemas.config import ENTITY_TYPES, REGIMES
from . import applicability_service, deadline_service, permissions
from .applicability_service import Applicability
from .permissions import Action

PROFILE_FIELDS = ("entity_type", "member_state", "nis2_identified_entity", "regimes", "nis2_override_reason")
MIN_REASON_LENGTH = 20
_MEMBER_STATE = re.compile(r"^([A-Z]{2})?$")


class ProfileCorrectionError(ValueError):
    """The correction is not allowed or not valid."""


def fields(profile: dict[str, Any] | None) -> dict[str, Any]:
    """Only the fields that decide applicability and deadlines, normalised."""
    profile = profile or {}
    return {
        "entity_type": profile.get("entity_type") or "",
        "member_state": (profile.get("member_state") or "").upper(),
        "nis2_identified_entity": bool(profile.get("nis2_identified_entity")),
        "regimes": [r for r in REGIMES if r in (profile.get("regimes") or [])],
        "nis2_override_reason": profile.get("nis2_override_reason") or "",
    }


def from_config(config: CustomerConfig | None) -> dict[str, Any]:
    if config is None:
        return fields(None)
    return fields(
        {
            "entity_type": config.entity_type,
            "member_state": config.member_state,
            "nis2_identified_entity": config.nis2_identified_entity,
            "regimes": config.regimes,
            "nis2_override_reason": config.nis2_override_reason,
        }
    )


def governing(db: Session, incident: Incident) -> dict[str, Any]:
    """The frozen profile once the incident is confirmed, else today's settings."""
    if incident.regulatory_profile:
        return incident.regulatory_profile
    return {**from_config(db.get(CustomerConfig, SINGLETON_ID)), "version": None, "source": "settings"}


def applicability(profile: dict[str, Any]) -> Applicability:
    f = fields(profile)
    return applicability_service.assess(f["entity_type"], f["regimes"], f["nis2_override_reason"])


def run_is_behind(incident: Incident, run: ClassificationRun | None) -> bool:
    """True when the profile was corrected after this run was made, so the
    run may have evaluated the wrong regimes. Runs from before the profile
    existed count as version 1."""
    if run is None or not incident.regulatory_profile:
        return False
    current = int(incident.regulatory_profile.get("version") or 1)
    return current > 1 and (run.profile or {}).get("version") != current


def describe(profile: dict[str, Any] | None) -> str:
    """'Credit institution · FI · DORA, GDPR'."""
    f = fields(profile)
    parts = [
        applicability_service.entity_type_label(f["entity_type"]) or "no entity type",
        f["member_state"] or "no member state",
        ", ".join(r.upper() for r in f["regimes"]) or "no regimes selected",
    ]
    if f["nis2_identified_entity"]:
        parts.append("identified under NIS2")
    return " · ".join(parts)


def freeze(incident: Incident, run_profile: dict[str, Any] | None, actor: User, now: datetime) -> bool:
    """At the first confirmation: keep the profile the confirmed run used.
    Returns False when a profile is already frozen."""
    if incident.regulatory_profile is not None:
        return False
    incident.regulatory_profile = {
        **fields(run_profile),
        "version": 1,
        "source": "confirmation",
        "set_at": now.isoformat(),
        "set_by": actor.display_label(),
        "reason": "",
    }
    return True


def _validated(current: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    new = dict(current)
    for name, value in changes.items():
        if name in PROFILE_FIELDS and value is not None:
            new[name] = value
    new = fields(new) | {"entity_type": (new.get("entity_type") or "").strip()}
    if new["entity_type"] and new["entity_type"] not in ENTITY_TYPES:
        raise ProfileCorrectionError(f"Unknown entity type {new['entity_type']!r}")
    if not _MEMBER_STATE.match(new["member_state"]):
        raise ProfileCorrectionError("The member state is a two-letter country code, such as FI")
    unknown = set(changes.get("regimes") or []) - set(REGIMES)
    if unknown:
        raise ProfileCorrectionError(f"Unknown regime(s): {', '.join(sorted(unknown))}")
    if problem := applicability_service.validate(new["entity_type"], new["regimes"]):
        raise ProfileCorrectionError(problem)
    return new


def correct(
    db: Session, incident: Incident, *, actor: User, changes: dict[str, Any], reason: str
) -> dict[str, Any]:
    """Correct the frozen profile of a confirmed incident. The new version
    applies to its deadlines at once; the old version stays in the trail and
    the deadline history."""
    permissions.require(actor, Action.CORRECT_PROFILE)
    old = incident.regulatory_profile
    if not old:
        raise ProfileCorrectionError(
            "The profile is frozen when the classification is first confirmed; until then the incident "
            "follows Settings"
        )
    reason = (reason or "").strip()
    if len(reason) < MIN_REASON_LENGTH:
        raise ProfileCorrectionError(f"Give a reason of at least {MIN_REASON_LENGTH} characters")
    new_fields = _validated(fields(old), changes)
    if new_fields == fields(old):
        raise ProfileCorrectionError("Nothing changed: the corrected profile is the same as the current one")

    version = int(old.get("version") or 1) + 1
    incident.regulatory_profile = {
        **new_fields,
        "version": version,
        "source": "correction",
        "set_at": datetime.now(UTC).isoformat(),
        "set_by": actor.display_label(),
        "reason": reason,
    }
    db.flush()
    changed = [name for name in PROFILE_FIELDS if fields(old)[name] != new_fields[name]]
    append_event(
        db,
        event_type="profile.corrected",
        summary=(
            f"{actor.display_label()} corrected the regulatory profile to version {version} "
            f"({', '.join(name.replace('_', ' ') for name in changed)}): {reason}"
        ),
        payload={
            "from": {**fields(old), "version": old.get("version")},
            "to": {**new_fields, "version": version},
            "reason": reason,
        },
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    deadline_service.record(
        db, incident, trigger=f"regulatory profile corrected to version {version}", actor=actor
    )
    db.commit()
    db.refresh(incident)
    return incident.regulatory_profile
