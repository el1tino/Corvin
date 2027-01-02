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
and a new deadline version is recorded. A correction that would make a
deadline still to meet fall later or disappear, or stop a regime applying,
is held until a second person checks it (brief item C6); until then the
current profile and its deadlines stay.
"""

from __future__ import annotations

import re
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from .. import laws
from ..audit.service import append_event
from ..laws import law_name
from ..models import Approval, ClassificationRun, CustomerConfig, Incident, User
from ..models.customer_config import SINGLETON_ID
from ..schemas.config import ENTITY_TYPES, REGIMES
from . import (
    applicability_service,
    approval_service,
    clock_service,
    deadline_service,
    incident_lock,
    permissions,
)
from .applicability_service import Applicability
from .permissions import Action

PROFILE_FIELDS = (
    "entity_type",
    "member_state",
    "nis2_identified_entity",
    "nis2_trust_services",
    "regimes",
    "nis2_override_reason",
)
MIN_REASON_LENGTH = 20
_MEMBER_STATE = re.compile(r"^([A-Z]{2})?$")


class ProfileCorrectionError(ValueError):
    """The correction is not allowed or not valid."""


def fields(profile: dict[str, Any] | None) -> dict[str, Any]:
    """Only the fields that decide applicability and deadlines, normalised."""
    profile = profile or {}
    if country := laws.country_of(profile.get("entity_type")):
        return {
            "entity_type": profile["entity_type"],
            "member_state": (profile.get("member_state") or country.code).upper(),
            "nis2_identified_entity": False,
            "nis2_trust_services": False,
            "regimes": laws.laws_of(profile["entity_type"]),
            "nis2_override_reason": "",
            **{name: bool(profile.get(name)) for name in country.profile_fields},
        }
    return {
        "entity_type": profile.get("entity_type") or "",
        "member_state": (profile.get("member_state") or "").upper(),
        "nis2_identified_entity": bool(profile.get("nis2_identified_entity")),
        "nis2_trust_services": bool(profile.get("nis2_trust_services")),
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
            "nis2_trust_services": config.nis2_trust_services,
            "regimes": config.regimes,
            "nis2_override_reason": config.nis2_override_reason,
            **{name: getattr(config, name) for name in laws.PROFILE_FIELDS},
        }
    )


def governing(db: Session, incident: Incident) -> dict[str, Any]:
    """The frozen profile once the incident is confirmed, else today's settings."""
    if incident.regulatory_profile:
        return incident.regulatory_profile
    return {**from_config(db.get(CustomerConfig, SINGLETON_ID)), "version": None, "source": "settings"}


def applicability(profile: dict[str, Any]) -> Applicability:
    f = fields(profile)
    result = applicability_service.assess(f["entity_type"], f["regimes"], f["nis2_override_reason"])
    if profile.get("source") == "repeat_check":
        # Left out by the repeat check, not by Settings.
        reason = "Only DORA counts repeat incidents together. Each incident keeps its own GDPR decision."
        gdpr = applicability_service.FrameworkApplicability(False, "Decided on each incident", reason)
        return replace(result, frameworks={**result.frameworks, "gdpr": gdpr})
    return result


def run_is_behind(incident: Incident, run: ClassificationRun | None) -> bool:
    """True when the profile was corrected after this run was made, so the
    run may have evaluated the wrong regimes. Runs from before the profile
    existed count as version 1."""
    if run is None or not incident.regulatory_profile:
        return False
    current = int(incident.regulatory_profile.get("version") or 1)
    return current > 1 and (run.profile or {}).get("version") != current


def run_is_outdated(incident: Incident, run: ClassificationRun, settings_profile: dict | None) -> bool:
    """True when the run was made under another profile than the one that
    governs now: the incident's own once it is confirmed, else the settings."""
    now = incident.regulatory_profile or settings_profile
    return bool(run.profile and now) and fields(run.profile) != fields(now)


def describe(profile: dict[str, Any] | None) -> str:
    """'Credit institution; FI; DORA, GDPR'."""
    f = fields(profile)
    parts = [
        applicability_service.entity_type_label(f["entity_type"]) or "no entity type",
        f["member_state"] or "no member state",
        ", ".join(law_name(r) for r in f["regimes"]) or "no regimes selected",
    ]
    if f["nis2_identified_entity"]:
        parts.append("identified under NIS2")
    if f["nis2_trust_services"]:
        parts.append("provides trust services")
    if f.get("uk_payment_services"):
        parts.append("provides payment services")
    if f.get("uk_financial_stability"):
        parts.append("asked about UK financial stability")
    return "; ".join(parts)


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
        if name in PROFILE_FIELDS + laws.PROFILE_FIELDS and value is not None:
            new[name] = value
    new = fields(new) | {"entity_type": (new.get("entity_type") or "").strip()}
    known = new["entity_type"] in ENTITY_TYPES or laws.country_of(new["entity_type"])
    if new["entity_type"] and not known:
        raise ProfileCorrectionError(f"Unknown entity type {new['entity_type']!r}")
    if not _MEMBER_STATE.match(new["member_state"]):
        raise ProfileCorrectionError("The member state is a two-letter country code, such as FI")
    if (new["entity_type"], new["member_state"]) != (current["entity_type"], current["member_state"]) and (
        problem := laws.mismatch(new["entity_type"], new["member_state"])
    ):
        raise ProfileCorrectionError(problem)
    unknown = set(changes.get("regimes") or []) - set(REGIMES)
    if unknown:
        raise ProfileCorrectionError(f"Unknown regime(s): {', '.join(sorted(unknown))}")
    if problem := applicability_service.validate(new["entity_type"], new["regimes"]):
        raise ProfileCorrectionError(problem)
    return new


def excluded(before: Applicability, after: Applicability) -> list[str]:
    """Regimes that apply under `before` and would not under `after`."""
    return [fw for fw in REGIMES if before.applies(fw) and not after.applies(fw)]


def _governing_run(incident: Incident) -> ClassificationRun | None:
    confirmed = [r for r in incident.classification_runs if r.is_confirmed]
    return confirmed[-1] if confirmed else None


def correct(
    db: Session, incident: Incident, *, actor: User, changes: dict[str, Any], reason: str
) -> Approval | None:
    """Correct the frozen profile of a confirmed incident. The new version
    applies to its deadlines at once; the old version stays in the trail and
    the deadline history. A correction that would loosen a deadline or drop
    a regime is held instead, and the check is returned."""
    permissions.require(actor, Action.CORRECT_PROFILE)
    incident_lock.hold_open(db, incident)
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

    dropped = excluded(applicability(old), applicability(new_fields))
    moves = clock_service.deadline_changes(incident, _governing_run(incident), profile=new_fields)
    looser = [m for m in moves if m.looser]
    eased = laws.eased(fields(old), new_fields)
    if dropped or looser or eased:
        effects = [f"{law_name(fw)} would no longer apply to this incident" for fw in dropped] + eased
        check = approval_service.request_change(
            db,
            incident,
            kind=approval_service.KIND_PROFILE,
            subject_id=incident.id,
            summary=f"Profile correction: {_changed_text(fields(old), new_fields)}",
            before=fields(old),
            after=new_fields,
            effects=effects + [m.text for m in moves],
            frameworks=list(
                dict.fromkeys(dropped + [m.framework for m in looser] + ([laws.UK_INCIDENT] if eased else []))
            ),
            actor=actor,
            reason=reason,
            now=datetime.now(UTC),
        )
        db.commit()
        return check
    _apply(db, incident, new_fields, actor=actor, reason=reason)
    db.commit()
    db.refresh(incident)
    return None


def _changed(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """The fields that differ. One that only another country's profile has is no."""
    return [n for n in PROFILE_FIELDS + laws.PROFILE_FIELDS if (old.get(n) or None) != (new.get(n) or None)]


def _changed_text(old: dict[str, Any], new: dict[str, Any]) -> str:
    """'regimes DORA, GDPR to DORA; member state NL to FI'."""

    def shown(name: str, value: Any) -> str:
        if name == "regimes":
            return ", ".join(law_name(r) for r in value) or "none"
        if name == "entity_type":
            return applicability_service.entity_type_label(value) or "none"
        if isinstance(value, bool) or name in laws.PROFILE_FIELDS:
            return "yes" if value else "no"
        return str(value) if value else "none"

    return "; ".join(
        f"{name.replace('_', ' ')} {shown(name, old.get(name))} to {shown(name, new.get(name))}"
        for name in _changed(old, new)
    )


def _apply(
    db: Session,
    incident: Incident,
    new_fields: dict[str, Any],
    *,
    actor: User,
    reason: str,
    how: str = "",
    set_by: User | None = None,
) -> None:
    old = incident.regulatory_profile or {}
    version = int(old.get("version") or 1) + 1
    incident.regulatory_profile = {
        **new_fields,
        "version": version,
        "source": "correction",
        "set_at": datetime.now(UTC).isoformat(),
        "set_by": (set_by or actor).display_label(),
        "reason": reason,
    }
    db.flush()
    changed = _changed(fields(old), new_fields)
    append_event(
        db,
        event_type="profile.corrected",
        summary=(
            f"{actor.display_label()} corrected the regulatory profile to version {version} "
            f"({', '.join(name.replace('_', ' ') for name in changed)}): {how or reason}"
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


def _held_current(db: Session, check: Approval) -> dict[str, Any]:
    return fields(check.about().regulatory_profile)


def _held_apply(db: Session, check: Approval, values: dict[str, Any], actor: User, how: str) -> None:
    # Applying it keeps the reason given for the correction; undoing it
    # records the disagreement, which `how` carries.
    applying = values == check.payload["to"]
    _apply(
        db,
        check.about(),
        fields(values),
        actor=actor,
        reason=(check.reason or "") if applying else how,
        how=how,
        set_by=check.requested_by if applying else actor,
    )


approval_service.register(approval_service.KIND_PROFILE, current=_held_current, apply=_held_apply)
