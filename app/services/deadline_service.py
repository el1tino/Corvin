"""Deadline versions (brief item C1).

Deadlines are computed from recorded events only: the confirmed
classification, the first confirmation that found DORA major, recorded
submissions, the awareness time and the frozen regulatory profile. So they
change only when one of those governing events happens. Each time one does,
`record` stores the resulting set in the audit trail as a
`deadlines.calculated` event, if it differs from the last one, so every
earlier version stays visible with what caused the change.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..laws import law_name
from ..models import AuditEvent, ClassificationRun, Incident, User
from . import clock_service

EVENT_TYPE = "deadlines.calculated"


def _governing_run(incident: Incident) -> ClassificationRun | None:
    confirmed = [run for run in incident.classification_runs if run.is_confirmed]
    return confirmed[-1] if confirmed else None


def snapshot(incident: Incident) -> dict[str, Any]:
    """Every deadline of the confirmed classification with where it comes
    from, as plain JSON."""
    clocks = clock_service.compute_incident_clocks(incident, _governing_run(incident))
    return {
        framework: {
            "anchor_event": clock.anchor_event,
            "anchor_at": clock.anchor_at.isoformat() if clock.anchor_at else None,
            "rule_version": clock.rule_version,
            "profile_version": clock.profile_version,
            "method": clock.method,
            "deadlines": [
                {"label": d.label, "due_at": d.due_at.isoformat(), "provisional": d.provisional}
                for d in clock.deadlines
            ],
        }
        for framework, clock in clocks.items()
    }


def history(db: Session, incident: Incident) -> list[AuditEvent]:
    """Every recorded deadline version, oldest first."""
    return list(
        db.execute(
            select(AuditEvent)
            .where(AuditEvent.incident_id == incident.id, AuditEvent.event_type == EVENT_TYPE)
            .order_by(AuditEvent.seq)
        ).scalars()
    )


def _summary(version: int, trigger: str, clocks: dict[str, Any]) -> str:
    listed = [
        f"{law_name(framework)} {d['label'].lower()} due {d['due_at'][:16].replace('T', ' ')} UTC"
        + (" (provisional)" if d["provisional"] else "")
        for framework, clock in clocks.items()
        for d in clock["deadlines"]
    ]
    return f"Deadlines version {version} after {trigger}: " + ("; ".join(listed) or "no statutory deadlines")


def record(db: Session, incident: Incident, *, trigger: str, actor: User | None) -> AuditEvent | None:
    """Store the current deadlines as a new version if they changed. Called
    by the services after each governing event, inside their transaction."""
    db.flush()
    db.refresh(incident)  # pick up runs and drafts added in this transaction
    clocks = snapshot(incident)
    previous = history(db, incident)
    if clocks == (previous[-1].payload.get("clocks") if previous else {}):
        return None
    version = len(previous) + 1
    return append_event(
        db,
        event_type=EVENT_TYPE,
        summary=_summary(version, trigger, clocks),
        payload={"version": version, "trigger": trigger, "clocks": clocks},
        incident_id=incident.id,
        actor_id=actor.id if actor else None,
        actor_label=actor.display_label() if actor else "system",
    )
