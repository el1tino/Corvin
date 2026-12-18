from __future__ import annotations

from typing import Any

from ..clocks import Deadline, DoraClock, GdprClock
from ..models import ClassificationRun, Draft, Incident
from ..services import clock_service, draft_service, incident_service


def serialize_deadline(d: Deadline) -> dict[str, Any]:
    return {
        "label": d.label,
        "due_at": d.due_at.isoformat(),
        "basis": d.basis,
        "provisional": d.provisional,
        "original_due_at": d.original_due_at.isoformat() if d.original_due_at else None,
        "adjustment": d.adjustment,
    }


def serialize_clocks(incident: Incident, clocks: dict[str, clock_service.FrameworkClock]) -> dict[str, Any]:
    met = clock_service.met_milestones(incident)
    frameworks: dict[str, Any] = {}
    for framework, clock in clocks.items():
        entry: dict[str, Any] = {
            "deadlines": [
                {**serialize_deadline(d), "met": (framework, d.label) in met} for d in clock.deadlines
            ]
        }
        if isinstance(clock, DoraClock):
            entry["capped_by_24h_rule"] = clock.capped_by_24h_rule
            entry["classified_after_24h"] = clock.classified_after_24h
        if isinstance(clock, GdprClock):
            entry["data_subject_notification_required"] = clock.data_subject_notification_required
        frameworks[framework] = entry
    nearest = clock_service.nearest_deadline(incident, clocks)
    return {
        "frameworks": frameworks,
        "nearest_deadline": (
            {**serialize_deadline(nearest.deadline), "framework": nearest.framework} if nearest else None
        ),
    }


def serialize_classification_run(run: ClassificationRun) -> dict[str, Any]:
    return {
        "id": run.id,
        "created_at": run.created_at.isoformat(),
        "ruleset_versions": run.ruleset_versions,
        "results": run.results,
        "applicability": run.applicability,
        "is_confirmed": run.is_confirmed,
        "confirmed_by": run.confirmed_by.display_label() if run.confirmed_by else None,
        "confirmed_at": run.confirmed_at.isoformat() if run.confirmed_at else None,
    }


def serialize_draft(draft: Draft) -> dict[str, Any]:
    return {
        "id": draft.id,
        "framework": draft.framework,
        "stage": draft.stage.value,
        "version": draft.version,
        "status": draft.status.value,
        "content": draft.content,
        "placeholders": draft.placeholders,
        "model_used": draft.model_used,
        "created_at": draft.created_at.isoformat(),
        "exported_at": draft.exported_at.isoformat() if draft.exported_at else None,
        "exported_format": draft.exported_format,
        "submitted_at": draft.submitted_at.isoformat() if draft.submitted_at else None,
        # "pending": AI-polished text a named person must accept before export.
        "polish_review": draft.polish_review,
        "polish_accepted_by": draft.polish_accepted_by.display_label() if draft.polish_accepted_by else None,
        "polish_accepted_at": draft.polish_accepted_at.isoformat() if draft.polish_accepted_at else None,
        "polish_diff": [list(line) for line in draft_service.polish_diff(draft)],
    }


def serialize_incident(incident: Incident) -> dict[str, Any]:
    latest_run = incident_service.latest_classification_run(incident)
    confirmed_run = incident_service.latest_confirmed_run(incident)

    def iso(dt):
        return dt.isoformat() if dt else None

    return {
        "id": incident.id,
        "title": incident.title,
        "description": incident.description,
        "source": incident.source.value,
        "source_system": incident.source_system,
        "source_reference": incident.source_reference,
        "status": incident.status.value,
        "facts": incident.facts,
        "detected_at": iso(incident.detected_at),
        "awareness_at": iso(incident.awareness_at),
        "classification_confirmed_at": iso(incident.classification_confirmed_at),
        "confirmed_by": incident.confirmed_by.display_label() if incident.confirmed_by else None,
        "created_at": incident.created_at.isoformat(),
        "closed_at": iso(incident.closed_at),
        "closed_by": incident.closed_by.display_label() if incident.closed_by else None,
        "closure_exception": incident.closure_exception,
        "closure_justification": incident.closure_justification,
        "latest_classification": serialize_classification_run(latest_run) if latest_run else None,
        "confirmed_classification": serialize_classification_run(confirmed_run) if confirmed_run else None,
        "drafts": [serialize_draft(d) for d in incident.drafts],
        "clocks": serialize_clocks(incident, clock_service.compute_incident_clocks(incident, confirmed_run)),
    }
