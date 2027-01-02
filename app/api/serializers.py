from __future__ import annotations

from typing import Any

from sqlalchemy.orm import object_session

from ..clocks import Deadline, DoraClock, GdprClock, Nis2Clock, UkClock
from ..models import (
    Approval,
    ClassificationRun,
    CustomerConfig,
    DeadlineReminder,
    Draft,
    Incident,
    WebhookDelivery,
)
from ..services import (
    clock_service,
    dora_form_service,
    incident_lock,
    incident_service,
    profile_service,
    rules_service,
)
from ..services.duty_service import Duty
from ..services.official_form import OfficialForm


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
    unchecked = clock_service.unchecked_milestones(incident)
    frameworks: dict[str, Any] = {}
    for framework, clock in clocks.items():
        entry: dict[str, Any] = {
            "deadlines": [
                {
                    **serialize_deadline(d),
                    "met": (framework, d.label) in met,
                    # Recorded as submitted, waiting for a second person's check.
                    "unchecked": (framework, d.label) in unchecked,
                }
                for d in clock.deadlines
            ],
            "anchor_event": clock.anchor_event,
            "anchor_at": clock.anchor_at.isoformat() if clock.anchor_at else None,
            "rule_version": clock.rule_version,
            "profile_version": clock.profile_version,
            "method": clock.method,
        }
        if isinstance(clock, DoraClock):
            entry["capped_by_24h_rule"] = clock.capped_by_24h_rule
            entry["classified_after_24h"] = clock.classified_after_24h
        if isinstance(clock, GdprClock):
            entry["data_subject_notification_required"] = clock.data_subject_notification_required
        if isinstance(clock, Nis2Clock):
            entry["jurisdiction"] = clock.jurisdiction
            entry["authority"] = clock.authority
            entry["notice"] = clock.notice
        if isinstance(clock, UkClock):
            entry["final_due"] = clock.final_due.isoformat() if clock.final_due else None
            entry["final_at_most"] = clock.final_at_most.isoformat() if clock.final_at_most else None
        frameworks[framework] = entry
    nearest = clock_service.nearest_deadline(incident, clocks)
    return {
        "frameworks": frameworks,
        "nearest_deadline": (
            {**serialize_deadline(nearest.deadline), "framework": nearest.framework} if nearest else None
        ),
    }


def serialize_provisional(incident: Incident, profile: dict) -> dict[str, Any] | None:
    """The provisional deadlines and the facts that could still change an
    open outcome (brief item C8); None once a confirmed decision has settled
    every regime, or for a closed incident."""
    provisional = clock_service.provisional_deadlines(incident, profile)
    if not provisional:
        return None
    latest = incident_service.latest_classification_run(incident)
    results = latest.results if latest else {}
    note = clock_service.provisional_note(incident)
    if missing := clock_service.no_awareness_note(incident, provisional):
        note = f"{note} {missing}"
    return {
        "note": note,
        "deadlines": [
            {
                **serialize_deadline(p.deadline),
                "framework": p.framework,
                "anchor_event": p.anchor_event,
                "anchor_at": p.anchor_at.isoformat(),
                "method": p.method,
                "notice": p.notice,
                "unconfirmed_result": results.get(p.framework, {}).get("result"),
            }
            for p in provisional
        ],
        "missing_facts": incident_service.missing_facts(latest),
    }


def serialize_approval(check: Approval) -> dict[str, Any]:
    """A second person's check on a decision (brief item C6)."""

    def label(user):
        return user.display_label() if user else None

    def iso(dt):
        return dt.isoformat() if dt else None

    return {
        "id": check.id,
        "kind": check.kind,
        "status": check.status,
        "emergency": check.emergency_at is not None,
        "frameworks": check.payload.get("frameworks", []),
        "summary": check.summary,
        "requested_by": label(check.requested_by),
        "requested_at": iso(check.requested_at),
        "reason": check.reason,
        "emergency_by": label(check.emergency_by),
        "emergency_at": iso(check.emergency_at),
        "emergency_reason": check.emergency_reason,
        "decided_by": label(check.decided_by),
        "decided_at": iso(check.decided_at),
        "decision_note": check.decision_note,
        # A held change (a clock override or an applicability exclusion):
        # the values it changes and what it would do to the deadlines.
        "from": check.payload.get("from"),
        "to": check.payload.get("to"),
        "effects": check.payload.get("effects", []),
    }


def serialize_classification_run(run: ClassificationRun) -> dict[str, Any]:
    return {
        "id": run.id,
        "created_at": run.created_at.isoformat(),
        "ruleset_versions": run.ruleset_versions,
        "results": run.results,
        "facts_snapshot": run.facts_snapshot,
        "applicability": run.applicability,
        "is_confirmed": run.is_confirmed,
        "confirmed_by": run.confirmed_by.display_label() if run.confirmed_by else None,
        "confirmed_at": run.confirmed_at.isoformat() if run.confirmed_at else None,
        "profile": run.profile,
    }


def serialize_draft(draft: Draft) -> dict[str, Any]:
    newer = dora_form_service.newer_report(draft.incident, draft)

    def iso(dt):
        return dt.isoformat() if dt else None

    return {
        "id": draft.id,
        "framework": draft.framework,
        "stage": draft.stage.value,
        "version": draft.version,
        "status": draft.status.value,
        "content": draft.content,
        "content_version": incident_lock.version_of(draft.content),  # to send back as `seen`
        "placeholders": draft.placeholders,
        "model_used": draft.model_used,
        "created_at": draft.created_at.isoformat(),
        "exported_at": draft.exported_at.isoformat() if draft.exported_at else None,
        "exported_format": draft.exported_format,
        "submitted_at": draft.submitted_at.isoformat() if draft.submitted_at else None,
        # drafted, approved, sent, accepted or rejected (brief item H1).
        "lifecycle": draft.lifecycle,
        "approved_by": draft.approved_by.display_label() if draft.approved_by else None,
        "approved_at": iso(draft.approved_at),
        # The evidence kept with the submission; empty on one recorded before it was kept.
        "submission_recorded_at": iso(draft.submission_recorded_at),
        "sent_file_sha256": draft.sent_file_sha256,
        "sent_file_name": draft.sent_file_name,
        "authority_reference": draft.authority_reference,
        "receipt_sha256": draft.receipt_sha256,
        "submission_verified": draft.submission_verified,
        "authority_answered_at": iso(draft.authority_answered_at),
        "authority_note": draft.authority_note,
        # A DORA report sent after this one: a correction belongs in that one.
        "newer_report_id": newer.id if newer else None,
        # Only on drafts made before AI rewording was removed: "accepted", by
        # whom, or "pending", which can no longer be approved or exported.
        "polish_review": draft.polish_review,
        "polish_accepted_by": draft.polish_accepted_by.display_label() if draft.polish_accepted_by else None,
        "polish_accepted_at": draft.polish_accepted_at.isoformat() if draft.polish_accepted_at else None,
    }


def serialize_incident(incident: Incident) -> dict[str, Any]:
    latest_run = incident_service.latest_classification_run(incident)
    confirmed_run = incident_service.latest_confirmed_run(incident)

    def iso(dt):
        return dt.isoformat() if dt else None

    major_at = clock_service.dora_classified_as_major_at(incident)

    db = object_session(incident)
    assert db is not None  # an incident being answered with is always loaded
    return {
        "id": incident.id,
        "title": incident.title,
        "description": incident.description,
        # Brief item H5: set once the incident was erased; nothing changes it after.
        "erased_at": iso(incident.erased_at),
        # What a person warned about the rules of the laws that apply to it.
        "rule_warnings": rules_service.warnings_for(db, incident),
        "source": incident.source.value,
        "source_system": incident.source_system,
        "source_reference": incident.source_reference,
        "status": incident.status.value,
        "facts": incident.facts,
        # Send it back as `seen` with new facts, so nobody's change is undone.
        "facts_version": incident_service.facts_version(incident),
        "detected_at": iso(incident.detected_at),
        "awareness_at": iso(incident.awareness_at),
        # Brief item H2: what a sending system claimed, when its alert
        # arrived, and who confirmed the awareness time (None: nobody yet).
        "received_at": iso(incident.received_at),
        "claimed_detected_at": iso(incident.claimed_detected_at),
        "claimed_awareness_at": iso(incident.claimed_awareness_at),
        "awareness_confirmed_by": (
            incident.awareness_confirmed_by.display_label() if incident.awareness_confirmed_by else None
        ),
        "awareness_confirmed_at": iso(incident.awareness_confirmed_at),
        "classification_confirmed_at": iso(incident.classification_confirmed_at),
        "dora_classified_as_major_at": iso(major_at),
        "minutes_from_awareness_to_major": (
            int((major_at - incident.awareness_at).total_seconds() // 60)
            if major_at and incident.awareness_at
            else None
        ),
        "regulatory_profile": incident.regulatory_profile,
        "confirmed_by": incident.confirmed_by.display_label() if incident.confirmed_by else None,
        "created_at": incident.created_at.isoformat(),
        "closed_at": iso(incident.closed_at),
        "closed_by": incident.closed_by.display_label() if incident.closed_by else None,
        "closure_exception": incident.closure_exception,
        "closure_justification": incident.closure_justification,
        "root_cause": incident.root_cause,
        # The later day agreed for the UK final report (SUP 15.18.9R(2)).
        "uk_final_expected_on": (
            incident.uk_final_expected_on.isoformat() if incident.uk_final_expected_on else None
        ),
        # MAS: when the firm found out how serious it is, where a second person
        # agreed to a later time than detection, and the later day MAS allowed.
        "mas_discovered_at": iso(incident.mas_discovered_at),
        "mas_final_allowed_on": iso(incident.mas_final_allowed_on),
        # The review after a major incident (DORA Article 13(2)).
        "post_incident_review": incident.post_incident_review,
        # On a combined incident from the repeat check: the incidents it counts together.
        "combines": incident.combines,
        "review": (
            {
                "opened_at": iso(incident.review_opened_at),
                "due_at": iso(incident.review_due_at),
                "reasons": incident.review_reasons or [],
            }
            if incident.review_opened_at
            else None
        ),
        "fact_proposal": incident.fact_proposal,
        "approvals": [serialize_approval(a) for a in incident.approvals],
        "latest_classification": serialize_classification_run(latest_run) if latest_run else None,
        "confirmed_classification": serialize_classification_run(confirmed_run) if confirmed_run else None,
        "drafts": [serialize_draft(d) for d in incident.drafts],
        "clocks": serialize_clocks(incident, clock_service.compute_incident_clocks(incident, confirmed_run)),
        "provisional": serialize_provisional(incident, profile_service.governing(db, incident)),
        "duties": serialize_duties(incident_service.open_duties(incident)),
    }


def serialize_form(form: OfficialForm, incident: Incident, config: CustomerConfig) -> dict[str, Any]:
    """The official form for the report that is due. `value` is the text as
    the form writes it and `answer` what PATCH takes; `needed` is null where
    only a person can tell whether the field applies."""
    run = incident_service.latest_confirmed_run(incident)
    stage = form.report_due(incident, run)
    assert run is not None  # no report is due without a decision
    answers = form.answers_for(incident)
    return {
        "incident_id": incident.id,
        "report": stage,
        "missing": [e.field.key for e in form.missing(incident, run, config, stage)],
        "fields": [
            {
                form.key_name: e.field.key,
                "name": e.field.name,
                "kind": e.field.kind,
                "value": e.text,
                "needed": e.needed,
                "only_if": e.field.only_if or None,
                **(
                    {"source": e.source}
                    if e.field.kind == "given"
                    else {
                        "answer": answers.get(e.field.key),
                        "choices": [
                            choice for _, options in form.choice_groups(e.field) for choice, _ in options
                        ],
                    }
                ),
            }
            for e in form.entries(incident, run, config, stage).values()
        ],
    }


def serialize_duties(duties: list[Duty]) -> list[dict[str, Any]]:
    """What the law asks for besides the reports with a time limit; `stage`
    is the text to draft."""
    return [{"stage": duty.stage, "what": duty.what, "why": duty.why} for duty in duties]


def serialize_delivery(delivery: WebhookDelivery) -> dict[str, Any]:
    return {
        "id": delivery.id,
        "received_at": delivery.received_at.isoformat(),
        "outcome": delivery.outcome.value,
        "status_code": delivery.status_code,
        "source": delivery.source,
        "signed": delivery.signed,
        "message_id": delivery.message_id,
        "body_sha256": delivery.body_sha256,
        "body_bytes": delivery.body_bytes,
        "detail": delivery.detail,
        "incident_id": delivery.incident_id,
        "quarantined_body": delivery.quarantined_body,
    }


def _iso(value) -> str | None:
    return value.isoformat() if value is not None else None


def serialize_reminder(reminder: DeadlineReminder) -> dict[str, Any]:
    """A reminder and where each copy of it went (brief item H3)."""
    return {
        "id": reminder.id,
        "raised_at": reminder.created_at.isoformat(),
        "framework": reminder.framework,
        "milestone": reminder.milestone,
        "kind": reminder.kind,
        "due_at": reminder.due_at.isoformat(),
        "subject": reminder.subject,
        "open": reminder.is_open,
        "acknowledged_at": _iso(reminder.acknowledged_at),
        "acknowledged_by": reminder.acknowledged_by.display_label() if reminder.acknowledged_by else None,
        "resolved_at": _iso(reminder.resolved_at),
        # Before delivery tracking (migration 0017): where it was delivered.
        "legacy_channels": None if reminder.tracked else list(reminder.channels or []),
        "deliveries": [
            {
                "audience": d.audience,
                "channel": d.channel,
                "status": d.status,
                "attempts": d.attempts,
                "next_attempt_at": _iso(d.next_attempt_at) if d.status == "pending" else None,
                "sent_at": _iso(d.sent_at),
                "last_error": d.last_error or None,
            }
            for d in reminder.deliveries
        ],
    }
