"""Orchestrates draft generation, editing, export and submission: gathers
the grounded context (incident facts, confirmed classification, customer
config, deadlines), calls app.drafting, and persists + audits the result.

Guard rule from the build spec: "before any draft can be exported" the
classification must be confirmed by a named human. This module is the
only place that constructs or mutates a Draft row, so the guard cannot be
skipped by a route forgetting to check.
"""

from __future__ import annotations

import difflib
import hashlib
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..clocks.utils import ensure_utc
from ..config import get_settings
from ..drafting import generate_draft
from ..drafting.export import export_to_docx, export_to_pdf
from ..drafting.generator import DETERMINISTIC_MODEL_LABEL, extract_placeholders
from ..drafting.llm_client import NonEuLlmBlocked, build_llm_client
from ..models import ClassificationRun, CustomerConfig, Draft, DraftStage, DraftStatus, Incident, User
from . import approval_service, clock_service, deadline_service, permissions
from .clock_service import FRAMEWORK_STAGES, STAGE_DEADLINE_LABEL
from .permissions import Action

MEDIA_TYPES = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
}


class DraftNotAllowedError(Exception):
    """A draft action was requested before its precondition held: no
    confirmed classification, framework not reportable, unknown stage."""


class DraftLockedError(DraftNotAllowedError):
    """The draft is recorded as submitted, so its text is the record of what
    the authority received. A correction is a new draft version."""


POLISH_PENDING = "pending"
POLISH_ACCEPTED = "accepted"


def sha256_hex(data: str | bytes) -> str:
    """Hash recorded in the audit trail so anyone can later check that a
    stored or exported text is the one that was generated, edited or sent."""
    return hashlib.sha256(data.encode("utf-8") if isinstance(data, str) else data).hexdigest()


def export_filename(draft: Draft, fmt: str) -> str:
    return f"{draft.incident_id}-{draft.stage.value}-v{draft.version}.{fmt}"


def _require_confirmed(confirmed_run: ClassificationRun | None) -> ClassificationRun:
    if confirmed_run is None:
        raise DraftNotAllowedError("Classification must be confirmed by a named human first")
    return confirmed_run


def _next_version(incident: Incident, stage: str) -> int:
    existing = [d.version for d in incident.drafts if d.stage.value == stage]
    return max(existing, default=0) + 1


def _build_context(
    incident: Incident,
    confirmed_run: ClassificationRun,
    customer: CustomerConfig,
    framework: str,
    stage: str,
) -> dict:
    clock = clock_service.compute_incident_clocks(incident, confirmed_run).get(framework)
    deadline = None
    if clock:
        deadline = next((d for d in clock.deadlines if d.label == STAGE_DEADLINE_LABEL[stage]), None)

    def utc_text(dt: datetime | None) -> str | None:
        # The templates label these fields "(UTC)", so the value is plain
        # UTC to the second: no "T", offset or microseconds for a reader.
        return ensure_utc(dt).strftime("%Y-%m-%d %H:%M:%S") if dt else None

    confirmed_by = confirmed_run.confirmed_by.display_label() if confirmed_run.confirmed_by else None
    return {
        "incident": {"id": incident.id, "title": incident.title, "description": incident.description},
        "facts": incident.facts,
        "customer": {
            "entity_name": customer.entity_name,
            # From the profile the deadlines use (frozen at confirmation),
            # so the report names the same member state as its clock.
            "member_state": clock_service.clock_profile(incident, confirmed_run).get("member_state")
            or customer.member_state,
            "dora_authority_name": customer.dora_authority_name,
            "dora_authority_contact": customer.dora_authority_contact,
            "nis2_csirt_or_authority_name": customer.nis2_csirt_or_authority_name,
            "nis2_csirt_or_authority_contact": customer.nis2_csirt_or_authority_contact,
            "gdpr_supervisory_authority_name": customer.gdpr_supervisory_authority_name,
            "gdpr_supervisory_authority_contact": customer.gdpr_supervisory_authority_contact,
        },
        "timestamps": {
            "detected_at": utc_text(incident.detected_at),
            "awareness_at": utc_text(incident.awareness_at),
            "classification_confirmed_at": utc_text(incident.classification_confirmed_at),
            "classified_as_major_at": utc_text(clock_service.dora_classified_as_major_at(incident)),
        },
        "classification": confirmed_run.results.get(framework, {}),
        "deadline_due_at": utc_text(deadline.due_at) if deadline else None,
        "deadline_basis": deadline.basis if deadline else None,
        # From the facts the confirmed decision was made on (brief item C2).
        "data_subject_notification_required": bool(
            confirmed_run.facts_snapshot.get("breach_likely_high_risk_to_individuals")
        ),
        "confirmed_by": confirmed_by,
    }


def generate_incident_draft(
    db: Session,
    incident: Incident,
    confirmed_run: ClassificationRun | None,
    customer: CustomerConfig,
    *,
    framework: str,
    stage: str,
    actor: User,
) -> Draft:
    permissions.require(actor, Action.GENERATE_DRAFT)
    confirmed_run = _require_confirmed(confirmed_run)
    if stage not in FRAMEWORK_STAGES.get(framework, ()):
        raise DraftNotAllowedError(f"Unknown framework/stage combination: {framework}/{stage}")
    if confirmed_run.results.get(framework, {}).get("result") != "reportable":
        raise DraftNotAllowedError(
            f"Incident is not confirmed as reportable under {framework.upper()}; nothing to notify"
        )

    llm_client = None
    llm_note = None
    try:
        llm_client = build_llm_client(get_settings(), admin_allows_non_eu=customer.allow_non_eu_llm)
    except NonEuLlmBlocked as exc:
        llm_note = f"LLM blocked by EU data-residency guard: {exc}"

    result = generate_draft(
        stage=stage,
        context=_build_context(incident, confirmed_run, customer, framework, stage),
        llm_client=llm_client,
        llm_note=llm_note,
    )

    draft = Draft(
        incident_id=incident.id,
        framework=framework,
        stage=DraftStage(stage),
        version=_next_version(incident, stage),
        content=result.content,
        placeholders=result.placeholders,
        prompt=result.prompt_used,
        model_used=result.model_used,
        status=DraftStatus.GENERATED,
        created_by_id=actor.id,
        deterministic_content=result.deterministic_content,
        # Polished text waits for a named person; template text needs nobody.
        polish_review=POLISH_PENDING if result.polished else None,
    )
    db.add(draft)
    db.flush()

    append_event(
        db,
        event_type="draft.generated",
        summary=f"{actor.display_label()} generated {stage} draft v{draft.version}",
        payload={
            "draft_id": draft.id,
            "framework": framework,
            "stage": stage,
            "version": draft.version,
            "model_used": result.model_used,
            "llm_note": result.llm_note,
            "placeholder_count": len(result.placeholders),
            "content_sha256": sha256_hex(draft.content),
            "polished": result.polished,
            "deterministic_sha256": sha256_hex(result.deterministic_content),
            # The external call, if any: provider, endpoint, model, hashes.
            "llm_call": result.llm_call,
        },
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(draft)
    return draft


def edit_draft(db: Session, draft: Draft, *, content: str, actor: User) -> Draft:
    permissions.require(actor, Action.EDIT_DRAFT)
    if draft.status is DraftStatus.SUBMITTED or draft.submitted_at is not None:
        raise DraftLockedError(
            "This draft is recorded as submitted and can no longer be edited. "
            "Start a correction to work on a new version."
        )
    before = len(draft.placeholders)
    previous_hash = sha256_hex(draft.content)
    draft.content = content
    draft.placeholders = extract_placeholders(content)
    # Any change after export means the exported file no longer matches.
    draft.status = DraftStatus.EDITED
    db.flush()

    append_event(
        db,
        event_type="draft.edited",
        summary=f"{actor.display_label()} edited {draft.stage.value} draft v{draft.version}",
        payload={
            "draft_id": draft.id,
            "placeholder_count_before": before,
            "placeholder_count_after": len(draft.placeholders),
            "previous_content_sha256": previous_hash,
            "content_sha256": sha256_hex(draft.content),
        },
        incident_id=draft.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(draft)
    return draft


def start_correction(db: Session, draft: Draft, *, actor: User) -> Draft:
    """Copy a submitted draft into a new version of the same stage, ready to
    edit. The submitted version stays exactly as it was sent."""
    permissions.require(actor, Action.START_CORRECTION)
    if draft.submitted_at is None:
        raise DraftNotAllowedError("Only a submitted draft needs a correction; edit this one directly")
    correction = Draft(
        incident_id=draft.incident_id,
        framework=draft.framework,
        stage=draft.stage,
        version=_next_version(draft.incident, draft.stage.value),
        content=draft.content,
        placeholders=extract_placeholders(draft.content),
        prompt=draft.prompt,
        model_used=f"correction of v{draft.version}",
        status=DraftStatus.EDITED,
        created_by_id=actor.id,
        deterministic_content=draft.deterministic_content,
        polish_review=draft.polish_review,
        polish_accepted_by_id=draft.polish_accepted_by_id,
        polish_accepted_at=draft.polish_accepted_at,
    )
    db.add(correction)
    db.flush()

    append_event(
        db,
        event_type="draft.correction_started",
        summary=(
            f"{actor.display_label()} started a correction of {draft.stage.value} "
            f"v{draft.version} as v{correction.version}"
        ),
        payload={
            "draft_id": correction.id,
            "source_draft_id": draft.id,
            "stage": draft.stage.value,
            "version": correction.version,
            "content_sha256": sha256_hex(correction.content),
        },
        incident_id=draft.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(correction)
    return correction


def polish_diff(draft: Draft) -> list[tuple[str, str]]:
    """Line diff from the template text to the current text: (" ", line)
    unchanged, ("-", line) only in the template, ("+", line) only in the
    current text. Empty when there is no template text to compare with."""
    if draft.deterministic_content is None:
        return []
    out = []
    for line in difflib.ndiff(draft.deterministic_content.splitlines(), draft.content.splitlines()):
        op, text = line[:1], line[2:]
        if op in (" ", "-", "+"):
            out.append((op, text))
    return out


def _require_pending_polish(draft: Draft) -> None:
    if draft.polish_review != POLISH_PENDING:
        raise DraftNotAllowedError("There is no AI-polished text waiting for review on this draft")


def accept_polish(db: Session, draft: Draft, *, actor: User) -> Draft:
    """A named person accepts the polished text after reviewing the diff."""
    permissions.require(actor, Action.REVIEW_POLISH)
    _require_pending_polish(draft)
    draft.polish_review = POLISH_ACCEPTED
    draft.polish_accepted_by_id = actor.id
    draft.polish_accepted_at = datetime.now(UTC)
    db.flush()
    append_event(
        db,
        event_type="draft.polish_accepted",
        summary=(
            f"{actor.display_label()} accepted the AI-polished text of {draft.stage.value} v{draft.version}"
        ),
        payload={
            "draft_id": draft.id,
            "model_used": draft.model_used,
            "content_sha256": sha256_hex(draft.content),
            "deterministic_sha256": sha256_hex(draft.deterministic_content)
            if draft.deterministic_content is not None
            else None,
        },
        incident_id=draft.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(draft)
    return draft


def discard_polish(db: Session, draft: Draft, *, actor: User) -> Draft:
    """Throw the polish away and go back to the template text."""
    permissions.require(actor, Action.REVIEW_POLISH)
    _require_pending_polish(draft)
    if draft.submitted_at is not None:
        raise DraftLockedError("This draft is recorded as submitted and can no longer be changed")
    if draft.deterministic_content is None:
        raise DraftNotAllowedError("This draft predates stored template text; generate a new version instead")
    discarded_hash = sha256_hex(draft.content)
    polished_by = draft.model_used
    draft.content = draft.deterministic_content
    draft.placeholders = extract_placeholders(draft.content)
    draft.model_used = DETERMINISTIC_MODEL_LABEL
    draft.polish_review = None
    db.flush()
    append_event(
        db,
        event_type="draft.polish_discarded",
        summary=(
            f"{actor.display_label()} discarded the AI-polished text of {draft.stage.value} "
            f"v{draft.version} and kept the template text"
        ),
        payload={
            "draft_id": draft.id,
            "discarded_model": polished_by,
            "discarded_sha256": discarded_hash,
            "content_sha256": sha256_hex(draft.content),
        },
        incident_id=draft.incident_id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    db.refresh(draft)
    return draft


def export_draft(
    db: Session,
    draft: Draft,
    incident: Incident,
    confirmed_run: ClassificationRun | None,
    *,
    fmt: str,
    actor: User,
) -> bytes:
    permissions.require(actor, Action.EXPORT_DRAFT)
    _require_confirmed(confirmed_run)
    if draft.polish_review == POLISH_PENDING:
        raise DraftNotAllowedError(
            "This draft contains AI-polished text. A named person must review the changes and "
            "accept the polished text (or discard it) before it can be exported."
        )
    if fmt not in MEDIA_TYPES:
        raise ValueError("Export format must be 'docx' or 'pdf'")

    title = f"{incident.title} - {draft.stage.value}"
    data = (
        export_to_docx(draft.content, title=title)
        if fmt == "docx"
        else export_to_pdf(draft.content, title=title)
    )

    if draft.status is not DraftStatus.SUBMITTED:
        draft.status = DraftStatus.EXPORTED
    draft.exported_at = datetime.now(UTC)
    draft.exported_format = fmt
    db.flush()

    append_event(
        db,
        event_type="draft.exported",
        summary=f"{actor.display_label()} exported {draft.stage.value} v{draft.version} as {fmt.upper()}",
        payload={
            "draft_id": draft.id,
            "format": fmt,
            "version": draft.version,
            "content_sha256": sha256_hex(draft.content),
            "file_sha256": sha256_hex(data),
            "filename": export_filename(draft, fmt),
        },
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    db.commit()
    return data


def mark_draft_submitted(
    db: Session, draft: Draft, *, actor: User, submitted_at: datetime | None = None
) -> Draft:
    """Record that a human sent this draft to the authority.

    Corvin never submits anything itself (out of scope by design), but the
    moment of submission matters: DORA's intermediate and final clocks run
    from the previous report, so recording it is what turns those clocks
    from provisional projections into authoritative deadlines.
    """
    permissions.require(actor, Action.RECORD_SUBMISSION)
    if draft.submitted_at is not None:
        raise DraftNotAllowedError("This draft is already recorded as submitted")
    incident = draft.incident
    confirmed = [r for r in incident.classification_runs if r.is_confirmed]
    _require_confirmed(confirmed[-1] if confirmed else None)

    draft.submitted_at = submitted_at or datetime.now(UTC)
    draft.status = DraftStatus.SUBMITTED
    db.flush()

    append_event(
        db,
        event_type="draft.submitted",
        summary=f"{actor.display_label()} recorded {draft.stage.value} v{draft.version} as submitted",
        payload={
            "draft_id": draft.id,
            "submitted_at": draft.submitted_at.isoformat(),
            "content_sha256": sha256_hex(draft.content),
        },
        incident_id=incident.id,
        actor_id=actor.id,
        actor_label=actor.display_label(),
    )
    # It applies at once, so the clocks that run from it start; the
    # milestone stays open until a second person checks it (brief item C6).
    milestone = (
        f"{draft.framework.upper()} {STAGE_DEADLINE_LABEL[draft.stage.value].lower()} v{draft.version}"
    )
    approval_service.request_submission_check(
        db, incident, draft, milestone=milestone, actor=actor, now=datetime.now(UTC)
    )
    deadline_service.record(
        db, incident, trigger=f"{draft.stage.value} v{draft.version} recorded as submitted", actor=actor
    )
    db.commit()
    db.refresh(draft)
    return draft
