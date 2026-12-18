from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..auth.deps import api_permission
from ..database import get_db
from ..models import CustomerConfig, Draft, Incident, User
from ..schemas.incident import AuthorityAnswerIn, DraftGenerateIn, DraftUpdateIn, SubmissionIn
from ..services import draft_service, incident_service
from ..services.permissions import Action
from .deps import get_customer_config, get_incident_or_404
from .serializers import serialize_draft

router = APIRouter(prefix="/api/incidents/{incident_id}/drafts", tags=["drafts"])


def get_draft_or_404(
    draft_id: str, incident: Incident = Depends(get_incident_or_404), db: Session = Depends(get_db)
) -> Draft:
    draft = db.get(Draft, draft_id)
    if draft is None or draft.incident_id != incident.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Draft not found")
    return draft


@router.post("", status_code=status.HTTP_201_CREATED)
def generate_draft_endpoint(
    payload: DraftGenerateIn,
    incident: Incident = Depends(get_incident_or_404),
    customer: CustomerConfig = Depends(get_customer_config),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.GENERATE_DRAFT)),
) -> dict:
    try:
        draft = draft_service.generate_incident_draft(
            db,
            incident,
            incident_service.latest_confirmed_run(incident),
            customer,
            framework=payload.framework,
            stage=payload.stage,
            actor=user,
        )
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.patch("/{draft_id}")
def edit_draft_endpoint(
    payload: DraftUpdateIn,
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_DRAFT)),
) -> dict:
    try:
        draft = draft_service.edit_draft(db, draft, content=payload.content, actor=user)
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.post("/{draft_id}/correction", status_code=status.HTTP_201_CREATED)
def start_correction_endpoint(
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.START_CORRECTION)),
) -> dict:
    """Start a correction of a submitted draft as a new version."""
    try:
        correction = draft_service.start_correction(db, draft, actor=user)
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(correction)


@router.post("/{draft_id}/accept-polish")
def accept_polish_endpoint(
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.REVIEW_POLISH)),
) -> dict:
    """Accept AI-polished text after reviewing `polish_diff`; required before export."""
    try:
        draft = draft_service.accept_polish(db, draft, actor=user)
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.post("/{draft_id}/discard-polish")
def discard_polish_endpoint(
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.REVIEW_POLISH)),
) -> dict:
    """Throw the AI polish away and keep the template text."""
    try:
        draft = draft_service.discard_polish(db, draft, actor=user)
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.post("/{draft_id}/approve")
def approve_endpoint(
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.APPROVE_DRAFT)),
) -> dict:
    """Approve the final text, which is what may be sent. Editing withdraws it."""
    try:
        draft = draft_service.approve_draft(db, draft, actor=user)
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.post("/{draft_id}/submitted")
def mark_submitted_endpoint(
    payload: SubmissionIn | None = None,
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.RECORD_SUBMISSION)),
) -> dict:
    """Record that a human sent this approved draft to the authority, with
    the time the authority shows, the hash of the file sent and its
    reference or receipt. DORA's intermediate/final clocks run from that time."""
    payload = payload or SubmissionIn()
    try:
        draft = draft_service.mark_draft_submitted(db, draft, actor=user, **payload.model_dump())
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.post("/{draft_id}/authority-answer")
def authority_answer_endpoint(
    payload: AuthorityAnswerIn,
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.RECORD_SUBMISSION)),
) -> dict:
    """Record the authority's answer to a sent draft. A rejection opens its
    milestone again; a correction is a new version."""
    try:
        draft = draft_service.record_authority_answer(db, draft, actor=user, **payload.model_dump())
    except draft_service.AuthorityAnswerError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return serialize_draft(draft)


@router.post("/{draft_id}/export")
def export_draft_endpoint(
    fmt: str,
    draft: Draft = Depends(get_draft_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EXPORT_DRAFT)),
) -> Response:
    incident = draft.incident
    try:
        data = draft_service.export_draft(
            db, draft, incident, incident_service.latest_confirmed_run(incident), fmt=fmt, actor=user
        )
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return Response(
        content=data,
        media_type=draft_service.MEDIA_TYPES[fmt],
        headers={
            "Content-Disposition": f'attachment; filename="{draft_service.export_filename(draft, fmt)}"'
        },
    )
