from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from ..auth.deps import api_permission
from ..database import get_db
from ..models import CustomerConfig, Incident, IncidentSource, IncidentStatus, User
from ..schemas.incident import (
    AwarenessIn,
    ClassificationConfirmIn,
    ErasureIn,
    IncidentCloseIn,
    IncidentCreateManual,
    IncidentFactsUpdate,
    IncidentReopenIn,
    IndividualsExemptionIn,
    LaterDiscoveryIn,
    LaterFinalReportIn,
    MasCallIn,
    PostIncidentReviewIn,
    ProfileCorrectionIn,
    ProposalRejectIn,
    ReportFormIn,
)
from ..services import (
    approval_service,
    draft_service,
    erasure_service,
    incident_service,
    individuals_service,
    mas_call_service,
    post_incident_service,
    profile_service,
    reminder_service,
)
from ..services.dashboard_service import search_clause
from ..services.official_form import AnswersRefused, FormNotNeeded, OfficialForm
from ..services.permissions import Action
from .deps import get_customer_config, get_incident_or_404, requested_form
from .serializers import serialize_duties, serialize_form, serialize_incident, serialize_reminder

router = APIRouter(prefix="/api/incidents", tags=["incidents"])


@router.get("")
def list_incidents(
    response: Response,
    q: str = Query(default="", max_length=200, description="Search title, description, source and ID"),
    status_filter: Literal["open", "closed"] | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=10**9),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW)),
) -> list[dict]:
    """Newest first. The total matching count is in the X-Total-Count header."""
    conditions = [search_clause(q)]
    if status_filter == "open":
        conditions.append(Incident.status != IncidentStatus.CLOSED)
    elif status_filter == "closed":
        conditions.append(Incident.status == IncidentStatus.CLOSED)

    response.headers["X-Total-Count"] = str(
        db.scalar(select(func.count()).select_from(Incident).where(*conditions)) or 0
    )
    page = (
        select(Incident)
        .where(*conditions)
        .options(
            selectinload(Incident.classification_runs),
            selectinload(Incident.drafts),
            selectinload(Incident.approvals),
            selectinload(Incident.confirmed_by),
        )
        .order_by(Incident.created_at.desc(), Incident.id.desc())
        .offset(offset)
        .limit(limit)
    )
    return [serialize_incident(i) for i in db.execute(page).scalars()]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident_manual(
    payload: IncidentCreateManual,
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CREATE_INCIDENT)),
) -> dict:
    try:
        incident = incident_service.create_incident(
            db,
            title=payload.title,
            description=payload.description,
            source=IncidentSource.MANUAL,
            facts=payload.facts.to_engine_dict(),
            detected_at=payload.detected_at,
            awareness_at=payload.awareness_at,
            created_by=user,
        )
    except incident_service.IncidentInputError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.get("/{incident_id}")
def get_incident(
    incident: Incident = Depends(get_incident_or_404), user: User = Depends(api_permission(Action.VIEW))
) -> dict:
    return serialize_incident(incident)


@router.patch("/{incident_id}/facts")
def update_incident_facts(
    payload: IncidentFactsUpdate,
    response: Response,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """Store new facts, which replace all the stored ones, and times. With
    `seen`, the `facts_version` you read, a change someone else made since
    then answers 409 instead of being undone. A time that would move a deadline later
    on a confirmed incident is held for a second person: 202, with the check
    in `approvals`."""
    try:
        held = incident_service.update_facts(
            db,
            incident,
            facts=payload.facts.to_engine_dict(),
            detected_at=payload.detected_at,
            awareness_at=payload.awareness_at,
            actor=user,
            reason=payload.reason,
            seen=payload.seen,
        )
    except (incident_service.IncidentInputError, approval_service.ApprovalReasonError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if held is not None:
        response.status_code = status.HTTP_202_ACCEPTED
    return serialize_incident(incident)


@router.get("/{incident_id}/dora-form")
@router.get("/{incident_id}/uk-form")
@router.get("/{incident_id}/mas-form")
def get_form(
    incident: Incident = Depends(get_incident_or_404),
    config: CustomerConfig = Depends(get_customer_config),
    form: OfficialForm = Depends(requested_form),
    user: User = Depends(api_permission(Action.VIEW)),
) -> dict:
    """The official form for the report that is due, DORA's (Implementing
    Regulation 2025/302), the one of the FCA and the PRA (SUP 15 Annex 15) or
    MAS's: every field with its value, and what is missing."""
    try:
        return serialize_form(form, incident, config)
    except FormNotNeeded as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.patch("/{incident_id}/dora-form")
@router.patch("/{incident_id}/uk-form")
@router.patch("/{incident_id}/mas-form")
def save_form(
    payload: ReportFormIn,
    incident: Incident = Depends(get_incident_or_404),
    config: CustomerConfig = Depends(get_customer_config),
    form: OfficialForm = Depends(requested_form),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """Answer fields of the form. Fields left out keep their answers."""
    try:
        form.save(db, incident, payload.answers, actor=user, home=config.member_state)
        return serialize_form(form, incident, config)
    except FormNotNeeded as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except AnswersRefused as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc


@router.put("/{incident_id}/post-incident-review")
def save_post_incident_review(
    payload: PostIncidentReviewIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """Record the review after a major incident. While it lacks something it
    stays in `duties`."""
    run = incident_service.latest_confirmed_run(incident)
    try:
        post_incident_service.save(db, incident, run, payload.model_dump(mode="json"), actor=user)
    except post_incident_service.NotNeeded as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except post_incident_service.ReviewError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/awareness")
def confirm_awareness(
    payload: AwarenessIn,
    response: Response,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """Confirm the awareness time as it stands, or give the right one (brief
    item H2). The person is recorded by name. A time that would move a
    deadline later on a confirmed incident is held for a second person: 202,
    with the check in `approvals`."""
    try:
        held = incident_service.confirm_awareness(
            db, incident, awareness_at=payload.awareness_at, actor=user, reason=payload.reason
        )
    except (incident_service.IncidentInputError, approval_service.ApprovalReasonError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if held is not None:
        response.status_code = status.HTTP_202_ACCEPTED
    return serialize_incident(incident)


@router.post("/{incident_id}/later-final")
def put_off_final_report(
    payload: LaterFinalReportIn,
    response: Response,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """The UK final report can't be sent within 30 working days: the day it
    will be, at most 60 after it was resolved, and why (SUP 15.18.9R(2)). Or
    the later day that MAS allowed for the final report (Notice FSM-N05,
    paragraph 8). A second person has to agree: 202, with the check in
    `approvals`."""
    try:
        held = incident_service.put_off_final_report(
            db, incident, expected_on=payload.expected_on, actor=user, reason=payload.reason
        )
    except (incident_service.IncidentInputError, approval_service.ApprovalReasonError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if held is not None:
        response.status_code = status.HTTP_202_ACCEPTED
    return serialize_incident(incident)


@router.post("/{incident_id}/later-discovery")
def record_discovery(
    payload: LaterDiscoveryIn,
    response: Response,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """A firm under MAS found out later than it detected the incident how
    serious it is, which MAS's deadlines run from. A second person has to
    agree: 202, with the check in `approvals`. The detection time takes it back."""
    try:
        held = incident_service.record_discovery(
            db, incident, discovered_at=payload.discovered_at, actor=user, reason=payload.reason
        )
    except (incident_service.IncidentInputError, approval_service.ApprovalReasonError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if held is not None:
        response.status_code = status.HTTP_202_ACCEPTED
    return serialize_incident(incident)


@router.post("/{incident_id}/mas-call", status_code=status.HTTP_201_CREATED)
def record_mas_call(
    payload: MasCallIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.RECORD_SUBMISSION)),
) -> dict:
    """Record the phone call to MAS: when, who called and who answered. It
    needs no confirmed classification. It counts once a second person checked
    it, and is then in `drafts` with the stage `mas_call`."""
    try:
        mas_call_service.record(db, incident, actor=user, **payload.model_dump())
    except draft_service.AlreadySubmittedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except draft_service.DraftNotAllowedError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    db.refresh(incident)
    return serialize_incident(incident)


@router.get("/{incident_id}/reminders")
def list_reminders(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW)),
) -> dict:
    """The incident's reminders, newest first, with each delivery's state."""
    return {"reminders": [serialize_reminder(r) for r in reminder_service.reminders_for(db, incident)]}


@router.post("/{incident_id}/reminders/acknowledge")
def acknowledge_reminders(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.ACKNOWLEDGE_REMINDERS)),
) -> dict:
    """Someone is on it: stop the escalation of the open reminders (brief
    item H3). Answers how many were acknowledged; 0 when none were open."""
    return {"acknowledged": reminder_service.acknowledge(db, incident, actor=user)}


@router.post("/{incident_id}/classify")
def classify_incident(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CLASSIFY)),
) -> dict:
    incident_service.run_classification(db, incident, user)
    return serialize_incident(incident)


@router.post("/{incident_id}/classify/confirm")
def confirm_incident_classification(
    payload: ClassificationConfirmIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CONFIRM_CLASSIFICATION)),
) -> dict:
    try:
        incident_service.confirm_classification(
            db, incident, payload.classification_run_id, user, reason=payload.reason
        )
    except (incident_service.StaleClassificationError, incident_service.ProposalPendingError) as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except approval_service.ApprovalReasonError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except incident_service.RunNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/proposal/accept")
def accept_fact_proposal(
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EDIT_FACTS)),
) -> dict:
    """Accept the facts a repeat alert proposed as a new version of the
    incident's facts. The classification review stays open until a run is
    confirmed."""
    try:
        incident_service.accept_fact_proposal(db, incident, user)
    except incident_service.NoProposalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except incident_service.IncidentInputError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/proposal/reject")
def reject_fact_proposal(
    body: ProposalRejectIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CONFIRM_CLASSIFICATION)),
) -> dict:
    """Keep the incident's facts and drop the ones a repeat alert proposed,
    with a reason. The rules are re-run on the facts as they are, ready to be
    re-confirmed."""
    try:
        incident_service.reject_fact_proposal(db, incident, user, reason=body.reason)
    except incident_service.NoProposalError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except incident_service.ProposalReasonError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/individuals-exemption", status_code=status.HTTP_202_ACCEPTED)
def ask_individuals_exemption(
    body: IndividualsExemptionIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.EXEMPT_NOTICE)),
) -> dict:
    """Ask a second person to agree that a condition of GDPR Article 34(3) is
    met, so the people affected need not be told one by one, or one of PDPA
    section 26D(5) to (7), so they are not told. The check is in `approvals`;
    until it is agreed the notice stays in `duties`."""
    try:
        individuals_service.claim(
            db,
            incident,
            incident_service.latest_confirmed_run(incident),
            condition=body.condition,
            reason=body.reason,
            actor=user,
        )
    except (individuals_service.ExemptionError, approval_service.ApprovalReasonError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/close")
def close_incident(
    body: IncidentCloseIn | None = None,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CLOSE_INCIDENT)),
) -> dict:
    body = body or IncidentCloseIn()
    try:
        incident_service.close_incident(
            db,
            incident,
            actor=user,
            root_cause=body.root_cause,
            exception=body.exception,
            justification=body.justification,
        )
    except incident_service.ClosureBlockedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "message": str(exc),
                "open_deadlines": [
                    {
                        "framework": o.framework,
                        "milestone": o.deadline.label,
                        "due_at": o.deadline.due_at.isoformat(),
                    }
                    for o in exc.open_deadlines
                ],
                "open_duties": serialize_duties(exc.duties),
            },
        ) from exc
    except (
        incident_service.ReviewOpenError,
        incident_service.AwarenessMissingError,
        approval_service.ApprovalPendingError,
    ) as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail={"message": str(exc)}) from exc
    except (incident_service.ClosureExceptionError, incident_service.RootCauseError) as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/reopen")
def reopen_incident(
    body: IncidentReopenIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.REOPEN_INCIDENT)),
) -> dict:
    """Reopen a closed incident, with a reason, so its facts, times and
    classification can change again. Until then each of those answers 409."""
    try:
        incident_service.reopen_incident(db, incident, actor=user, reason=body.reason)
    except incident_service.NotClosedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except approval_service.ApprovalReasonError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    return serialize_incident(incident)


@router.post("/{incident_id}/profile")
def correct_profile(
    body: ProfileCorrectionIn,
    response: Response,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.CORRECT_PROFILE)),
) -> dict:
    """Correct the profile frozen at confirmation. The deadlines follow the
    new version at once; earlier versions stay in the deadline history. A
    correction that would move a deadline later or drop a regime is held
    for a second person: 202, with the check in `approvals`."""
    try:
        held = profile_service.correct(
            db, incident, actor=user, changes=body.model_dump(exclude={"reason"}), reason=body.reason
        )
    except profile_service.ProfileCorrectionError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    if held is not None:
        response.status_code = status.HTTP_202_ACCEPTED
    db.refresh(incident)
    return serialize_incident(incident)


@router.post("/{incident_id}/erasure", status_code=status.HTTP_202_ACCEPTED)
def request_erasure(
    body: ErasureIn,
    incident: Incident = Depends(get_incident_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.ERASE_PERSONAL_DATA)),
) -> dict:
    """Ask for a closed incident to be erased (brief item H5): `basis` is one
    of retention_ended, erasure_request or entered_by_mistake, and `note`
    says why. Nothing is erased until a different person agrees: 202, with
    the check in `approvals`."""
    try:
        erasure_service.request_incident_erasure(db, incident, actor=user, basis=body.basis, note=body.note)
    except erasure_service.ErasureInputError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except erasure_service.ErasureError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    db.refresh(incident)
    return serialize_incident(incident)
