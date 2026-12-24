"""A second person's check on a decision (brief item C6): agree, disagree,
or settle it alone on the emergency path."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from ..auth.deps import api_permission, get_current_user
from ..database import get_db
from ..models import Approval, User
from ..schemas.incident import ApprovalEmergencyIn, ApprovalNoteIn
from ..services import approval_service
from ..services.permissions import Action
from .serializers import serialize_approval

router = APIRouter(prefix="/api/approvals", tags=["approvals"])


def _check_or_404(
    approval_id: str, db: Session = Depends(get_db), _signed_in: User = Depends(get_current_user)
) -> Approval:
    check = db.get(Approval, approval_id)
    if check is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Check not found")
    return check


def _answer(step: Callable[[], Approval]) -> dict:
    try:
        return serialize_approval(step())
    except approval_service.ApprovalNotAllowed as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except approval_service.ApprovalReasonError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except approval_service.ApprovalClosedError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("/{approval_id}")
def get_check(
    check: Approval = Depends(_check_or_404), user: User = Depends(api_permission(Action.VIEW))
) -> dict:
    return serialize_approval(check)


@router.post("/{approval_id}/approve")
def approve_check(
    body: ApprovalNoteIn | None = None,
    check: Approval = Depends(_check_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.DECIDE_CHECK)),
) -> dict:
    """Agree with the decision. Not the person who made it, nor the
    incident's creator."""
    note = (body.note if body else None) or ""
    return _answer(lambda: approval_service.approve(db, check, actor=user, note=note))


@router.post("/{approval_id}/reject")
def reject_check(
    body: ApprovalNoteIn | None = None,
    check: Approval = Depends(_check_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.DECIDE_CHECK)),
) -> dict:
    """Disagree, saying why: the decision is reopened for review."""
    note = (body.note if body else None) or ""
    return _answer(lambda: approval_service.reject(db, check, actor=user, note=note))


@router.post("/{approval_id}/emergency")
def settle_check_alone(
    body: ApprovalEmergencyIn | None = None,
    check: Approval = Depends(_check_or_404),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.DECIDE_CHECK)),
) -> dict:
    """Nobody else can check it now: settle it alone with a reason. It stays
    flagged until someone else reviews it."""
    reason = (body.reason if body else None) or ""
    return _answer(lambda: approval_service.settle_alone(db, check, actor=user, reason=reason))
