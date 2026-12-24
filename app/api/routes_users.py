"""JSON API for accounts. Same rules as the Users pages: both call
services.user_service."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth.deps import api_permission, get_current_user
from ..database import get_db
from ..models import Role, User
from ..schemas.base import RequestBody
from ..services import user_service
from ..services.permissions import Action
from ..services.user_service import UserError, UserExists

router = APIRouter(prefix="/api/users", tags=["users"])


class UserCreateIn(RequestBody):
    email: str = Field(max_length=320)
    full_name: str = Field(max_length=200)
    role: Role
    password: str = Field(max_length=200)


class UserUpdateIn(RequestBody):
    full_name: str | None = Field(default=None, max_length=200)
    role: Role | None = None
    is_active: bool | None = None


class PasswordResetIn(RequestBody):
    password: str = Field(max_length=200)


def serialize_user(user: User) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role.value,
        "is_active": user.is_active,
        "created_at": user.created_at.isoformat(),
    }


def _refused(exc: UserError) -> HTTPException:
    code = status.HTTP_409_CONFLICT if isinstance(exc, UserExists) else status.HTTP_422_UNPROCESSABLE_CONTENT
    return HTTPException(status_code=code, detail=str(exc))


def _get_user_or_404(
    user_id: str, db: Session = Depends(get_db), _signed_in: User = Depends(get_current_user)
) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    return user


@router.get("")
def list_users(
    db: Session = Depends(get_db), admin: User = Depends(api_permission(Action.MANAGE_USERS))
) -> list[dict]:
    users = db.execute(select(User).order_by(User.full_name)).scalars()
    return [serialize_user(u) for u in users]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateIn,
    db: Session = Depends(get_db),
    admin: User = Depends(api_permission(Action.MANAGE_USERS)),
) -> dict:
    try:
        user = user_service.create_user(
            db,
            email=payload.email,
            full_name=payload.full_name,
            role=payload.role,
            password=payload.password,
            actor=admin,
        )
    except UserError as exc:
        raise _refused(exc) from exc
    return serialize_user(user)


@router.patch("/{user_id}")
def update_user(
    payload: UserUpdateIn,
    user: User = Depends(_get_user_or_404),
    db: Session = Depends(get_db),
    admin: User = Depends(api_permission(Action.MANAGE_USERS)),
) -> dict:
    """Change only the fields sent: name, role, and/or is_active. All or
    nothing: if any part is refused, none of it is saved."""
    try:
        if payload.full_name is not None or payload.role is not None:
            user_service.update_user(
                db,
                user,
                full_name=payload.full_name if payload.full_name is not None else user.full_name,
                role=payload.role or user.role,
                actor=admin,
                commit=False,
            )
        if payload.is_active is not None:
            user_service.set_active(db, user, payload.is_active, actor=admin, commit=False)
        db.commit()
    except UserError as exc:
        db.rollback()
        raise _refused(exc) from exc
    return serialize_user(user)


@router.post("/{user_id}/password", status_code=status.HTTP_204_NO_CONTENT)
def reset_password(
    payload: PasswordResetIn,
    user: User = Depends(_get_user_or_404),
    db: Session = Depends(get_db),
    admin: User = Depends(api_permission(Action.MANAGE_USERS)),
) -> None:
    try:
        user_service.reset_password(db, user, payload.password, actor=admin)
    except UserError as exc:
        raise _refused(exc) from exc
