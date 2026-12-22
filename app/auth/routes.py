from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import Field
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from ..schemas.base import RequestBody
from ..services.permissions import Action
from ..services.user_service import UserError, change_own_password, end_sessions
from .deps import api_permission, resolve_user
from .security import SESSION_COOKIE, issue_token, set_session_cookie
from .throttle import SignInThrottled, sign_in

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/token")
def login(
    request: Request,
    response: Response,
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> dict:
    client_ip = request.client.host if request.client else None
    try:
        user = sign_in(db, form_data.username, form_data.password, client_ip)
    except SignInThrottled as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect email or password")

    token = issue_token(user)
    set_session_cookie(response, token)
    return {
        "access_token": token,
        "token_type": "bearer",
        "role": user.role.value,
        # True: every other call answers 403 until POST /auth/password.
        "must_change_password": user.must_change_password,
    }


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    """Ends every session of the caller, browser and API tokens alike.
    Always succeeds, so an expired session can still clear its cookie."""
    scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
    token = bearer if scheme.lower() == "bearer" else request.cookies.get(SESSION_COOKIE)
    user = resolve_user(db, token)
    if user is not None:
        end_sessions(db, user)
        db.commit()
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(api_permission(Action.OWN_ACCOUNT))) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role.value,
        "must_change_password": user.must_change_password,
    }


class PasswordChangeIn(RequestBody):
    current_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


@router.post("/password")
def change_password(
    payload: PasswordChangeIn,
    response: Response,
    user: User = Depends(api_permission(Action.OWN_ACCOUNT)),
    db: Session = Depends(get_db),
) -> dict:
    """Change your own password. Every existing token (this one included)
    stops working; the response carries a fresh one."""
    try:
        change_own_password(db, user, payload.current_password, payload.new_password)
    except UserError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    token = issue_token(user)
    set_session_cookie(response, token)
    return {"access_token": token, "token_type": "bearer"}
