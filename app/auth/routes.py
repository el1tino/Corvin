from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from ..database import get_db
from ..models import User
from .deps import get_current_user
from .security import SESSION_COOKIE, create_access_token, set_session_cookie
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

    token = create_access_token(subject=user.id, extra_claims={"role": user.role.value})
    set_session_cookie(response, token)
    return {"access_token": token, "token_type": "bearer", "role": user.role.value}


@router.post("/logout")
def logout(response: Response) -> dict:
    response.delete_cookie(SESSION_COOKIE)
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(get_current_user)) -> dict:
    return {"id": user.id, "email": user.email, "full_name": user.full_name, "role": user.role.value}
