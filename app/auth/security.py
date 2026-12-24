from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import bcrypt
import jwt
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import get_settings
from ..models import User

SESSION_COOKIE = "corvin_session"
# The only algorithm session tokens are signed with and accepted in.
JWT_ALGORITHM = "HS256"


# How much work one password check is; each step doubles it.
BCRYPT_ROUNDS = 12
# Checked when there is no account to check: the hash of a random password
# nobody has kept, at the same cost as a real one.
NOBODYS_HASH = "$2b$12$jBkBP6tobPcld0H6Zl6DL.dEGFEQVONh8G4kxah7vh4XADvF8AlRi"


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(BCRYPT_ROUNDS)).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except ValueError:
        return False


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    # Case-insensitive: "Ada@Example.com" and "ada@example.com" are one account.
    match = func.lower(User.email) == email.strip().lower()
    user = db.execute(select(User).where(match)).scalar_one_or_none()
    # The same work whether or not the account exists or is active, so the
    # time an answer takes does not tell.
    right = verify_password(password, user.hashed_password if user else NOBODYS_HASH)
    return user if user is not None and user.is_active and right else None


def create_access_token(subject: str, extra_claims: dict[str, Any] | None = None) -> str:
    settings = get_settings()
    expire = datetime.now(UTC) + timedelta(minutes=settings.access_token_expire_minutes)
    to_encode: dict[str, Any] = {"sub": subject, "exp": expire, **(extra_claims or {})}
    return jwt.encode(to_encode, settings.jwt_secret_key, algorithm=JWT_ALGORITHM)


def issue_token(user: User) -> str:
    """The one way to mint a session token for a user. `sv` ties it to the
    user's current session_version, so bumping that revokes it."""
    return create_access_token(
        subject=user.id, extra_claims={"role": user.role.value, "sv": user.session_version}
    )


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Claims of a valid token, or None for anything else.

    `algorithms` is pinned to the one Corvin signs with, so a token
    signed with any other (including `none`) is rejected rather than
    trusted. InvalidTokenError covers expiry, bad signatures, a wrong
    algorithm and malformed input alike.
    """
    settings = get_settings()
    try:
        return jwt.decode(token, settings.jwt_secret_key, algorithms=[JWT_ALGORITHM])
    except jwt.InvalidTokenError:
        return None


def set_session_cookie(response, token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.is_production,
        max_age=settings.access_token_expire_minutes * 60,
    )
