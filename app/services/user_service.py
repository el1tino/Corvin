"""Managing who can sign in: accounts, roles, passwords and sessions.

Every change is an audit event, because who could act on an incident, and
since when, is part of the evidence a regulator may ask for. Passwords never
reach the audit trail.

Two rules keep an organisation from locking itself out: the last active
admin can be neither demoted nor deactivated, and an admin cannot
deactivate their own account.
"""

from __future__ import annotations

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from ..audit.service import append_event
from ..auth.security import hash_password, verify_password
from ..models import Role, User
from . import permissions
from .permissions import Action

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72  # bcrypt cannot use more; longer input is refused, not cut


class UserError(ValueError):
    """A change that is not allowed, with a message fit to show the admin."""


class UserExists(UserError):
    """The email address already belongs to an account."""


def password_problem(password: str, email: str = "") -> str | None:
    """Why a new password is unacceptable, or None."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Use at least {MIN_PASSWORD_LENGTH} characters."
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        return f"Use at most {MAX_PASSWORD_BYTES} bytes (about {MAX_PASSWORD_BYTES} plain characters)."
    if email and password.strip().lower() == email.strip().lower():
        return "Don't use your email address as your password."
    return None


def normalize_email(email: str) -> str:
    return email.strip().lower()


def find_by_email(db: Session, email: str) -> User | None:
    match = func.lower(User.email) == normalize_email(email)
    return db.execute(select(User).where(match)).scalar_one_or_none()


def end_sessions(db: Session, user: User) -> None:
    """Invalidate every token issued to this user so far (see
    User.session_version). The caller commits."""
    user.session_version += 1


def _hold_admins(db: Session) -> None:
    """Hold the admins' rows until this transaction ends, then reload what
    the session read: two admins removing each other at once would leave
    none. The same no-op update as incident_lock.hold()."""
    db.flush()
    db.execute(update(User).where(User.role == Role.ADMIN).values(role=User.role))
    db.expire_all()


def _active_admins(db: Session) -> int:
    admins = select(func.count()).select_from(User).where(User.role == Role.ADMIN, User.is_active)
    return db.scalar(admins) or 0


def _audit(db: Session, event_type: str, summary: str, payload: dict, actor: User | None) -> None:
    append_event(
        db,
        event_type=event_type,
        summary=summary,
        payload=payload,
        actor_id=actor.id if actor else None,
        actor_label=actor.display_label() if actor else "system (command line)",
    )


def _checked_name(full_name: str) -> str:
    full_name = full_name.strip()
    if not full_name:
        raise UserError("Enter the person's name.")
    if len(full_name) > 200:
        raise UserError("Enter a name of at most 200 characters.")
    return full_name


def create_user(
    db: Session, *, email: str, full_name: str, role: Role, password: str, actor: User | None
) -> User:
    """`actor` None means the command line (creating the first admin)."""
    if actor is not None:
        permissions.require(actor, Action.MANAGE_USERS)
    email = normalize_email(email)
    if "@" not in email:
        raise UserError("Enter a valid email address.")
    if len(email) > 320:
        raise UserError("Enter an email address of at most 320 characters.")
    full_name = _checked_name(full_name)
    if find_by_email(db, email) is not None:
        raise UserExists("An account with that email already exists.")
    if problem := password_problem(password, email):
        raise UserError(problem)

    user = User(
        email=email,
        full_name=full_name,
        role=role,
        hashed_password=hash_password(password),
        # A password an admin chose is temporary; one typed in at the command
        # line by the new admin themselves is not.
        must_change_password=actor is not None,
    )
    db.add(user)
    db.flush()
    who = actor.display_label() if actor else "Command line"
    _audit(
        db,
        "user.created",
        f"{who} created {email} ({user.full_name}, {role.value})",
        {"user_id": user.id, "email": email, "role": role.value},
        actor,
    )
    db.commit()
    return user


def update_user(
    db: Session, user: User, *, full_name: str, role: Role, actor: User, commit: bool = True
) -> dict:
    """Change name and role; returns the changes. A role change ends the
    user's sessions so the new permissions apply at once."""
    _hold_admins(db)
    permissions.require(actor, Action.MANAGE_USERS)
    full_name = _checked_name(full_name)
    if user.role is Role.ADMIN and role is not Role.ADMIN and user.is_active and _active_admins(db) <= 1:
        raise UserError("This is the only active admin. Make someone else an admin first.")

    changes = {}
    if full_name != user.full_name:
        changes["full_name"] = {"from": user.full_name, "to": full_name}
        user.full_name = full_name
    if role is not user.role:
        changes["role"] = {"from": user.role.value, "to": role.value}
        user.role = role
        end_sessions(db, user)
    if not changes:
        return changes
    _audit(
        db,
        "user.updated",
        f"{actor.display_label()} updated {user.email}: {', '.join(sorted(changes))}",
        {"user_id": user.id, "changes": changes},
        actor,
    )
    if commit:
        db.commit()
    return changes


def set_active(db: Session, user: User, active: bool, *, actor: User, commit: bool = True) -> bool:
    """Deactivate (ending all sessions) or reactivate; returns whether
    anything changed."""
    _hold_admins(db)
    permissions.require(actor, Action.MANAGE_USERS)
    if user.is_active == active:
        return False
    if not active:
        if user.id == actor.id:
            raise UserError("You can't deactivate your own account.")
        if user.role is Role.ADMIN and _active_admins(db) <= 1:
            raise UserError("This is the only active admin. Make someone else an admin first.")
        end_sessions(db, user)
    user.is_active = active
    verb = "reactivated" if active else "deactivated"
    _audit(
        db,
        f"user.{verb}",
        f"{actor.display_label()} {verb} {user.email}",
        {"user_id": user.id},
        actor,
    )
    if commit:
        db.commit()
    return True


def reset_password(db: Session, user: User, new_password: str, *, actor: User) -> None:
    """An admin sets a new password, e.g. a temporary one to pass on; every
    existing session of that user ends."""
    permissions.require(actor, Action.MANAGE_USERS)
    if problem := password_problem(new_password, user.email):
        raise UserError(problem)
    user.hashed_password = hash_password(new_password)
    # Temporary unless the admin reset their own.
    user.must_change_password = user.id != actor.id
    end_sessions(db, user)
    _audit(
        db,
        "user.password_reset",
        f"{actor.display_label()} reset the password of {user.email}",
        {"user_id": user.id},
        actor,
    )
    db.commit()


def change_own_password(db: Session, user: User, current: str, new: str) -> None:
    """Self-service change; ends every session, including the current one
    (the caller issues a fresh token so this browser stays signed in)."""
    if not verify_password(current, user.hashed_password):
        raise UserError("Your current password is not correct.")
    if problem := password_problem(new, user.email):
        raise UserError(problem)
    if verify_password(new, user.hashed_password):
        raise UserError("Choose a password different from your current one.")
    user.hashed_password = hash_password(new)
    user.must_change_password = False
    end_sessions(db, user)
    summary = f"{user.display_label()} changed their password"
    _audit(db, "user.password_changed", summary, {"user_id": user.id}, user)
    db.commit()
