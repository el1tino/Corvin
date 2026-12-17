"""HTML pages for accounts: the admin's Users pages and everyone's own
Account page. Thin, like the rest of the dashboard: every rule lives in
services.user_service, shared with the JSON API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..auth.deps import get_dashboard_user
from ..auth.security import issue_token, set_session_cookie
from ..database import get_db
from ..models import CustomerConfig, Role, User
from ..services import user_service
from ..services.user_service import UserError
from .deps import get_customer_config
from .routes_dashboard import _redirect, _render

router = APIRouter(tags=["dashboard"])

ROLES = [
    (Role.ANALYST, "Analyst", "Creates and confirms incidents"),
    (Role.COMPLIANCE, "Compliance", "Also drafts and records notifications"),
    (Role.ADMIN, "Admin", "Also manages users and settings"),
]
NOT_ADMIN = "Only an admin can manage users"


def _role(value: str | None) -> Role | None:
    try:
        return Role(value)
    except ValueError:
        return None


def _render_users(request, db, user, config, *, values=None, error=None, status_code=200):
    users = db.execute(select(User).order_by(User.is_active.desc(), User.full_name)).scalars().all()
    response = _render(
        request,
        "users.html",
        user,
        config,
        users=users,
        roles=ROLES,
        values=values or {"role": Role.ANALYST.value},
        error=error,
        min_password=user_service.MIN_PASSWORD_LENGTH,
    )
    response.status_code = status_code
    return response


@router.get("/users")
def users_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role is not Role.ADMIN:
        return _redirect("/dashboard", err=NOT_ADMIN)
    return _render_users(request, db, user, config)


@router.post("/users")
async def users_create(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role is not Role.ADMIN:
        return _redirect("/dashboard", err=NOT_ADMIN)
    form = await request.form()
    values = {k: (form.get(k) or "").strip() for k in ("email", "full_name", "role")}
    role = _role(values["role"])
    try:
        if role is None:
            raise UserError("Choose a role.")
        created = user_service.create_user(
            db,
            email=values["email"],
            full_name=values["full_name"],
            role=role,
            password=form.get("password") or "",
            actor=user,
        )
    except UserError as exc:
        # The password is never echoed back into the form.
        return _render_users(request, db, user, config, values=values, error=str(exc), status_code=422)
    return _redirect("/users", msg=f"Added {created.full_name} as {created.role.value}")


def _render_edit(request, user, config, target, *, error=None, status_code=200):
    response = _render(
        request,
        "user_edit.html",
        user,
        config,
        target=target,
        roles=ROLES,
        error=error,
        min_password=user_service.MIN_PASSWORD_LENGTH,
    )
    response.status_code = status_code
    return response


def _target(db: Session, user_id: str) -> User | None:
    return db.get(User, user_id)


@router.get("/users/{user_id}")
def user_edit_page(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role is not Role.ADMIN:
        return _redirect("/dashboard", err=NOT_ADMIN)
    target = _target(db, user_id)
    if target is None:
        return _redirect("/users", err="User not found")
    return _render_edit(request, user, config, target)


@router.post("/users/{user_id}")
async def user_update(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role is not Role.ADMIN:
        return _redirect("/dashboard", err=NOT_ADMIN)
    target = _target(db, user_id)
    if target is None:
        return _redirect("/users", err="User not found")
    form = await request.form()
    role = _role(form.get("role"))
    try:
        if role is None:
            raise UserError("Choose a role.")
        changes = user_service.update_user(
            db, target, full_name=form.get("full_name") or "", role=role, actor=user
        )
    except UserError as exc:
        db.rollback()
        db.refresh(target)
        return _render_edit(request, user, config, target, error=str(exc), status_code=422)
    if not changes:
        return _redirect(f"/users/{target.id}", msg="No changes to save")
    if target.id == user.id and "role" in changes:
        # You gave up admin: your other sessions ended, this one continues
        # with the new role, which can no longer see this page.
        response = _redirect("/dashboard", msg=f"Your role is now {target.role.value}")
        set_session_cookie(response, issue_token(target))
        return response
    note = "; their sessions were ended so the new role applies now" if "role" in changes else ""
    return _redirect(f"/users/{target.id}", msg=f"Saved{note}")


@router.post("/users/{user_id}/active")
async def user_set_active(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role is not Role.ADMIN:
        return _redirect("/dashboard", err=NOT_ADMIN)
    target = _target(db, user_id)
    if target is None:
        return _redirect("/users", err="User not found")
    form = await request.form()
    active = form.get("active") == "true"
    try:
        user_service.set_active(db, target, active, actor=user)
    except UserError as exc:
        return _render_edit(request, user, config, target, error=str(exc), status_code=422)
    msg = "Reactivated; they can sign in again" if active else "Deactivated; all their sessions were ended"
    return _redirect(f"/users/{target.id}", msg=msg)


@router.post("/users/{user_id}/password")
async def user_reset_password(
    user_id: str,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role is not Role.ADMIN:
        return _redirect("/dashboard", err=NOT_ADMIN)
    target = _target(db, user_id)
    if target is None:
        return _redirect("/users", err="User not found")
    form = await request.form()
    try:
        user_service.reset_password(db, target, form.get("new_password") or "", actor=user)
    except UserError as exc:
        return _render_edit(request, user, config, target, error=str(exc), status_code=422)
    response = _redirect(
        f"/users/{target.id}", msg="Password reset and all their sessions ended. Pass it on securely."
    )
    if target.id == user.id:
        # Resetting your own password here ends your sessions too; stay signed in.
        set_session_cookie(response, issue_token(target))
    return response


# --- own account -----------------------------------------------------------------


@router.get("/account")
def account_page(
    request: Request,
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    return _render(
        request, "account.html", user, config, error=None, min_password=user_service.MIN_PASSWORD_LENGTH
    )


@router.post("/account/password")
async def account_change_password(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    form = await request.form()
    new = form.get("new_password") or ""
    try:
        if new != (form.get("confirm_password") or ""):
            raise UserError("The two new passwords don't match.")
        user_service.change_own_password(db, user, form.get("current_password") or "", new)
    except UserError as exc:
        response = _render(
            request,
            "account.html",
            user,
            config,
            error=str(exc),
            min_password=user_service.MIN_PASSWORD_LENGTH,
        )
        response.status_code = 422
        return response
    response = _redirect("/account", msg="Password changed. You were signed out everywhere else.")
    # Every older session just ended; this browser gets a fresh one.
    set_session_cookie(response, issue_token(user))
    return response
