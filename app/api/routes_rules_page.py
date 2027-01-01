"""The Rules page: each law with its versions and start dates, who last
compared them with the law in force, and warnings about them. Every rule
lives in services.rules_service."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from sqlalchemy.orm import Session

from ..auth.deps import page_permission
from ..database import get_db
from ..laws import law_name
from ..models import CustomerConfig, User
from ..page_messages import redirect
from ..services import rules_service
from ..services.permissions import Action
from .deps import get_customer_config
from .routes_dashboard import _render

router = APIRouter(tags=["dashboard"])


@router.get("/rules")
def rules_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
):
    return _render(
        request,
        "rules.html",
        user,
        config,
        laws=rules_service.overview(db, config),
        max_warning=rules_service.MAX_WARNING,
        min_warning=rules_service.MIN_WARNING,
        max_note=rules_service.MAX_NOTE,
    )


@router.post("/rules/check")
def rules_check_submit(
    regime: str = Form(""),
    note: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CHECK_RULES)),
):
    try:
        rules_service.record_check(db, regime, actor=user, note=note)
    except rules_service.RulesPageError as exc:
        return redirect("/rules", err=str(exc))
    return redirect("/rules", msg=f"{law_name(regime)} rules recorded as checked")


@router.post("/rules/warning")
def rules_warning_submit(
    regime: str = Form(""),
    text: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CHECK_RULES)),
):
    try:
        rules_service.post_warning(db, regime, text, actor=user)
    except rules_service.RulesPageError as exc:
        return redirect("/rules", err=str(exc))
    return redirect("/rules", msg=f"Warning posted. Every incident under {law_name(regime)} shows it")


@router.post("/rules/warning/remove")
def rules_warning_remove_submit(
    regime: str = Form(""),
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.CHECK_RULES)),
):
    try:
        removed = rules_service.remove_warning(db, regime, actor=user)
    except rules_service.RulesPageError as exc:
        return redirect("/rules", err=str(exc))
    return redirect("/rules", msg="Warning removed" if removed else "That warning was already removed")
