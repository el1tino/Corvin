"""The Audit page: the whole trail for compliance and admins, with on-demand
verification. Every rule lives in services.audit_log_service, shared with
/api/audit."""

from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from ..auth.deps import get_dashboard_user
from ..database import get_db
from ..models import CustomerConfig, Role, User
from ..services import audit_log_service
from .deps import get_customer_config
from .routes_dashboard import _redirect, _render, templates

router = APIRouter(tags=["dashboard"])

AUDIT_ROLES = (Role.COMPLIANCE, Role.ADMIN)
NOT_ALLOWED = "Only compliance and admin users can open the audit trail"


def audit_url(kind: str = audit_log_service.DEFAULT_KIND, q: str = "", page: int = 1) -> str:
    params = {}
    if kind != audit_log_service.DEFAULT_KIND:
        params["kind"] = kind
    if q:
        params["q"] = q
    if page > 1:
        params["page"] = page
    return "/audit" + (f"?{urlencode(params)}" if params else "")


templates.env.globals["audit_url"] = audit_url


@router.get("/audit")
def audit_page(
    request: Request,
    kind: str = audit_log_service.DEFAULT_KIND,
    q: str = "",
    page: int = 1,
    db: Session = Depends(get_db),
    user: User = Depends(get_dashboard_user),
    config: CustomerConfig = Depends(get_customer_config),
):
    if user.role not in AUDIT_ROLES:
        return _redirect("/dashboard", err=NOT_ALLOWED)
    kind = audit_log_service.normalize_kind(kind)
    q = q.strip()[: audit_log_service.MAX_QUERY_LENGTH]
    return _render(
        request,
        "audit.html",
        user,
        config,
        kind=kind,
        kinds=audit_log_service.KINDS,
        q=q,
        page=audit_log_service.load_page(db, kind, q, page),
        last_check=audit_log_service.last_verification(db),
    )


@router.post("/audit/verify")
def audit_verify(db: Session = Depends(get_db), user: User = Depends(get_dashboard_user)):
    if user.role not in AUDIT_ROLES:
        return _redirect("/dashboard", err=NOT_ALLOWED)
    result = audit_log_service.verify_and_record(db, user)
    if result.ok:
        return _redirect("/audit", msg=f"Audit trail intact: all {result.events_checked} events verified")
    return _redirect(
        "/audit",
        err=f"Audit trail BROKEN at event #{result.first_broken_seq}. {result.detail}",
    )
