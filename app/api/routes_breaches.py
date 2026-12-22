"""The breach register (GDPR Article 33(5)) and its export. What belongs in
it is decided in services.breach_service."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.orm import Session

from ..auth.deps import page_permission
from ..database import get_db
from ..models import CustomerConfig, User
from ..services import breach_service, draft_service
from ..services.permissions import Action
from .deps import get_customer_config
from .routes_dashboard import _render

router = APIRouter(tags=["dashboard"])


@router.get("/breaches")
def breaches_page(
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.VIEW)),
    config: CustomerConfig = Depends(get_customer_config),
):
    return _render(request, "breaches.html", user, config, register=breach_service.register(db))


@router.get("/breaches/export")
def breaches_export(
    fmt: Literal["pdf", "docx"] = "pdf",
    db: Session = Depends(get_db),
    user: User = Depends(page_permission(Action.EXPORT_BREACHES)),
    config: CustomerConfig = Depends(get_customer_config),
):
    name = f"breach-register-{datetime.now(UTC):%Y-%m-%d}.{fmt}"
    return Response(
        content=breach_service.export(db, config, fmt=fmt, actor=user),
        media_type=draft_service.MEDIA_TYPES[fmt],
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )
