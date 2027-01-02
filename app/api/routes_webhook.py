"""The generic JSON webhook intake (brief item H2).

Any SIEM, EDR or scanner that can sign a call the Standard Webhooks way, or
send a key, can post an alert here; see webhook_auth for both and
docs/webhook-contract.md for the format. Only `schema_version` and `title`
are required (and `source_reference` with a key). A fact the classification
engine needs but does not get comes back as "needs human input" rather than
rejecting the incident.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from ..auth.deps import api_permission
from ..config import Settings, get_settings
from ..database import get_db
from ..models import Incident, User
from ..models.webhook_delivery import DeliveryOutcome, WebhookDelivery
from ..schemas.base import CLOCK_SKEW
from ..schemas.webhook import WebhookIncidentIn
from ..services import webhook_service
from ..services.permissions import Action
from . import webhook_auth
from .serializers import serialize_delivery, serialize_incident

router = APIRouter(prefix="/webhook", tags=["webhook"])
deliveries_router = APIRouter(prefix="/api/webhook-deliveries", tags=["webhook"])


async def _read_capped(request: Request, limit: int) -> bytes | None:
    """The body, or None when it is over `limit` bytes (not read further)."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        return None
    chunks, size = [], 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _refuse(code: int, detail: str, **headers: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=code, headers=headers or None)


def _repeat(incident: Incident | None) -> JSONResponse:
    if incident is None:  # pragma: no cover - an accepted delivery always has its incident
        return JSONResponse({"repeat_delivery": True}, status_code=status.HTTP_200_OK)
    return JSONResponse({**serialize_incident(incident), "repeat_delivery": True}, status_code=200)


def _problems(exc: ValidationError) -> str:
    return "; ".join(
        f"{'.'.join(str(part) for part in error['loc']) or 'body'}: {error['msg']}" for error in exc.errors()
    )


def _claims_problem(payload: WebhookIncidentIn, call: webhook_auth.Call, now: datetime) -> str | None:
    if payload.source_system is not None and payload.source_system != call.source:
        proof = "sent with the key" if call.message_id is None else "signed with the secret"
        return (
            f"source_system names {payload.source_system!r}, but the call was {proof} of {call.source!r}; "
            "the source is whoever that belongs to"
        )
    if call.message_id is None and payload.source_reference is None and not payload.test:
        return (
            "source_reference: required for a call that isn't signed. Without it, the same alert sent "
            "twice would be two incidents"
        )
    for name in ("detected_at", "awareness_at"):
        claimed = getattr(payload, name)
        if claimed is not None and claimed > now + CLOCK_SKEW:
            return f"{name}: {claimed.isoformat()} is in the future"
    return None


def _handle(db: Session, headers: Mapping[str, str], body: bytes | None, settings: Settings) -> JSONResponse:
    now = datetime.now(UTC)
    if body is None:
        limit = settings.webhook_max_body_bytes
        webhook_service.log(
            db,
            outcome=DeliveryOutcome.TOO_LARGE,
            status_code=413,
            now=now,
            detail=f"The body is over the {limit}-byte limit; not read",
        )
        return _refuse(413, f"The body is over the {limit}-byte limit")

    try:
        call = webhook_auth.verify(headers, body, settings.webhook_sources, now)
    except webhook_auth.WebhookAuthError as exc:
        webhook_service.log(
            db,
            outcome=DeliveryOutcome.UNAUTHORIZED,
            status_code=401,
            now=now,
            body=body,
            source=exc.source,
            message_id=exc.message_id,
            detail=str(exc),
        )
        # Some clients hold their Basic sign-in back until they are asked for it.
        return _refuse(401, str(exc), **{"WWW-Authenticate": 'Basic realm="Corvin webhook"'})

    def refused(outcome: DeliveryOutcome, code: int, detail: str, *, quarantine: bool = False) -> None:
        webhook_service.log(
            db,
            outcome=outcome,
            status_code=code,
            now=now,
            body=body,
            source=call.source,
            message_id=call.message_id,
            detail=detail,
            quarantine=quarantine,
        )

    limit = webhook_auth._limit_for(call.source)
    if webhook_service.calls_in_window(db, call.source, now) >= limit:
        detail = f"{call.source} is over its limit of {limit} calls a minute; retry after a minute"
        refused(DeliveryOutcome.RATE_LIMITED, 429, detail)
        return _refuse(429, detail, **{"Retry-After": "60"})

    first = webhook_service.accepted_delivery(db, call.source, call.message_id) if call.message_id else None
    if first is not None:
        return _repeat(webhook_service.replay(db, first, body=body, now=now))

    try:
        payload = WebhookIncidentIn.model_validate_json(body)
    except ValidationError as exc:
        detail = _problems(exc)
        refused(DeliveryOutcome.INVALID, 422, detail, quarantine=True)
        return _refuse(422, detail)
    if (problem := _claims_problem(payload, call, now)) is not None:
        refused(DeliveryOutcome.INVALID, 422, problem, quarantine=True)
        return _refuse(422, problem)

    unknown = sorted(payload.facts.model_extra or {})
    if payload.test:
        webhook_service.log(
            db,
            outcome=DeliveryOutcome.TEST,
            status_code=200,
            now=now,
            body=body,
            source=call.source,
            message_id=call.message_id,
            detail="A connection test; no incident was opened",
        )
        return JSONResponse({"test": True, "source": call.source, "unknown_facts": unknown})

    result = webhook_service.accept(
        db, source=call.source, message_id=call.message_id, payload=payload, body=body, now=now
    )
    if isinstance(result, WebhookDelivery):  # another copy of this message got there first
        return _repeat(webhook_service.replay(db, result, body=body, now=now))
    incident, created = result
    return JSONResponse(
        {**serialize_incident(incident), "repeat_delivery": not created, "unknown_facts": unknown},
        status_code=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
    )


@router.post(
    "/incidents",
    status_code=status.HTTP_201_CREATED,
    responses={
        200: {"description": "A replay of an accepted message, or a repeat of an alert already received"},
        401: {"description": "No valid signature or key of a configured source, or a stale timestamp"},
        413: {"description": "Over WEBHOOK_MAX_BODY_BYTES"},
        422: {"description": "Invalid payload (kept in the delivery log for a person to look at)"},
        429: {"description": "Over the source's calls a minute"},
    },
)
async def receive_incident(request: Request, db: Session = Depends(get_db)) -> JSONResponse:
    """Alert intake.

    Sign the raw body with the source's secret the Standard Webhooks way
    (headers `webhook-id`, `webhook-timestamp`, `webhook-signature`). A
    sender that can't sign sends its name and key as HTTP Basic sign-in, and
    must then give every alert a `source_reference`. The incident's source
    is the one whose secret or key it was. The sender's
    `detected_at` and `awareness_at` are kept as claims: the awareness time
    starts at receipt until a named person confirms or moves it.

    The same message ID again answers 200 with the incident it led to and
    changes nothing. A repeat of an alert already received (same source and
    `source_reference`) answers 200 with the existing incident and
    `"repeat_delivery": true`; once that incident is closed it answers 201
    with a new one. `"test": true` checks the call and opens no
    incident; `unknown_facts` in the answer names facts Corvin does not have.
    On a confirmed incident, facts that would
    change the classification wait in `fact_proposal` for a person. Every
    call is logged (GET /api/webhook-deliveries).
    """
    settings = get_settings()
    body = await _read_capped(request, settings.webhook_max_body_bytes)
    return await run_in_threadpool(_handle, db, request.headers, body, settings)


@deliveries_router.get("")
def list_deliveries(
    outcome: DeliveryOutcome | None = None,
    source: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    user: User = Depends(api_permission(Action.VIEW_AUDIT_TRAIL)),
) -> dict:
    """Every webhook call, newest first: outcome, source (None when it did
    not prove one), whether it was signed or came with a key, time, body
    hash, and the body of an invalid payload from a known source
    (quarantined)."""
    found = webhook_service.deliveries(db, outcome=outcome, source=source, limit=limit)
    return {"deliveries": [serialize_delivery(d) for d in found]}
