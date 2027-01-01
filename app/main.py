from __future__ import annotations

import asyncio
import contextlib
import logging
import re
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import timedelta
from urllib.parse import urlencode, urlsplit

from fastapi import Depends, FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import inspect, text
from sqlalchemy.exc import DataError, InterfaceError, OperationalError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from .api.routes_approvals import router as approvals_router
from .api.routes_audit import router as audit_router
from .api.routes_audit import trail_router as audit_trail_router
from .api.routes_audit_pages import router as audit_pages_router
from .api.routes_breaches import router as breaches_router
from .api.routes_config import router as config_router
from .api.routes_dashboard import router as dashboard_router
from .api.routes_dashboard import templates
from .api.routes_drafts import router as drafts_router
from .api.routes_incidents import router as incidents_router
from .api.routes_official_form import router as form_pages_router
from .api.routes_rules_page import router as rules_page_router
from .api.routes_user_pages import router as user_pages_router
from .api.routes_users import router as users_router
from .api.routes_webhook import deliveries_router as webhook_deliveries_router
from .api.routes_webhook import router as webhook_router
from .audit import records
from .audit.checkpoint import SigningKeyError, load_signing_key
from .audit.content import IncidentErased
from .audit.timestamp import SECONDS_BETWEEN_STAMPS
from .auth.deps import LoginRequired, PasswordChangeRequired
from .auth.origin import cross_site_refusal, is_cross_site
from .auth.routes import router as auth_router
from .config import Settings, get_settings
from .database import get_db, get_engine, get_session_factory
from .db_roles import powers_over_audit_trail
from .notifications import TEAM
from .page_messages import redirect
from .security_headers import apply_security_headers
from .services import lease_service, reminder_service, repeat_service
from .services.audit_log_service import CheckpointRefused
from .services.checkpoint_job import (
    CheckpointConfigError,
    CheckpointDeliveryFailed,
    CheckpointJob,
    build_checkpoint_sinks,
    wait_for_wake,
)
from .services.incident_lock import ChangedMeanwhile, IncidentClosed
from .services.permissions import PermissionDenied

# Paths answered in JSON: a refusal there is a 403, never a redirect.
JSON_PREFIXES = ("/api/", "/auth/", "/webhook/")
CHANGED_MEANWHILE = "Someone else changed this since you read it, so nothing was saved. Read it again first."

logger = logging.getLogger("corvin")

CHECKPOINT_LEASE = timedelta(minutes=10)
# How often to see whether this month's check for repeat incidents has run.
REPEAT_CHECK_SECONDS = 3600


def _configure_logging() -> None:
    """Print Corvin's own INFO records when nothing else is set up to.

    uvicorn configures only its own loggers, so the root logger's WARNING
    default dropped every INFO record, such as the line that says reminders
    are on. Logging a deployment sets up itself, a root handler or handlers
    on "corvin", is left as it is.
    """
    corvin = logging.getLogger("corvin")
    if corvin.handlers or logging.getLogger().handlers:
        return
    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s: %(message)s"))
    corvin.addHandler(handler)
    if corvin.level == logging.NOTSET:
        corvin.setLevel(logging.INFO)


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    _configure_logging()
    settings = get_settings()
    weak = settings.weak_secrets()
    if weak and settings.is_production:
        raise RuntimeError(
            f"Refusing to start in production with weak secrets: {'; '.join(weak)}. "
            "Generate real ones; .env.example shows how for each."
        )
    if weak:
        logger.warning("Weak secrets in use (%s). Fine for a demo, not for real use.", "; ".join(weak))

    _check_database_role(settings)

    if settings.audit_signing_key:
        try:
            load_signing_key(settings.audit_signing_key)
        except SigningKeyError as exc:
            raise RuntimeError(f"Refusing to start: {exc}.") from exc

    _commit_existing_records()

    # Checked here once so a bad reminder setting (a non-http webhook URL,
    # a contact's email with no SMTP server) stops startup instead of
    # failing quietly on every run.
    channels = [n.name for n in reminder_service.check_settings(settings)[TEAM]]
    reminders = None
    interval = settings.reminder_interval_seconds
    if channels and interval > 0:
        logger.info("Deadline reminders on (%s), checked every %ss", ", ".join(channels), interval)
        reminders = asyncio.create_task(_reminder_loop(interval))

    try:
        sinks = build_checkpoint_sinks(settings)
    except CheckpointConfigError as exc:
        raise RuntimeError(f"Refusing to start: {exc}.") from exc
    checkpoints = None
    checkpoint_interval = settings.audit_checkpoint_interval_seconds
    if sinks and checkpoint_interval > 0:
        logger.info(
            "Signed audit checkpoints on (%s), every %ss%s",
            ", ".join(sink.name for sink in sinks),
            checkpoint_interval,
            f", timestamped by {urlsplit(settings.audit_timestamp_url).hostname}"
            if settings.audit_timestamp_url
            else "",
        )
        checkpoints = asyncio.create_task(_checkpoint_loop(CheckpointJob(sinks), checkpoint_interval))
    repeats = asyncio.create_task(_repeat_loop(REPEAT_CHECK_SECONDS))
    try:
        yield
    finally:
        for task in (reminders, checkpoints, repeats):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task


def _check_database_role(settings: Settings) -> None:
    """The app must not be able to switch off the audit trail's triggers
    (brief item M4). Production refuses to start when it could, or when that
    cannot be checked; anywhere else it is a warning. It also refuses SQLite,
    which has no such triggers."""
    problems = []
    if settings.migration_database_url:
        problems.append("MIGRATION_DATABASE_URL, the login of the tables' owner, is in the app's environment")
    try:
        engine = get_engine()
        with engine.connect() as conn:
            powers = powers_over_audit_trail(conn)
    except SQLAlchemyError as exc:
        problems.append(f"the role in DATABASE_URL could not be checked ({exc})")
    else:
        if powers:
            problems.append(f"the role in DATABASE_URL {', '.join(powers)}")
        if settings.is_production and engine.dialect.name != "postgresql":
            problems.append(
                f"the database is {engine.dialect.name}, where nothing stops an audit event being "
                "changed or deleted (production needs Postgres)"
            )
    if not problems:
        return
    message = f"The app's database access could undo the audit trail's protection: {'; '.join(problems)}"
    if settings.is_production:
        raise RuntimeError(f"Refusing to start in production. {message}. See docs/database-roles.md.")
    logger.warning("%s. Fine for a demo; docs/database-roles.md shows how to separate the roles.", message)


def _commit_existing_records() -> None:
    """Records written before commitments existed are committed once, on the
    first start after migration 0019 (brief item H4). A database that is not
    reachable or not migrated yet is left for the next start."""
    try:
        with get_session_factory()() as db:
            count = records.commit_existing(db)
            db.commit()
    except SQLAlchemyError as exc:
        logger.warning("Could not commit existing records to the audit trail yet: %s", exc)
        return
    if count:
        logger.info("Committed %s existing record(s) to the audit trail", count)


async def _reminder_loop(interval_seconds: int) -> None:
    """Runs reminder passes in a worker thread (they do blocking I/O) so the
    web server stays responsive. One failed pass is logged, not fatal."""
    while True:
        try:
            await asyncio.to_thread(reminder_service.run_once)
        except Exception:
            logger.exception("Deadline reminder pass failed")
        await asyncio.sleep(interval_seconds)


def _repeat_pass() -> None:
    with get_session_factory()() as db:
        result = repeat_service.run_due(db)
    if result is not None:
        logger.info("Checked for DORA repeat incidents: %s proposed", len(result.proposed))


async def _repeat_loop(interval_seconds: float) -> None:
    """The monthly check for DORA repeat incidents, first looked at a minute
    after the start so it never slows one down."""
    await asyncio.sleep(min(60, interval_seconds))
    while True:
        try:
            await asyncio.to_thread(_repeat_pass)
        except Exception:
            logger.exception("The check for repeat incidents failed")
        await asyncio.sleep(interval_seconds)


def _checkpoint_pass(job: CheckpointJob) -> None:
    """One scheduled checkpoint, in one process at a time (brief item H3):
    several web processes or instances never race to sign the same trail."""
    db = get_session_factory()()
    try:
        if not lease_service.acquire(db, lease_service.AUDIT_CHECKPOINT, CHECKPOINT_LEASE):
            return
        completed = False
        try:
            checkpoint = job.run_once(db, get_settings())
            completed = True
        finally:
            db.rollback()
            lease_service.release(db, lease_service.AUDIT_CHECKPOINT, completed=completed)
    finally:
        db.close()
    if checkpoint is not None:
        logger.info("Signed audit checkpoint at event #%s stored", checkpoint["seq"])


async def _checkpoint_loop(job: CheckpointJob, interval_seconds: int) -> None:
    """Like the reminder loop: blocking work in a worker thread, and a
    failed pass is logged (as an error: tampering evidence is at stake), not
    fatal. A confirmation, submission or closure wakes it early (brief item M2),
    but a timestamp authority is not asked twice in quick succession (M3)."""
    while True:
        try:
            await asyncio.to_thread(_checkpoint_pass, job)
        except (CheckpointRefused, CheckpointDeliveryFailed) as exc:
            logger.error("Audit checkpoint failed: %s", exc)
        except Exception:
            logger.exception("Audit checkpoint pass failed")
        if get_settings().audit_timestamp_url:
            await asyncio.sleep(SECONDS_BETWEEN_STAMPS)
        await wait_for_wake(interval_seconds)


app = FastAPI(
    title="Corvin",
    description="Compliance system of record for DORA, NIS2, GDPR and UK financial incident reporting",
    version="0.2.0",
    lifespan=lifespan,
)

app.mount("/static", StaticFiles(directory="app/static"), name="static")


@app.middleware("http")
async def _refuse_cross_site_requests(request: Request, call_next):
    if is_cross_site(request, get_settings().trusted_origin_list):
        logger.warning(
            "Refused cross-site %s %s from %s",
            request.method,
            request.url.path,
            request.headers.get("origin") or request.headers.get("referer"),
        )
        return cross_site_refusal()
    return await call_next(request)


# Added after the cross-site check so it wraps it: a refusal gets the headers too.
@app.middleware("http")
async def _add_security_headers(request: Request, call_next):
    response = await call_next(request)
    apply_security_headers(response.headers, request.url.path, production=get_settings().is_production)
    return response


app.include_router(auth_router)
app.include_router(webhook_router)
app.include_router(webhook_deliveries_router)
app.include_router(incidents_router)
app.include_router(drafts_router)
app.include_router(approvals_router)
app.include_router(audit_router)
app.include_router(audit_trail_router)
app.include_router(config_router)
app.include_router(users_router)
app.include_router(user_pages_router)
app.include_router(audit_pages_router)
app.include_router(rules_page_router)
app.include_router(form_pages_router)
app.include_router(breaches_router)
app.include_router(dashboard_router)


@app.exception_handler(PasswordChangeRequired)
async def _redirect_to_account(_: Request, __: PasswordChangeRequired) -> RedirectResponse:
    return RedirectResponse("/account", status_code=303)


@app.exception_handler(PermissionDenied)
async def _refuse(request: Request, exc: PermissionDenied):
    """The one permission policy refused the action (app/services/permissions.py).
    JSON callers get 403; a dashboard user goes back to the dashboard with why."""
    if request.url.path.startswith(JSON_PREFIXES):
        return JSONResponse({"detail": str(exc)}, status_code=403)
    return redirect("/dashboard", err=str(exc))


@app.exception_handler(IncidentErased)
async def _erased(request: Request, exc: IncidentErased):
    """Something tried to write about an erased incident (brief item H5): its
    keys are gone, so nothing more can be recorded about it."""
    message = "This incident was erased: it cannot be changed"
    if request.url.path.startswith(JSON_PREFIXES):
        return JSONResponse({"detail": message}, status_code=409)
    return redirect("/dashboard", err=message)


@app.exception_handler(IncidentClosed)
async def _closed(request: Request, exc: IncidentClosed):
    """A change to a closed incident: say how to reopen it, where that is done."""
    if request.url.path.startswith(JSON_PREFIXES):
        return JSONResponse({"detail": str(exc)}, status_code=409)
    return redirect(f"/incidents/{exc.incident_id}", err=str(exc), at="closing")


@app.exception_handler(ChangedMeanwhile)
async def _changed(request: Request, exc: ChangedMeanwhile):
    """Someone else saved first. The API is told to read again; a page shows
    what is there now."""
    if request.url.path.startswith(JSON_PREFIXES):
        return JSONResponse({"detail": CHANGED_MEANWHILE}, status_code=409)
    return redirect(f"/incidents/{exc.incident_id}", err=str(exc), at=exc.at)


def _error_page(request: Request, status_code: int, heading: str, *lines: str):
    """A page for a person instead of a line of JSON. It needs no database
    and no session, so it can always be shown."""
    page = templates.TemplateResponse(
        request, "error.html", {"heading": heading, "lines": lines}, status_code=status_code
    )
    apply_security_headers(page.headers, request.url.path, production=get_settings().is_production)
    return page


@app.exception_handler(OperationalError)
@app.exception_handler(InterfaceError)
async def _database_unavailable(request: Request, exc: SQLAlchemyError):
    """The database cannot be reached, or gave up on what it was asked. The
    sender of an alert is told to try again; a person is told what still
    runs without Corvin."""
    logger.error("The database failed during %s %s: %s", request.method, request.url.path, exc)
    if request.url.path.startswith(JSON_PREFIXES):
        response = JSONResponse({"detail": "The database is not available; try again"}, status_code=503)
    else:
        response = _error_page(
            request,
            503,
            "Corvin can't reach its database",
            "If you were saving something, assume it was not saved and check it once Corvin is back.",
            "Deadlines keep running. If one is close, report with your printed fallback forms or the "
            "authority's own, and record it in Corvin afterwards with the time it was sent.",
        )
    response.headers["Retry-After"] = "60"
    return response


@app.exception_handler(StarletteHTTPException)
async def _http_error(request: Request, exc: StarletteHTTPException):
    """A browser gets a page; the API keeps FastAPI's JSON."""
    path = request.url.path
    if path.startswith(JSON_PREFIXES) or "text/html" not in request.headers.get("accept", ""):
        return await http_exception_handler(request, exc)
    if exc.status_code == 404:
        return _error_page(
            request,
            404,
            "Page not found",
            "The link may be mistyped, or what it led to no longer exists.",
        )
    return _error_page(request, exc.status_code, "That did not work", str(exc.detail))


@app.exception_handler(DataError)
async def _cannot_be_stored(request: Request, exc: DataError):
    """Postgres refuses a zero byte in any text, and a text longer than its
    column. Nothing was saved. Logged as an error all the same: a form that
    lets a person get this far lacks a check of its own."""
    logger.error("The database refused a value during %s %s: %s", request.method, request.url.path, exc)
    detail = "Something in this request cannot be stored or searched for. Nothing was saved."
    return await _http_error(request, StarletteHTTPException(400, detail))


@app.exception_handler(RequestValidationError)
async def _invalid(request: Request, exc: RequestValidationError):
    """FastAPI's own answer, without the values it was sent: one can be a
    password, or something JSON cannot carry back (NaN, half a character)."""
    problems = [{k: v for k, v in error.items() if k != "input"} for error in exc.errors()]
    return JSONResponse({"detail": jsonable_encoder(problems)}, status_code=422)


@app.exception_handler(LoginRequired)
async def _redirect_to_login(request: Request, __: LoginRequired) -> RedirectResponse:
    """To the login page, and back to where they were going afterwards: most
    people arrive from the link in a deadline reminder."""
    path, err = request.url.path, None
    if request.method == "GET":
        params = {"next": f"{path}?{request.url.query}" if request.url.query else path}
    else:
        incident = re.match(r"/incidents/[0-9a-f-]{36}(?=/)", path)
        params = {"next": incident.group(0) if incident else "/dashboard"}
        err = "You were signed out, so what you just sent was not saved. Log in and send it again"
    if params["next"] in ("/", "/dashboard"):
        del params["next"]
    return redirect(f"/login?{urlencode(params)}" if params else "/login", err=err)


@app.get("/healthz")
def healthz(db: Session = Depends(get_db)) -> JSONResponse:
    """For load balancers and Docker: 200 only when the database answers.
    Also reports the schema's migration revision (None when the schema was
    not created by Alembic, e.g. in tests). Error details stay in the log."""
    try:
        db.execute(text("SELECT 1"))
        bind = db.connection()
        revision = (
            db.scalar(text("SELECT version_num FROM alembic_version"))
            if inspect(bind).has_table("alembic_version")
            else None
        )
    except SQLAlchemyError:
        logger.exception("Health check: database unreachable")
        return JSONResponse({"status": "unavailable", "database": "unreachable"}, status_code=503)
    return JSONResponse({"status": "ok", "database": "ok", "migration": revision})
