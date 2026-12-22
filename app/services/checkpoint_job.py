"""Signed audit checkpoints on a schedule, stored outside the database.

A checkpoint only catches tampering if a copy lives where whoever controls
the database cannot reach it. Until now someone had to make that copy: the
Audit page's download, or cron running scripts/audit_checkpoint.py. With
AUDIT_CHECKPOINT_FILE and/or AUDIT_CHECKPOINT_WEBHOOK_URL set, the app signs
one every AUDIT_CHECKPOINT_INTERVAL_SECONDS and stores it there itself.

A pass is skipped while nothing has happened since the last checkpoint it
delivered (the only newer event is that checkpoint's own log entry), so an
idle system does not fill its trail with checkpoint events. When a delivery
fails, the error is logged and the next pass signs and delivers a fresh one.
A trail that does not verify is never signed (issue_checkpoint refuses);
each pass logs that as an error until it is resolved.

Brief item M2: a committed classification confirmation, recorded submission
or closure asks for a pass at once (request_checkpoint), so the trail is
signed right after the events that matter, not up to 15 minutes later. The
webhook follows app/audit/delivery.py: https only, no redirects. With a
separate signer, its own log counts as a store.

Brief item M3: with a timestamp authority set, each checkpoint also carries
its stamp. One the authority did not stamp is stored without it, and the
next pass signs a fresh one even when nothing has happened since.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from ..audit.checkpoint import SigningKeyError
from ..audit.delivery import DeliveryError, DestinationError, check_url, post_json
from ..audit.service import CHECKPOINT_DUE
from ..audit.signer import RemoteSigner, SignerConfigError, signer_for
from ..audit.timestamp import TimestampConfigError, authority_for
from ..config import Settings
from ..models import AuditEvent
from .audit_log_service import issue_checkpoint

logger = logging.getLogger("corvin.checkpoints")

ACTOR_LABEL = "scheduled checkpoint"


class CheckpointConfigError(ValueError):
    """The checkpoint settings cannot work; raised at startup."""


class CheckpointDeliveryFailed(Exception):
    """A checkpoint was signed but could not be stored in one or more places."""


class CheckpointSink(Protocol):
    name: str

    def store(self, checkpoint: dict[str, Any]) -> None: ...


@dataclass
class FileSink:
    """Appends each checkpoint as one JSON line, the format that
    scripts/verify_audit_export.py --checkpoints reads."""

    path: Path
    name: str = "file"

    def __post_init__(self) -> None:
        try:
            with self.path.open("a", encoding="utf-8"):
                pass
        except OSError as exc:
            raise CheckpointConfigError(
                f"AUDIT_CHECKPOINT_FILE {str(self.path)!r} cannot be opened for appending: {exc.strerror}"
            ) from exc

    def store(self, checkpoint: dict[str, Any]) -> None:
        line = json.dumps(checkpoint, sort_keys=True) + "\n"
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as exc:
            raise CheckpointDeliveryFailed(f"writing {self.path}: {exc.strerror}") from exc


@dataclass
class WebhookSink:
    """POSTs each checkpoint as JSON; any 2xx answer counts as stored."""

    url: str
    timeout: float = 10.0
    name: str = "webhook"

    def __post_init__(self) -> None:
        try:
            check_url(self.url, "AUDIT_CHECKPOINT_WEBHOOK_URL")
        except DestinationError as exc:
            raise CheckpointConfigError(str(exc)) from exc

    def store(self, checkpoint: dict[str, Any]) -> None:
        try:
            status, _ = post_json(self.url, checkpoint, timeout=self.timeout)
        except DeliveryError as exc:
            raise CheckpointDeliveryFailed(f"webhook {exc}") from exc
        if not 200 <= status < 300:
            raise CheckpointDeliveryFailed(f"webhook answered HTTP {status}")


@dataclass
class SignerLog:
    """The separate signer appends each checkpoint it signs to its own log,
    on its own host: signing it stored it."""

    name: str = "signer"

    def store(self, checkpoint: dict[str, Any]) -> None:
        return None


def build_checkpoint_sinks(settings: Settings) -> list[CheckpointSink]:
    """The configured places, checked so a bad setting stops startup instead
    of failing quietly on every pass. Empty when the schedule is off."""
    try:
        signer, authority = signer_for(settings), authority_for(settings)
    except (SignerConfigError, SigningKeyError, TimestampConfigError) as exc:
        raise CheckpointConfigError(str(exc)) from exc
    if authority is not None and signer is None:
        raise CheckpointConfigError(
            "AUDIT_TIMESTAMP_URL is set but there are no checkpoints to stamp: set AUDIT_SIGNING_KEY or "
            "AUDIT_SIGNER_URL"
        )
    sinks: list[CheckpointSink] = [SignerLog()] if isinstance(signer, RemoteSigner) else []
    if settings.audit_checkpoint_file:
        sinks.append(FileSink(Path(settings.audit_checkpoint_file)))
    if settings.audit_checkpoint_webhook_url:
        sinks.append(WebhookSink(settings.audit_checkpoint_webhook_url))
    if sinks and signer is None:
        raise CheckpointConfigError(
            "AUDIT_CHECKPOINT_FILE or AUDIT_CHECKPOINT_WEBHOOK_URL is set but AUDIT_SIGNING_KEY is not, "
            "nor AUDIT_SIGNER_URL (make a key with: python -m scripts.audit_checkpoint --generate-key)"
        )
    return sinks


# --- a pass right after the events that matter (brief item M2) ---------------------------

_pending = threading.Event()
_waiters: set[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = set()
_waiters_lock = threading.Lock()


def request_checkpoint() -> None:
    """Ask the checkpoint loop for a pass now. Safe from any thread."""
    _pending.set()
    with _waiters_lock:
        waiters = list(_waiters)
    for loop, woken in waiters:
        with contextlib.suppress(RuntimeError):  # that loop has closed
            loop.call_soon_threadsafe(woken.set)


def take_wake() -> bool:
    """Whether a pass was asked for since the last check; clears it."""
    asked = _pending.is_set()
    _pending.clear()
    return asked


async def wait_for_wake(timeout: float) -> bool:
    """Wait until a pass is asked for or `timeout` seconds pass. True when
    asked. Cancelling it leaves no thread behind."""
    woken = asyncio.Event()
    entry = (asyncio.get_running_loop(), woken)
    with _waiters_lock:
        _waiters.add(entry)
    try:
        if _pending.is_set():
            return True
        try:
            await asyncio.wait_for(woken.wait(), timeout)
        except TimeoutError:
            return False
        return True
    finally:
        with _waiters_lock:
            _waiters.discard(entry)
        _pending.clear()


@event.listens_for(Session, "after_commit")
def _checkpoint_after_commit(session: Session) -> None:
    if session.info.pop(CHECKPOINT_DUE, False):
        request_checkpoint()


@event.listens_for(Session, "after_rollback")
def _forget_after_rollback(session: Session) -> None:
    session.info.pop(CHECKPOINT_DUE, None)


def _idle_since(db: Session, seq: int) -> bool:
    """True when the only event after `seq` is the log entry of the
    checkpoint that covered `seq`."""
    newest = db.execute(
        select(AuditEvent.seq, AuditEvent.event_type, AuditEvent.payload_data)
        .order_by(AuditEvent.seq.desc())
        .limit(1)
    ).first()
    return (
        newest is not None
        and newest.seq == seq + 1
        and newest.event_type == "audit.checkpoint"
        and (newest.payload_data or {}).get("seq") == seq
    )


@dataclass
class CheckpointJob:
    sinks: list[CheckpointSink]
    # The chain position the last fully delivered checkpoint covers; None
    # until one is delivered in this process, after a failed delivery, and
    # after one the timestamp authority did not stamp.
    delivered_seq: int | None = field(default=None)

    def run_once(self, db: Session, settings: Settings) -> dict[str, Any] | None:
        """Sign and store a checkpoint unless nothing happened since the last
        one. Raises CheckpointRefused (checkpoints off, or the trail does not
        verify) or CheckpointDeliveryFailed."""
        if self.delivered_seq is not None and _idle_since(db, self.delivered_seq):
            return None
        checkpoint = issue_checkpoint(db, settings, actor_label=ACTOR_LABEL)
        failures = []
        for sink in self.sinks:
            try:
                sink.store(checkpoint)
            except CheckpointDeliveryFailed as exc:
                failures.append(f"{sink.name}: {exc}")
        if failures:
            self.delivered_seq = None
            raise CheckpointDeliveryFailed(
                f"checkpoint at event #{checkpoint['seq']} was signed but not stored ({'; '.join(failures)})"
            )
        unstamped = settings.audit_timestamp_url and "timestamp" not in checkpoint
        self.delivered_seq = None if unstamped else checkpoint["seq"]
        return checkpoint
