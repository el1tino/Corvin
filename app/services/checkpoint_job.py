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
"""

from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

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
        # urllib would also open file:// and other schemes; this is HTTP(S).
        if urlsplit(self.url).scheme not in ("https", "http"):
            raise CheckpointConfigError("AUDIT_CHECKPOINT_WEBHOOK_URL must be an http(s) URL")

    def store(self, checkpoint: dict[str, Any]) -> None:
        request = urllib.request.Request(
            self.url,
            data=json.dumps(checkpoint, sort_keys=True).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310 (scheme checked)
                status = response.status
        except urllib.error.HTTPError as exc:
            raise CheckpointDeliveryFailed(f"webhook answered HTTP {exc.code}") from exc
        except (urllib.error.URLError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise CheckpointDeliveryFailed(f"webhook unreachable: {reason}") from exc
        if not 200 <= status < 300:
            raise CheckpointDeliveryFailed(f"webhook answered HTTP {status}")


def build_checkpoint_sinks(settings: Settings) -> list[CheckpointSink]:
    """The configured places, checked so a bad setting stops startup instead
    of failing quietly on every pass. Empty when the schedule is off."""
    sinks: list[CheckpointSink] = []
    if settings.audit_checkpoint_file:
        sinks.append(FileSink(Path(settings.audit_checkpoint_file)))
    if settings.audit_checkpoint_webhook_url:
        sinks.append(WebhookSink(settings.audit_checkpoint_webhook_url))
    if sinks and not settings.audit_signing_key:
        raise CheckpointConfigError(
            "AUDIT_CHECKPOINT_FILE or AUDIT_CHECKPOINT_WEBHOOK_URL is set but AUDIT_SIGNING_KEY is not "
            "(make one with: python -m scripts.audit_checkpoint --generate-key)"
        )
    return sinks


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
    # until one is delivered in this process, or after a failed delivery.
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
        self.delivered_seq = checkpoint["seq"]
        return checkpoint
