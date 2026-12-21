"""Scheduled audit checkpoints (app/services/checkpoint_job.py): signed on a
timer, stored outside the database in a file and/or by webhook, skipped
while nothing happens, retried after a failed delivery, refused for a trail
that does not verify, and checked at startup."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from conftest import tamper
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from test_audit_export import new_key, run_verifier

from app.audit.checkpoint import checkpoint_signature_valid
from app.audit.service import append_event
from app.config import Settings, get_settings
from app.models import AuditEvent
from app.services import audit_log_service
from app.services.audit_log_service import CheckpointRefused
from app.services.checkpoint_job import (
    ACTOR_LABEL,
    CheckpointConfigError,
    CheckpointDeliveryFailed,
    CheckpointJob,
    FileSink,
    WebhookSink,
    build_checkpoint_sinks,
)


@pytest.fixture()
def keys():
    return new_key()  # (private, public), base64


def note(db, text="something happened"):
    append_event(db, event_type="incident.note", summary=text, payload={"text": text})
    db.commit()


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_a_pass_stores_a_checkpoint_the_verifier_accepts(db_session, keys, tmp_path):
    private, public = keys
    settings = Settings(audit_signing_key=private)
    note(db_session, "first")
    note(db_session, "second")
    stored = tmp_path / "checkpoints.jsonl"

    checkpoint = CheckpointJob([FileSink(stored)]).run_once(db_session, settings)

    assert checkpoint is not None and checkpoint["seq"] == 2
    assert lines(stored) == [checkpoint]
    assert checkpoint_signature_valid(checkpoint, public)
    logged = db_session.scalars(select(AuditEvent).where(AuditEvent.event_type == "audit.checkpoint")).one()
    assert logged.actor_label == ACTOR_LABEL and logged.payload == checkpoint

    export = audit_log_service.export_full_trail(db_session, settings)
    result = run_verifier(tmp_path, export, "--checkpoints", str(stored), "--public-key", public)
    assert result.returncode == 0, result.stdout + result.stderr


def test_an_idle_trail_is_not_checkpointed_again(db_session, keys, tmp_path):
    settings = Settings(audit_signing_key=keys[0])
    stored = tmp_path / "checkpoints.jsonl"
    job = CheckpointJob([FileSink(stored)])
    note(db_session)

    assert job.run_once(db_session, settings) is not None
    assert job.run_once(db_session, settings) is None  # only the checkpoint's own log entry is newer
    assert job.run_once(db_session, settings) is None
    assert len(lines(stored)) == 1

    note(db_session, "new work")
    second = job.run_once(db_session, settings)
    assert second is not None and second["seq"] == 3  # note, checkpoint log, note
    assert len(lines(stored)) == 2


def test_a_failed_delivery_is_reported_and_retried(db_session, keys, tmp_path):
    settings = Settings(audit_signing_key=keys[0])
    note(db_session)

    class Flaky:
        name = "flaky"

        def __init__(self):
            self.fail = True
            self.stored = []

        def store(self, checkpoint):
            if self.fail:
                raise CheckpointDeliveryFailed("disk full")
            self.stored.append(checkpoint)

    sink = Flaky()
    job = CheckpointJob([sink])
    with pytest.raises(CheckpointDeliveryFailed, match="signed but not stored.*flaky: disk full"):
        job.run_once(db_session, settings)

    sink.fail = False  # nothing new happened, but the last one never left the database
    checkpoint = job.run_once(db_session, settings)
    assert checkpoint is not None and sink.stored == [checkpoint]
    assert job.run_once(db_session, settings) is None


def test_a_broken_trail_is_never_signed(db_session, keys, tmp_path):
    settings = Settings(audit_signing_key=keys[0])
    note(db_session, "original")
    tamper(db_session, update(AuditEvent).values(summary_text="rewritten"))
    stored = tmp_path / "checkpoints.jsonl"

    with pytest.raises(CheckpointRefused, match="does not verify"):
        CheckpointJob([FileSink(stored)]).run_once(db_session, settings)
    assert stored.read_text() == ""


def test_the_webhook_receives_the_checkpoint_as_json(db_session, keys):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append(
                (
                    self.headers["Content-Type"],
                    json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
                )
            )
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        note(db_session)
        sink = WebhookSink(f"http://127.0.0.1:{server.server_port}/checkpoints")
        checkpoint = CheckpointJob([sink]).run_once(db_session, Settings(audit_signing_key=keys[0]))
    finally:
        server.shutdown()
        server.server_close()
    assert received == [("application/json", checkpoint)]


def test_an_unreachable_webhook_is_a_delivery_failure(db_session, keys):
    note(db_session)
    sink = WebhookSink("http://127.0.0.1:9/nothing-listens-here", timeout=2)
    with pytest.raises(CheckpointDeliveryFailed, match="webhook unreachable"):
        CheckpointJob([sink]).run_once(db_session, Settings(audit_signing_key=keys[0]))


def test_settings_are_checked_up_front(keys, tmp_path):
    assert build_checkpoint_sinks(Settings()) == []

    with pytest.raises(CheckpointConfigError, match="AUDIT_SIGNING_KEY is not"):
        build_checkpoint_sinks(Settings(audit_checkpoint_file=str(tmp_path / "c.jsonl")))
    with pytest.raises(CheckpointConfigError, match="http"):
        build_checkpoint_sinks(
            Settings(audit_signing_key=keys[0], audit_checkpoint_webhook_url="file:///etc/passwd")
        )
    with pytest.raises(CheckpointConfigError, match="cannot be opened"):
        build_checkpoint_sinks(
            Settings(audit_signing_key=keys[0], audit_checkpoint_file=str(tmp_path / "missing" / "c.jsonl"))
        )

    both = build_checkpoint_sinks(
        Settings(
            audit_signing_key=keys[0],
            audit_checkpoint_file=str(tmp_path / "c.jsonl"),
            audit_checkpoint_webhook_url="https://checkpoints.example/in",
        )
    )
    assert [s.name for s in both] == ["file", "webhook"]


def _start_app(monkeypatch, **env):
    from app.database import Base, get_engine
    from app.main import app

    for name, value in env.items():
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    Base.metadata.create_all(get_engine())
    return TestClient(app)


def test_the_app_signs_checkpoints_on_its_own_when_configured(app_env, monkeypatch, keys, tmp_path):
    stored = tmp_path / "checkpoints.jsonl"
    with _start_app(
        monkeypatch,
        AUDIT_SIGNING_KEY=keys[0],
        AUDIT_CHECKPOINT_FILE=str(stored),
        AUDIT_CHECKPOINT_INTERVAL_SECONDS="3600",
    ) as client:
        deadline = time.monotonic() + 10
        while not stored.read_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert client.get("/healthz").status_code == 200
    [checkpoint] = lines(stored)
    assert checkpoint_signature_valid(checkpoint, keys[1])


@pytest.mark.parametrize(
    "env, message",
    [
        ({"AUDIT_CHECKPOINT_FILE": "{tmp}/c.jsonl"}, "AUDIT_SIGNING_KEY is not"),
        (
            {"AUDIT_CHECKPOINT_FILE": "{tmp}/no-such-dir/c.jsonl", "AUDIT_SIGNING_KEY": "{key}"},
            "cannot be opened",
        ),
    ],
)
def test_a_bad_checkpoint_setting_stops_startup(app_env, monkeypatch, keys, tmp_path, env, message):
    env = {k: v.format(tmp=tmp_path, key=keys[0]) for k, v in env.items()}
    client = _start_app(monkeypatch, **env)
    with pytest.raises(RuntimeError, match=f"Refusing to start: .*{message}"), client:
        pass


def test_nothing_runs_when_no_place_is_configured(app_env, monkeypatch, keys, tmp_path):
    from app.database import get_session_factory

    with _start_app(monkeypatch, AUDIT_SIGNING_KEY=keys[0]) as client:
        assert client.get("/healthz").status_code == 200
    db = get_session_factory()()
    try:
        assert audit_log_service.latest_checkpoint(db) is None
    finally:
        db.close()


@pytest.mark.parametrize(
    "error, logged",
    [
        (
            CheckpointDeliveryFailed("webhook answered HTTP 500"),
            "Audit checkpoint failed: webhook answered HTTP 500",
        ),
        (
            CheckpointRefused("The audit trail does not verify"),
            "Audit checkpoint failed: The audit trail does not",
        ),
        (RuntimeError("boom"), "Audit checkpoint pass failed"),
    ],
)
def test_a_failed_pass_is_logged_and_the_loop_keeps_going(app_env, caplog, error, logged):
    import asyncio

    from app.database import Base, get_engine
    from app.main import _checkpoint_loop

    Base.metadata.create_all(get_engine())  # the pass takes a lease row (H3)
    calls = []

    class Failing:
        def run_once(self, db, settings):
            calls.append(1)
            raise error

    async def run_two_passes():
        task = asyncio.create_task(_checkpoint_loop(Failing(), 0))
        while len(calls) < 2:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    with caplog.at_level("ERROR", logger="corvin"):
        asyncio.run(asyncio.wait_for(run_two_passes(), timeout=10))
    assert logged in caplog.text
