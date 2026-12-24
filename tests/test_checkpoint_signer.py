"""Brief item M2: signed checkpoints that hold up.

- The signing key can live on another host: a small signer service
  (scripts/audit_signer.py) holds it, keeps its own log of what it signed,
  and refuses to sign a chain that moved back or whose signed history
  changed. The app pins the signer's public key and checks every answer.
- Key IDs and rotation: every checkpoint names its key; the verifier takes
  several public keys and picks by key ID, the app lists its earlier public
  keys in exports, and the trail records when the key changed.
- A checkpoint is made right after a classification is confirmed, a
  submission recorded or an incident closed, not only every 15 minutes.
- The checkpoint destination refuses plain HTTP (except on this machine),
  addresses that are never a checkpoint store, and redirects.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address

import pytest
from conftest import DEMO_WEBHOOK_PAYLOAD, bearer, classify_and_confirm, post_webhook
from sqlalchemy import select
from test_audit_export import new_key, run_verifier

from app.audit.checkpoint import checkpoint_signature_valid, key_id
from app.audit.hashing import HASH_ALG
from app.audit.service import append_event
from app.config import Settings
from app.models import AuditEvent
from app.services import audit_log_service, checkpoint_job
from app.services.audit_log_service import CheckpointRefused
from app.services.checkpoint_job import (
    CheckpointConfigError,
    CheckpointDeliveryFailed,
    CheckpointJob,
    WebhookSink,
    build_checkpoint_sinks,
)


def note(db, text="something happened"):
    append_event(db, event_type="incident.note", summary=text, payload={"text": text})
    db.commit()


# --- where checkpoints may go ------------------------------------------------------------


@pytest.mark.parametrize("url", ["http://checkpoints.example/in", "http://10.0.0.5/in"])
def test_plain_http_is_refused_except_on_this_machine(url):
    private, _ = new_key()
    with pytest.raises(CheckpointConfigError, match="https"):
        build_checkpoint_sinks(Settings(audit_signing_key=private, audit_checkpoint_webhook_url=url))
    for local in ("http://127.0.0.1:8080/in", "http://localhost:8080/in", "http://[::1]:8080/in"):
        build_checkpoint_sinks(Settings(audit_signing_key=private, audit_checkpoint_webhook_url=local))


@pytest.mark.parametrize(
    "url, why",
    [
        ("https://169.254.169.254/latest/meta-data", "link-local"),
        ("https://[fe80::1]/in", "link-local"),
        ("https://0.0.0.0/in", "unspecified"),
        ("https://224.0.0.1/in", "multicast"),
        ("https://user:secret@checkpoints.example/in", "user name or password"),
    ],
)
def test_addresses_that_are_never_a_checkpoint_store_are_refused(url, why):
    with pytest.raises(CheckpointConfigError, match=why):
        build_checkpoint_sinks(Settings(audit_signing_key=new_key()[0], audit_checkpoint_webhook_url=url))


def _serve(handler_class) -> tuple[HTTPServer, str]:
    server = HTTPServer(("127.0.0.1", 0), handler_class)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_a_redirect_is_not_followed(db_session):
    elsewhere = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path == "/in":
                self.send_response(302)
                self.send_header("Location", "/elsewhere")
            else:
                elsewhere.append(self.command)
                self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST

        def log_message(self, *args):
            pass

    server, base = _serve(Handler)
    try:
        note(db_session)
        with pytest.raises(CheckpointDeliveryFailed, match="redirect"):
            CheckpointJob([WebhookSink(f"{base}/in")]).run_once(
                db_session, Settings(audit_signing_key=new_key()[0])
            )
    finally:
        server.shutdown()
        server.server_close()
    assert elsewhere == []


def test_a_name_that_resolves_to_a_link_local_address_is_not_sent_to(db_session, monkeypatch):
    real = socket.getaddrinfo

    def fake(host, *args, **kwargs):
        if host == "checkpoints.example":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    note(db_session)
    with pytest.raises(CheckpointDeliveryFailed, match="link-local"):
        CheckpointJob([WebhookSink("https://checkpoints.example/in")]).run_once(
            db_session, Settings(audit_signing_key=new_key()[0])
        )


# --- checkpoints right after the events that matter --------------------------------------


def test_a_committed_closure_asks_for_a_checkpoint_and_a_rolled_back_one_does_not(db_session):
    checkpoint_job.take_wake()
    append_event(db_session, event_type="incident.closed", summary="closed")
    db_session.rollback()
    assert checkpoint_job.take_wake() is False
    note(db_session)
    assert checkpoint_job.take_wake() is False  # an ordinary event waits for the schedule
    append_event(db_session, event_type="incident.closed", summary="closed")
    db_session.commit()
    assert checkpoint_job.take_wake() is True
    assert checkpoint_job.take_wake() is False


def test_confirming_submitting_and_closing_ask_for_a_checkpoint(app_client):
    compliance = bearer(app_client, "compliance")
    checkpoint_job.take_wake()
    incident = post_webhook(app_client)
    assert checkpoint_job.take_wake() is False
    classify_and_confirm(app_client, incident["id"], compliance)
    assert checkpoint_job.take_wake() is True

    other = post_webhook(app_client, {**DEMO_WEBHOOK_PAYLOAD, "source_reference": "PS-0002", "facts": {}})
    checkpoint_job.take_wake()
    resp = app_client.post(
        f"/api/incidents/{other['id']}/close", json={"root_cause": "software_fault"}, headers=compliance
    )
    assert resp.status_code == 200, resp.text
    assert checkpoint_job.take_wake() is True


def test_the_loop_runs_a_pass_as_soon_as_one_is_asked_for(app_env):
    from app.database import Base, get_engine
    from app.main import _checkpoint_loop

    Base.metadata.create_all(get_engine())  # the pass takes a lease row (H3)
    passes = []

    class Counting:
        def run_once(self, db, settings):
            passes.append(1)

    async def scenario():
        task = asyncio.create_task(_checkpoint_loop(Counting(), 3600))
        try:
            for _ in range(200):
                if passes:
                    break
                await asyncio.sleep(0.01)
            checkpoint_job.request_checkpoint()
            for _ in range(500):
                if len(passes) == 2:
                    break
                await asyncio.sleep(0.01)
        finally:
            task.cancel()
        return len(passes)

    assert asyncio.run(scenario()) == 2


# --- key IDs and rotation ----------------------------------------------------------------


def test_checkpoints_from_an_old_and_a_new_key_verify_after_a_rotation(db_session, tmp_path):
    (old, old_public), (new, new_public) = new_key(), new_key()
    note(db_session, "before")
    first = audit_log_service.issue_checkpoint(db_session, Settings(audit_signing_key=old), actor_label="t")
    note(db_session, "after")
    rotated = Settings(audit_signing_key=new, audit_previous_public_keys=old_public)
    second = audit_log_service.issue_checkpoint(db_session, rotated, actor_label="t")
    assert (first["key_id"], second["key_id"]) == (key_id(old_public), key_id(new_public))

    # The trail says when the key changed.
    [_, logged] = db_session.scalars(
        select(AuditEvent).where(AuditEvent.event_type == "audit.checkpoint").order_by(AuditEvent.seq)
    ).all()
    assert logged.payload["previous_key_id"] == key_id(old_public)
    assert "new signing key" in logged.summary

    export = audit_log_service.export_full_trail(db_session, rotated)
    assert export["public_keys"] == [new_public, old_public]
    stored = tmp_path / "checkpoints.jsonl"
    stored.write_text("".join(json.dumps(cp) + "\n" for cp in (first, second)))
    both = run_verifier(
        tmp_path, export, "--checkpoints", str(stored), "--public-key", new_public, "--public-key", old_public
    )
    assert both.returncode == 0 and "2 checkpoint(s) verified" in both.stdout, both.stdout + both.stderr
    only_new = run_verifier(tmp_path, export, "--checkpoints", str(stored), "--public-key", new_public)
    assert only_new.returncode == 1
    assert f"signed by key {key_id(old_public)}, which is not among the public keys" in only_new.stdout


def test_a_previous_public_key_must_be_a_key(db_session):
    with pytest.raises(CheckpointConfigError, match="AUDIT_PREVIOUS_PUBLIC_KEYS"):
        build_checkpoint_sinks(Settings(audit_signing_key=new_key()[0], audit_previous_public_keys="nope"))


# --- the separate signer -----------------------------------------------------------------


@pytest.fixture()
def signer(tmp_path):
    from scripts.audit_signer import make_server

    private, public = new_key()
    token = "signer-token-for-tests-only-0123456789"
    log = tmp_path / "signed.jsonl"
    server = make_server(key=private, token=token, log=log, host="127.0.0.1", port=0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield {
            "url": f"http://127.0.0.1:{server.server_port}",
            "token": token,
            "public": public,
            "log": log,
        }
    finally:
        server.shutdown()
        server.server_close()


def _signer_settings(signer, **overrides) -> Settings:
    values = {
        "audit_signer_url": signer["url"],
        "audit_signer_token": signer["token"],
        "audit_signer_public_key": signer["public"],
    }
    return Settings(**{**values, **overrides})


def _sign(signer, body, token=None):
    request = urllib.request.Request(
        f"{signer['url']}/sign",
        data=json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token or signer['token']}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_the_app_signs_through_the_signer_without_holding_the_key(db_session, signer, tmp_path):
    settings = _signer_settings(signer)
    note(db_session)
    checkpoint = audit_log_service.issue_checkpoint(db_session, settings, actor_label="t")
    assert checkpoint_signature_valid(checkpoint, signer["public"])
    assert checkpoint["key_id"] == key_id(signer["public"])
    # The signer kept its own copy, outside the app's database.
    assert [json.loads(line) for line in signer["log"].read_text().splitlines()] == [checkpoint]
    status = audit_log_service.checkpoint_status(db_session, settings)
    assert status.on and status.public_key == signer["public"]

    # The scheduled job stores nothing more by itself: the signer's log is a store.
    assert [sink.name for sink in build_checkpoint_sinks(settings)] == ["signer"]
    note(db_session, "more")
    assert CheckpointJob(build_checkpoint_sinks(settings)).run_once(db_session, settings)["seq"] == 3


def _own_certificate(folder):
    """A certificate for 127.0.0.1 signed by itself: (certificate, key) files."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "signer")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (folder / "cert.pem").write_bytes(certificate.public_bytes(pem))
    (folder / "key.pem").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return str(folder / "cert.pem"), str(folder / "key.pem")


def test_a_connection_that_says_nothing_does_not_stop_the_signer(tmp_path, monkeypatch, capfd):
    """With its own certificate, the signer used to wait for each new
    connection's TLS handshake before it accepted the next one, so a single
    silent connection stopped all signing. It needed no token."""
    from scripts import audit_signer

    monkeypatch.setattr(audit_signer, "CLIENT_TIMEOUT", 1, raising=False)
    cert, key = _own_certificate(tmp_path)
    server = audit_signer.make_server(
        key=new_key()[0], token="t" * 40, log=tmp_path / "log.jsonl", port=0, tls_cert=cert, tls_key=key
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = ("127.0.0.1", server.server_port)
    trusted = ssl.create_default_context(cafile=cert)
    try:
        with socket.create_connection(address, timeout=5) as silent:
            url = f"https://127.0.0.1:{server.server_port}/healthz"
            with urllib.request.urlopen(url, timeout=5, context=trusted) as answer:
                assert json.loads(answer.read())["ok"] is True
            assert silent.recv(1) == b""  # let go after the time limit
        # A caller that is let in and then stalls in the middle is let go too.
        with trusted.wrap_socket(
            socket.create_connection(address, timeout=5), server_hostname="127.0.0.1"
        ) as slow:
            slow.sendall(b"POST /sign HTTP/1.1\r\nAuthorization: Bearer " + b"t" * 40)
            slow.sendall(b"\r\nContent-Length: 100\r\n\r\n{")
            assert slow.recv(1) == b""
    finally:
        server.shutdown()
        server.server_close()
    assert "Traceback" not in capfd.readouterr().err


def test_the_signer_refuses_a_chain_that_moved_back_or_was_rewritten(signer):
    body = {"seq": 5, "hash": "a" * 64, "events": 5, "hash_alg": HASH_ALG}
    status, first = _sign(signer, body)
    assert status == 200 and checkpoint_signature_valid(first, signer["public"])
    assert _sign(signer, body) == (200, first)  # the same end again: the same checkpoint

    status, answer = _sign(signer, {**body, "hash": "b" * 64})
    assert status == 409 and "rewritten" in answer["error"]
    status, answer = _sign(signer, {**body, "seq": 4, "events": 4})
    assert status == 409 and "deleted" in answer["error"]
    status, answer = _sign(signer, {**body, "seq": 6, "events": 6}, token="wrong-token")
    assert status == 401
    status, answer = _sign(signer, {**body, "seq": "6"})
    assert status == 400
    status, later = _sign(signer, {**body, "seq": 6, "events": 6, "hash": "c" * 64})
    assert status == 200 and later["seq"] == 6
    # It sees only the end, so it cannot tell whether what lies before a new
    # end was changed. Its log can: event 5 is on record there as it was.
    logged = [json.loads(line) for line in signer["log"].read_text().splitlines()]
    assert logged == [first, later]
    assert len(signer["log"].read_text().splitlines()) == 2


def test_the_app_refuses_a_checkpoint_not_signed_by_the_pinned_key(db_session, signer):
    settings = _signer_settings(signer, audit_signer_public_key=new_key()[1])
    note(db_session)
    with pytest.raises(CheckpointRefused, match="pinned"):
        audit_log_service.issue_checkpoint(db_session, settings, actor_label="t")
    assert audit_log_service.latest_checkpoint(db_session) is None


def test_a_signer_that_refuses_is_reported(db_session, signer):
    settings = _signer_settings(signer)
    note(db_session)
    audit_log_service.issue_checkpoint(db_session, settings, actor_label="t")
    # Someone deletes the newest events (here: the signer saw a longer chain).
    _sign(signer, {"seq": 50, "hash": "d" * 64, "events": 50, "hash_alg": HASH_ALG})
    note(db_session, "later")
    with pytest.raises(CheckpointRefused, match="deleted"):
        audit_log_service.issue_checkpoint(db_session, settings, actor_label="t")


@pytest.mark.parametrize(
    "settings, message",
    [
        ({"audit_signer_url": "http://signer.example"}, "https"),
        ({"audit_signer_url": "https://signer.example"}, "AUDIT_SIGNER_TOKEN"),
        (
            {"audit_signer_url": "https://signer.example", "audit_signer_token": "t" * 32},
            "AUDIT_SIGNER_PUBLIC_KEY",
        ),
        (
            {
                "audit_signer_url": "https://signer.example",
                "audit_signer_token": "t" * 32,
                "audit_signer_public_key": "PUBLIC",
                "audit_signing_key": "PRIVATE",
            },
            "not both",
        ),
    ],
)
def test_signer_settings_are_checked_up_front(settings, message):
    private, public = new_key()
    values = {k: {"PUBLIC": public, "PRIVATE": private}.get(v, v) for k, v in settings.items()}
    with pytest.raises(CheckpointConfigError, match=message):
        build_checkpoint_sinks(Settings(**values))


def test_the_audit_page_says_who_holds_the_key_and_lists_earlier_keys(app_client, signer, monkeypatch):
    from app.config import get_settings

    old_public = new_key()[1]
    for name, value in (
        ("AUDIT_SIGNER_URL", signer["url"]),
        ("AUDIT_SIGNER_TOKEN", signer["token"]),
        ("AUDIT_SIGNER_PUBLIC_KEY", signer["public"]),
        ("AUDIT_PREVIOUS_PUBLIC_KEYS", old_public),
    ):
        monkeypatch.setenv(name, value)
    get_settings.cache_clear()
    page = app_client.get("/audit", headers=bearer(app_client, "compliance")).text
    assert f"the signer at {signer['url']}" in page
    assert signer["public"] in page and old_public in page and key_id(old_public) in page
    assert "Earlier keys" in page


@pytest.mark.parametrize(
    "args, code, says",
    [
        (["-m", "scripts.audit_checkpoint", "--generate-key"], 0, "Public key"),
        (["-m", "scripts.audit_signer"], 2, "SIGNER_KEY"),
        (["-c", "import app.services.audit_log_service, app.services.erasure_service"], 0, ""),
    ],
)
def test_the_commands_start_in_a_fresh_process(args, code, says):
    """Cron and operators run these on their own, not after the app has
    loaded its models: an import cycle would only show up there."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SIGNER_", "AUDIT_"))}
    done = subprocess.run(
        [sys.executable, *args], cwd=root, env=env, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == code, done.stdout + done.stderr
    assert says in done.stdout + done.stderr
