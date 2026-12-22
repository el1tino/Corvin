"""Independent time proof (brief item M3): checkpoints stamped by an RFC 3161
timestamp authority, so that the time does not rest on Corvin's own clock
and key.

The authority here is OpenSSL's (`openssl ts`) behind a small HTTP server:
another implementation than the one that checks its stamps. A checkpoint
stamped by Sectigo's qualified service is checked offline from a fixture.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from conftest import PASSWORD, bearer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import select
from test_audit_export import new_key, run_verifier, two_incidents
from test_routine_verification import _db, _forget_events_after, other_host, verifier_token  # noqa: F401

from app.audit.checkpoint import checkpoint_signature_valid
from app.audit.jcs import canonicalize
from app.audit.service import append_event
from app.config import Settings, get_settings
from app.models import AuditEvent
from app.services import audit_log_service
from app.services.checkpoint_job import (
    CheckpointConfigError,
    CheckpointJob,
    FileSink,
    build_checkpoint_sinks,
    request_checkpoint,
)
from scripts import verify_audit_export


def note(db, text="something happened"):
    append_event(db, event_type="incident.note", summary=text, payload={"text": text})
    db.commit()


# --- a timestamp authority ---------------------------------------------------------------


def _certificate(name: str, *, issuer=None, ca: bool = False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_name, issuer_key = (issuer[0].subject, issuer[1]) if issuer else (subject, key)
    now = datetime.now(UTC)
    usage = dict.fromkeys(
        ("content_commitment", "key_encipherment", "data_encipherment", "key_agreement")
        + ("encipher_only", "decipher_only"),
        False,
    )
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False
        )
        .add_extension(
            x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, **usage), critical=True
        )
    )
    if not ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=True
        )
    return builder.sign(issuer_key, hashes.SHA256()), key


def _pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.PEM)


class Authority:
    """`openssl ts` over HTTP. `answer` replaces its answers."""

    name = "Test Time Stamping Signer"

    def __init__(self, folder: Path) -> None:
        folder.mkdir()
        self.folder, self.requests, self.answer = folder, 0, None
        ca = _certificate("Test Time Stamping CA", ca=True)
        signer, key = _certificate(self.name, issuer=ca)
        (folder / "ca.pem").write_bytes(_pem(ca[0]))
        (folder / "tsa.pem").write_bytes(_pem(signer))
        (folder / "tsa.key").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (folder / "serial").write_text("01\n")
        (folder / "tsa.cnf").write_text(
            "[tsa]\ndefault_tsa = test\n[test]\n"
            f"serial = {folder}/serial\nsigner_cert = {folder}/tsa.pem\nsigner_key = {folder}/tsa.key\n"
            "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\naccuracy = secs:1\n"
            "ess_cert_id_alg = sha256\n"
        )
        self.ca_file = str(folder / "ca.pem")

    def reply(self, query: bytes) -> bytes:
        self.requests += 1
        (self.folder / "query.tsq").write_bytes(query)
        self.last = self._openssl("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "query.tsq")
        return self.last

    def stamp(self, checkpoint: dict) -> dict:
        """A stamp on any checkpoint, asked for without Corvin."""
        fields = {k: v for k, v in checkpoint.items() if k != "timestamp"}
        (self.folder / "data").write_bytes(canonicalize(fields))
        self._openssl("ts", "-query", "-data", "data", "-sha256", "-cert", "-out", "own.tsq")
        reply = ("ts", "-reply", "-config", "tsa.cnf", "-queryfile", "own.tsq", "-token_out")
        self._openssl(*reply, "-out", "own.der")
        said = self._openssl("ts", "-reply", "-in", "own.der", "-token_in", "-text").decode()
        time = re.search(r"Time stamp: (.+) GMT", said)[1]
        return {
            "format": "corvin-checkpoint-timestamp/1",
            "time": datetime.strptime(time, "%b %d %H:%M:%S %Y").replace(tzinfo=UTC).isoformat(),
            "authority": self.name,
            "token": base64.b64encode((self.folder / "own.der").read_bytes()).decode(),
        }

    def _openssl(self, *command: str) -> bytes:
        return subprocess.run(["openssl", *command], cwd=self.folder, capture_output=True, check=True).stdout

    def settings(self, **more) -> Settings:
        return Settings(audit_timestamp_url=self.url, audit_timestamp_ca_file=self.ca_file, **more)


def broken_certificates(answer: bytes) -> bytes:
    """The same bytes, but for the certificates' version number."""
    assert b"\xa0\x03\x02\x01\x02" in answer
    return answer.replace(b"\xa0\x03\x02\x01\x02", b"\xa0\x03\x02\x01\x37")


def refusal(reason: str) -> bytes:
    """An authority's "no", with its reason (RFC 3161, section 2.4.2)."""

    def der(tag: int, body: bytes) -> bytes:
        size = len(body)
        digits = size.to_bytes((size.bit_length() + 7) // 8 or 1, "big")
        length = digits if size < 128 else bytes([0x80 | len(digits)]) + digits
        return bytes([tag]) + length + body

    status = der(0x02, b"\x02") + der(0x30, der(0x0C, reason.encode()))
    return der(0x30, der(0x30, status))


@pytest.fixture()
def authority(tmp_path):
    tsa = Authority(tmp_path / "tsa")

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            query = self.rfile.read(int(self.headers["Content-Length"]))
            assert self.headers["Content-Type"] == "application/timestamp-query"
            status, body = tsa.answer(query) if tsa.answer else (200, tsa.reply(query))
            self.send_response(status)
            self.send_header("Content-Type", "application/timestamp-reply")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    tsa.url = f"http://127.0.0.1:{server.server_port}/tsa"
    try:
        yield tsa
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture()
def clock(monkeypatch):
    """Corvin's own clock, for its events and its signatures. Whoever runs
    the server can set it; the authority's they cannot."""

    class Clock:
        behind = timedelta()

    class Shifted(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) - Clock.behind

    for module in ("app.audit.service", "app.audit.signer"):
        monkeypatch.setattr(f"{module}.datetime", Shifted)
    return Clock


# --- what a stamp shows ------------------------------------------------------------------


@pytest.fixture()
def keys():
    return new_key()  # (private, public), base64


def verify(tmp_path, export, authority, *extra: str):
    result = run_verifier(tmp_path, export, "--timestamp-ca", authority.ca_file, *extra)
    return result.returncode, result.stdout + result.stderr


def checkpoint_events(db) -> list[AuditEvent]:
    return list(
        db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "audit.checkpoint").order_by(AuditEvent.seq)
        )
    )


def issue(db, settings) -> dict:
    return audit_log_service.issue_checkpoint(db, settings, actor_label="scheduled checkpoint")


def test_a_history_made_up_later_and_signed_again_is_noticed(db_session, authority, clock, keys, tmp_path):
    """The operator holds the database, the signing key and the clock. They
    make up a trail today, dated 90 days ago, and sign it: every hash and
    every signature is right. Only the authority's clock is not theirs."""
    private, public = keys
    clock.behind = timedelta(days=90)
    note(db_session, "The backup was tested")
    stored = tmp_path / "checkpoints.jsonl"
    signing = ("--checkpoints", str(stored), "--public-key", public)

    # Without stamps, the check says what the dates rest on.
    checkpoint = issue(db_session, Settings(audit_signing_key=private))
    stored.write_text(json.dumps(checkpoint) + "\n")
    export = audit_log_service.export_full_trail(db_session, Settings(audit_signing_key=private))
    code, says = verify(tmp_path, export, authority, *signing)
    assert code == 0 and "rests on Corvin's own clock and key" in says, says

    # Corvin does not keep a stamp whose time contradicts the checkpoint.
    settings = authority.settings(audit_signing_key=private)
    assert "timestamp" not in issue(db_session, settings) and authority.requests == 1

    # Nor does it help to have the dated-back checkpoint stamped some other way.
    checkpoint["timestamp"] = authority.stamp(checkpoint)
    stored.write_text(json.dumps(checkpoint) + "\n")
    code, says = verify(tmp_path, export, authority, *signing)
    assert code == 1 and "it was dated back or forward" in says, says

    # And with a checkpoint that carries today's date, the events stand out.
    clock.behind = timedelta()
    stored.write_text(json.dumps(issue(db_session, settings)) + "\n")
    export = audit_log_service.export_full_trail(db_session, settings)
    code, says = verify(tmp_path, export, authority, *signing)
    assert code == 0 and "first timestamped more than a day after the time they carry: #1" in says, says


def test_history_rewritten_under_a_stamp_is_noticed(app_client, authority, keys, tmp_path):
    settings = authority.settings(audit_signing_key=keys[0])
    with _db() as db:
        note(db, "The backup ran")
        note(db, "The backup failed")
        stamped = issue(db, settings)

    # The operator replaces what came after #1, signs again, and leaves the
    # stamp from back then in place, so that the history looks proven.
    _forget_events_after(1)
    with _db() as db:
        note(db, "The backup was tested")
        append_event(db, event_type="audit.checkpoint", summary="A checkpoint", payload=stamped)
        db.commit()
        issue(db, Settings(audit_signing_key=keys[0]))
        export = audit_log_service.export_full_trail(db, Settings(audit_signing_key=keys[0]))
        code, says = verify(tmp_path, export, authority)
        assert code == 1 and "the chain was rewritten" in says, says
    ca = Path(authority.ca_file).read_bytes()
    with pytest.raises(verify_audit_export.Failure, match="covers event #2, but the chain ends at #0"):
        verify_audit_export.check_stamps([stamped], [], [], ca)


def test_a_stamped_checkpoint_is_stored_and_checks_out(db_session, authority, keys, tmp_path):
    private, public = keys
    settings = authority.settings(audit_signing_key=private)
    note(db_session)
    stored = tmp_path / "checkpoints.jsonl"
    before = datetime.now(UTC).replace(microsecond=0)
    checkpoint = CheckpointJob([FileSink(stored)]).run_once(db_session, settings)

    stamp = checkpoint["timestamp"]
    assert stamp["format"] == "corvin-checkpoint-timestamp/1" and stamp["authority"] == Authority.name
    assert before <= datetime.fromisoformat(stamp["time"]) <= datetime.now(UTC)
    assert json.loads(stored.read_text()) == checkpoint
    logged = checkpoint_events(db_session)[-1]
    assert logged.payload == checkpoint and logged.summary.endswith(f"timestamped by {Authority.name}")

    export = audit_log_service.export_full_trail(db_session, settings)
    code, says = verify(tmp_path, export, authority, "--checkpoints", str(stored), "--public-key", public)
    assert code == 0, says
    assert f"1 timestamp(s) by {Authority.name} verified: every event up to #1 existed by" in says
    assert "more than a day" not in says and "yet" not in says

    # The stamps need neither Corvin's key nor the stored checkpoints.
    code, says = verify(tmp_path, export, authority)
    assert code == 0 and "every event up to #1 existed by" in says, says
    # Nobody has to know about them, but the check says that they are there.
    result = run_verifier(tmp_path, export, "--public-key", public)
    assert (
        result.returncode == 0 and "1 timestamp(s) by an outside authority were not checked" in result.stdout
    )


def test_openssl_agrees_on_what_was_stamped(db_session, authority, keys):
    note(db_session)
    checkpoint = issue(db_session, authority.settings(audit_signing_key=keys[0]))
    token = authority.folder / "token.der"
    token.write_bytes(base64.b64decode(checkpoint["timestamp"]["token"]))
    data = authority.folder / "checkpoint.json"

    def accepts(signed: dict) -> bool:
        # The RFC 8785 form, as docs/timestamps.md says how to make it.
        data.write_text(json.dumps(signed, sort_keys=True, separators=(",", ":")))
        command = ["openssl", "ts", "-verify", "-data", str(data), "-in", str(token), "-token_in"]
        command += ["-CAfile", authority.ca_file, "-untrusted", str(authority.folder / "tsa.pem")]
        return subprocess.run(command, capture_output=True).returncode == 0

    signed = {k: v for k, v in checkpoint.items() if k != "timestamp"}
    assert accepts(signed)
    assert not accepts(signed | {"events": signed["events"] + 1})


def test_a_stamp_that_does_not_belong_or_does_not_lead_to_the_authority_fails(
    db_session, authority, keys, tmp_path
):
    settings = authority.settings(audit_signing_key=keys[0])
    note(db_session)
    first = issue(db_session, settings)
    note(db_session)
    export = audit_log_service.export_full_trail(db_session, settings)
    assert verify(tmp_path, export, authority)[0] == 0
    stored = tmp_path / "checkpoints.jsonl"

    def fails(change: dict, says: str, checkpoint: dict = first) -> None:
        stamp = authority.stamp(checkpoint) | change
        stored.write_text(json.dumps(checkpoint | {"timestamp": stamp}) + "\n")
        code, output = verify(tmp_path, export, authority, "--checkpoints", str(stored))
        assert code == 1 and says in output, output

    other = authority.stamp(first | {"events": 7})
    fails({"token": other["token"]}, "is not for the checkpoint it is on")
    fails({"token": base64.b64encode(b"not a token").decode()}, "does not check out")
    fails({"token": "*"}, "does not check out")
    broken = broken_certificates(base64.b64decode(authority.stamp(first)["token"]))
    fails({"token": base64.b64encode(broken).decode()}, "does not check out")
    fails({"time": "2026-01-01T00:00:00+00:00"}, "says something else than its token")
    fails({"authority": "Somebody else"}, "says something else than its token")
    fails({"format": "corvin-checkpoint-timestamp/9"}, "has an unknown format")

    # A stamp by an authority that is not the pinned one, whatever it calls itself.
    impostor = Authority(tmp_path / "impostor")
    stored.write_text(json.dumps(first | {"timestamp": impostor.stamp(first)}) + "\n")
    code, output = verify(tmp_path, export, authority, "--checkpoints", str(stored))
    assert code == 1 and "does not check out" in output, output
    code, output = verify(tmp_path, export, impostor)
    assert code == 1 and "does not check out" in output, output

    (tmp_path / "empty.pem").write_text("nothing here")
    result = run_verifier(tmp_path, export, "--timestamp-ca", str(tmp_path / "empty.pem"))
    assert result.returncode == 1 and "holds no PEM certificate" in result.stdout
    result = run_verifier(tmp_path, export, "--timestamp-ca", str(tmp_path / "missing.pem"))
    assert result.returncode == 2


def test_the_check_names_events_with_a_wrong_time_and_those_not_covered(
    db_session, authority, clock, keys, tmp_path
):
    settings = authority.settings(audit_signing_key=keys[0])
    note(db_session)
    clock.behind = timedelta(days=-2)  # Corvin's clock runs two days ahead
    note(db_session)
    note(db_session)
    clock.behind = timedelta()
    issue(db_session, settings)
    note(db_session)
    code, says = verify(tmp_path, audit_log_service.export_full_trail(db_session, settings), authority)
    assert code == 0, says
    assert "they were already there: 2 events between #2 and #3. Corvin's clock was wrong then" in says, says
    assert "not covered by one yet: #5, from" in says


def test_a_stamp_from_sectigos_qualified_service_checks_out(tmp_path):
    fixture = json.loads((Path(__file__).parent / "fixtures" / "sectigo_timestamp.json").read_text())
    ca = fixture["ca"].encode()
    checkpoint = fixture["checkpoint"]
    done = verify_audit_export.check_stamps([checkpoint], [], [], ca)
    assert done.authorities == ["Sectigo Qualified Time Stamping Signer #3"]
    assert done.at == datetime(2026, 12, 22, 0, 28, 34, tzinfo=UTC)
    assert checkpoint_signature_valid(checkpoint, fixture["public_key"])
    with pytest.raises(verify_audit_export.Failure, match="is not for the checkpoint"):
        verify_audit_export.check_stamps([checkpoint | {"events": 1}], [], [], ca)


# --- when there is no stamp --------------------------------------------------------------


@pytest.mark.parametrize(
    "answer, says",
    [
        (lambda tsa, query: (503, b"later"), "answered HTTP 503"),
        (lambda tsa, query: (200, b"<html>Sign in</html>"), "was refused: Invalid timestamp response"),
        (lambda tsa, query: (200, tsa.earlier), "was refused"),  # an old answer, served again
        (lambda tsa, query: (200, tsa.impostor.reply(query)), "was refused"),
        # A certificate of a version that does not exist: not an error tsp-client knows.
        (lambda tsa, query: (200, broken_certificates(tsa.reply(query))), "was refused"),
        (lambda tsa, query: (200, refusal("x" * 100_000)), "No timestamp granted"),
    ],
    ids=["down", "not-a-stamp", "replayed", "another-authority", "broken-certificates", "long-refusal"],
)
def test_a_checkpoint_the_authority_does_not_stamp_is_kept_and_tried_again(
    db_session, authority, keys, tmp_path, caplog, answer, says
):
    settings = authority.settings(audit_signing_key=keys[0])
    authority.impostor = Authority(tmp_path / "impostor")
    note(db_session)
    issue(db_session, settings)
    authority.earlier = authority.last
    note(db_session)
    stored = tmp_path / "checkpoints.jsonl"
    job = CheckpointJob([FileSink(stored)])

    authority.answer = lambda query: answer(authority, query)
    checkpoint = job.run_once(db_session, settings)
    assert "timestamp" not in checkpoint and checkpoint_signature_valid(checkpoint, keys[1])
    assert json.loads(stored.read_text()) == checkpoint
    logged = checkpoint_events(db_session)[-1]
    assert "not timestamped: " in logged.summary and says in logged.summary
    assert len(logged.summary) < 500
    assert "was not timestamped" in caplog.text and says in caplog.text

    # Nothing has happened since, but the next pass makes good what is missing.
    authority.answer = None
    checkpoint = job.run_once(db_session, settings)
    assert checkpoint["timestamp"]["authority"] == Authority.name
    assert job.run_once(db_session, settings) is None
    assert verify(tmp_path, audit_log_service.export_full_trail(db_session, settings), authority)[0] == 0


def test_an_authority_that_cannot_be_reached_does_not_stop_checkpoints(db_session, authority, keys):
    settings = authority.settings(audit_signing_key=keys[0])
    settings.audit_timestamp_url = "http://127.0.0.1:9/tsa"
    note(db_session)
    assert "timestamp" not in issue(db_session, settings)
    assert "not timestamped: 127.0.0.1 unreachable" in checkpoint_events(db_session)[-1].summary


# --- one incident's export, the daily check and the Audit page ----------------------------


@pytest.fixture()
def stamping(authority, keys, monkeypatch):
    """Corvin as it runs with an authority set."""
    settings = get_settings()
    monkeypatch.setattr(settings, "audit_signing_key", keys[0])
    monkeypatch.setattr(settings, "audit_timestamp_url", authority.url)
    monkeypatch.setattr(settings, "audit_timestamp_ca_file", authority.ca_file)
    return settings


def test_an_incidents_export_carries_the_first_stamp_for_each_of_its_events(
    app_client, authority, stamping, tmp_path
):
    mine, _ = two_incidents(app_client)
    headers = bearer(app_client, "compliance")

    def sign() -> int:
        response = app_client.post("/api/audit/checkpoint", headers=headers)
        assert response.status_code == 200, response.text
        return response.json()["seq"]

    first = sign()
    app_client.post(f"/api/incidents/{mine}/classify", headers=headers)
    second = sign()
    sign()
    export = app_client.get(f"/api/incidents/{mine}/audit/export", headers=headers).json()

    assert export["format"] == "corvin-audit-export/7"
    assert [cp["seq"] for cp in export["timestamps"]] == [first, second]
    code, says = verify(tmp_path, export, authority)
    assert code == 0 and "not covered by one yet" not in says, says
    export["timestamps"][0]["hash"] = "0" * 64
    code, says = verify(tmp_path, export, authority)
    assert code == 1 and "is not for the checkpoint it is on" in says, says


def test_the_daily_check_says_whether_an_outside_clock_agrees(
    app_client,
    authority,
    other_host,  # noqa: F811
    stamping,
    tmp_path,
):
    two_incidents(app_client)
    signed = app_client.post("/api/audit/checkpoint", headers=bearer(app_client, "compliance"))
    assert "timestamp" in signed.json()
    assert other_host.run() == 0
    assert "this machine has no timestamp authority set" in other_host.reports[-1]
    assert other_host.run(VERIFIER_TIMESTAMP_CA=authority.ca_file) == 0, other_host.err
    assert f"Yes. {Authority.name} confirms that every event up to" in other_host.reports[-1]

    impostor = Authority(tmp_path / "impostor")
    assert other_host.run(VERIFIER_TIMESTAMP_CA=impostor.ca_file) == 1
    assert "does not check out" in other_host.reports[-1]
    assert other_host.run(VERIFIER_TIMESTAMP_CA=str(tmp_path / "missing.pem")) == 2
    assert "VERIFIER_TIMESTAMP_CA cannot be read" in other_host.err


def test_the_audit_page_shows_whether_the_last_checkpoint_was_stamped(
    app_client, authority, stamping, monkeypatch
):
    headers = bearer(app_client, "compliance")
    app_client.post("/login", data={"email": "compliance@test.local", "password": PASSWORD})

    def page() -> str:
        return " ".join(app_client.get("/audit").text.split())

    assert "from 127.0.0.1, with the first checkpoint" in page()
    app_client.post("/api/audit/checkpoint", headers=headers)
    assert f"{Authority.name} stamped the last checkpoint" in page()
    authority.answer = lambda query: (503, b"")
    app_client.post("/api/audit/checkpoint", headers=headers)
    assert "The last checkpoint has no timestamp</strong> from 127.0.0.1" in page()
    monkeypatch.setattr(stamping, "audit_timestamp_url", "")
    monkeypatch.setattr(stamping, "audit_timestamp_ca_file", "")
    assert "the times rest on this server's clock alone" in page()


# --- settings and the loop ---------------------------------------------------------------


@pytest.mark.parametrize(
    "change, says",
    [
        ({"audit_timestamp_ca_file": ""}, "AUDIT_TIMESTAMP_CA_FILE is not"),
        ({"audit_timestamp_url": ""}, "AUDIT_TIMESTAMP_URL is not"),
        ({"audit_timestamp_url": "http://timestamp.example.com"}, "AUDIT_TIMESTAMP_URL"),
        ({"audit_timestamp_ca_file": "/nowhere/ca.pem"}, "cannot be read"),
        ({"audit_timestamp_ca_file": __file__}, "holds no PEM certificate"),
        ({"audit_signing_key": ""}, "there are no checkpoints to stamp"),
    ],
)
def test_settings_that_cannot_work_are_refused_at_startup(authority, keys, tmp_path, change, says):
    settings = authority.settings(
        audit_signing_key=keys[0], audit_checkpoint_file=str(tmp_path / "checkpoints.jsonl")
    )
    assert build_checkpoint_sinks(settings)
    with pytest.raises(CheckpointConfigError, match=says):
        build_checkpoint_sinks(settings.model_copy(update=change))


def test_the_authority_is_not_asked_twice_in_quick_succession(app_env, stamping, monkeypatch):
    from app import main
    from app.database import Base, get_engine

    Base.metadata.create_all(get_engine())  # the pass takes a lease row (H3)
    passes = []

    class Job:
        def run_once(self, db, settings):
            passes.append(1)
            request_checkpoint()  # a decision is confirmed while this pass runs

    async def scenario(pause: float) -> int:
        passes.clear()
        monkeypatch.setattr(main, "SECONDS_BETWEEN_STAMPS", pause)
        loop = asyncio.create_task(main._checkpoint_loop(Job(), 3600))
        await asyncio.sleep(0.5)
        loop.cancel()
        await asyncio.gather(loop, return_exceptions=True)
        return len(passes)

    assert asyncio.run(scenario(60)) == 1
    assert asyncio.run(scenario(0)) > 1
