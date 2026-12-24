"""Brief item M6: who exported the audit trail, what and when, and the daily
check from another host (scripts/daily_verify.py) with its readable report."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from conftest import bearer, classify_and_confirm, post_webhook, tamper
from sqlalchemy import select, text

from app.audit.service import verify_full_trail
from app.config import Settings
from app.models import AuditEvent
from scripts import daily_verify
from scripts import verify_audit_export as verifier

ROOT = Path(__file__).resolve().parents[1]
INCIDENT_TITLE = "Phishing at the payments desk"


def _exports(client):
    from app.database import get_session_factory

    with get_session_factory()() as db:
        events = db.scalars(
            select(AuditEvent).where(AuditEvent.event_type == "audit.exported").order_by(AuditEvent.seq)
        )
        return [(e.actor_label, e.incident_id, e.summary, e.payload) for e in events]


# --- who exported what and when --------------------------------------------------------


def test_downloading_the_full_trail_is_logged(app_client):
    post_webhook(app_client, {"title": INCIDENT_TITLE})
    resp = app_client.get("/api/audit/export", headers=bearer(app_client, "compliance"))
    [(who, incident_id, summary, payload)] = _exports(app_client)
    assert who == "Cara Compliance (compliance)" and incident_id is None
    assert "exported the full audit trail" in summary
    assert payload["scope"] == "full"
    assert payload["events"] == len(resp.json()["events"]) == payload["last_seq"]
    # The file itself is named by its hash, so a copy found later can be
    # matched to the export that made it.
    assert payload["file_sha256"] == hashlib.sha256(resp.content).hexdigest()


@pytest.mark.parametrize("path", ["audit", "audit/export"])
def test_downloading_one_incidents_trail_is_logged(app_client, path):
    incident_id = post_webhook(app_client, {"title": INCIDENT_TITLE})["id"]
    resp = app_client.get(f"/api/incidents/{incident_id}/{path}", headers=bearer(app_client, "analyst"))
    [(who, logged_incident, summary, payload)] = _exports(app_client)
    assert who == "Alice Analyst (analyst)" and logged_incident == incident_id
    assert payload["scope"] == "incident" and payload["events"] == len(resp.json()["events"])
    assert payload["file_sha256"] == hashlib.sha256(resp.content).hexdigest()
    assert INCIDENT_TITLE not in summary + str(payload)


def test_who_took_a_copy_outlasts_the_erasure_of_the_incident(app_client):
    """An erased incident has no keys left, so an event about it that kept
    its content out of the chain could not be written, or read again."""
    from test_erasure import _ask, _closed, _erasure_check

    incident_id = _closed(app_client)
    app_client.get(f"/api/incidents/{incident_id}/audit/export", headers=bearer(app_client, "analyst"))
    check = _erasure_check(_ask(app_client, incident_id))
    agreed = app_client.post(
        f"/api/approvals/{check['id']}/approve",
        json={"note": "Checked the retention period"},
        headers=bearer(app_client, "admin"),
    )
    assert agreed.status_code == 200, agreed.text
    resp = app_client.get(f"/api/incidents/{incident_id}/audit/export", headers=bearer(app_client, "admin"))
    assert resp.status_code == 200
    assert [(who, i) for who, i, _, _ in _exports(app_client)] == [
        ("Alice Analyst (analyst)", incident_id),
        ("Ada Admin (admin)", incident_id),
    ]


def test_the_audit_page_filters_exports(app_client):
    app_client.get("/api/audit/export", headers=bearer(app_client, "compliance"))
    page = app_client.get("/audit?kind=exports", headers=bearer(app_client, "compliance")).text
    assert "exported the full audit trail" in page and "user.created" not in page
    assert "No other host checks this trail yet" in page


# --- the verifier's token --------------------------------------------------------------

TOKEN = "verifier-token-for-tests-only-0123456789"
VERIFIER_EXPORT = "/api/audit/verifier/export"


@pytest.fixture()
def verifier_token(app_client, monkeypatch):
    from app.config import get_settings

    monkeypatch.setenv("AUDIT_VERIFIER_TOKEN", TOKEN)
    get_settings.cache_clear()
    return {"Authorization": f"Bearer {TOKEN}"}


def test_without_a_token_set_nobody_gets_the_verifiers_export(app_client):
    for headers in ({}, {"Authorization": "Bearer "}, bearer(app_client, "admin")):
        app_client.cookies.clear()
        assert app_client.get(VERIFIER_EXPORT, headers=headers).status_code == 401
    assert _exports(app_client) == []


def test_the_verifiers_token_opens_the_export_and_nothing_else(app_client, verifier_token):
    admin = bearer(app_client, "admin")
    app_client.cookies.clear()
    assert app_client.get(VERIFIER_EXPORT, headers=admin).status_code == 401
    assert app_client.get(VERIFIER_EXPORT, headers={"Authorization": f"Bearer {TOKEN}x"}).status_code == 401
    assert app_client.get(VERIFIER_EXPORT, headers=verifier_token).json()["scope"] == "full"
    for path in ("/api/audit/export", "/api/audit", "/api/incidents", "/auth/me"):
        assert app_client.get(path, headers=verifier_token).status_code == 401, path
    [(who, _, summary, _)] = _exports(app_client)
    assert who == "independent verifier" and summary.startswith("independent verifier exported the full")
    assert (
        "last collected the trail" in app_client.get("/audit", headers=bearer(app_client, "compliance")).text
    )


def test_a_short_verifier_token_is_a_weak_secret():
    assert any("AUDIT_VERIFIER_TOKEN" in w for w in Settings(audit_verifier_token="short").weak_secrets())
    assert not any("VERIFIER" in w for w in Settings(audit_verifier_token=TOKEN).weak_secrets())
    assert not any("VERIFIER" in w for w in Settings().weak_secrets())


# --- the daily check -------------------------------------------------------------------


@pytest.fixture()
def other_host(app_client, verifier_token, tmp_path, monkeypatch, capsys):
    """The daily check as it runs elsewhere: over HTTP, with its own folder,
    an alert webhook and a monitor. `serve` swaps Corvin's answer."""

    class Host:
        folder = tmp_path / "checks"
        alerts: list[str] = []
        heartbeats = 0
        answer = None  # (status, body, headers) instead of Corvin's

        def run(self, **env) -> int:
            for name, value in env.items():
                monkeypatch.setenv(name, value)
            code = daily_verify.main()
            self.out, self.err = capsys.readouterr()
            return code

        @property
        def reports(self) -> list[str]:
            return [
                p.read_text() for p in sorted(self.folder.glob("*.html"), key=lambda p: p.stat().st_mtime_ns)
            ]

        @property
        def memory(self) -> dict:
            return json.loads((self.folder / "last-good.json").read_text())

    host = Host()
    host.alerts = []
    host.folder.mkdir()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/alive":
                host.heartbeats += 1
                return self._send(200, b"ok")
            if host.answer is not None:
                return self._send(*host.answer)
            resp = app_client.get(self.path, headers={"Authorization": self.headers["Authorization"]})
            return self._send(resp.status_code, resp.content)

        def do_POST(self):
            host.alerts.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["text"])
            self._send(200, b"ok")

        def _send(self, status, body, headers=()):
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_port}"
    app_client.cookies.clear()
    for name, value in {
        "VERIFIER_CORVIN_URL": base,
        "VERIFIER_TOKEN": TOKEN,
        "VERIFIER_DIR": str(host.folder),
        "VERIFIER_ALERT_WEBHOOK_URL": f"{base}/alert",
        "VERIFIER_HEARTBEAT_URL": f"{base}/alive",
        "VERIFIER_CHECKPOINTS": "",
        "VERIFIER_PUBLIC_KEYS": "",
    }.items():
        monkeypatch.setenv(name, value)
    try:
        yield host
    finally:
        server.shutdown()
        server.server_close()


def _db():
    from app.database import get_session_factory

    return get_session_factory()()


def test_a_good_trail_passes_with_a_report_anyone_can_read(app_client, other_host):
    incident_id = post_webhook(app_client, {"title": INCIDENT_TITLE})["id"]
    classify_and_confirm(app_client, incident_id, bearer(app_client, "compliance"))

    assert other_host.run() == 0, other_host.err
    [report] = other_host.reports
    assert "Passed" in report and "This was the first check from this machine" in report
    assert "Has any event been changed, removed or slipped in?" in report
    assert other_host.heartbeats == 1 and other_host.alerts == [] and other_host.err == ""
    first = other_host.memory["seq"]

    assert other_host.run() == 0, other_host.err
    report = other_host.reports[-1]
    assert f"Event {first}, the last one on" in report and "is still in its place" in report
    # The collection itself is the one new event.
    assert other_host.memory["seq"] == first + 1
    # Nothing about incidents or people leaves Corvin's host.
    assert not any(secret in "".join(other_host.reports) for secret in (INCIDENT_TITLE, incident_id, "Cara"))


def test_the_report_says_which_records_or_fields_were_not_checked():
    from dataclasses import replace

    sample = json.loads((ROOT / "tests" / "fixtures" / "sample-trail" / "trail.json").read_text())
    done = verifier.check(sample, [], None)
    question = "Do incidents, decisions, drafts and approvals still say what was recorded?"

    def answer(checked):
        return dict(daily_verify.findings(daily_verify.Outcome("passed", checked=checked)))[question]

    assert answer(done) == f"Yes. Records compared: {done.records}."
    assert answer(replace(done, unrecorded=["incident x"])).endswith("so not checked: incident x.")
    assert answer(replace(done, records=None)).startswith("Not checked")


def test_an_edited_record_fails_the_check_and_raises_the_alarm(app_client, other_host):
    incident_id = post_webhook(app_client, {"title": INCIDENT_TITLE})["id"]
    assert other_host.run() == 0, other_host.err
    good = other_host.memory
    with _db() as db:
        tamper(db, text("UPDATE incidents SET title = 'Nothing to see here'"))

    for _ in range(2):  # and again tomorrow, until someone deals with it
        assert other_host.run() == 1
        report = other_host.reports[-1]
        assert "Failed: act on this today" in report and "What to do" in report
        assert f"Incident {incident_id}: title differs from" in report
    assert len(other_host.alerts) == 2 and "Failed" in other_host.alerts[0]
    assert f"Incident {incident_id}" in other_host.alerts[0] and "Failed" in other_host.err
    assert other_host.memory == good and other_host.heartbeats == 1


def _forget_events_after(seq: int) -> None:
    """Delete the newest events and move the head back, as someone who owns
    the database could. What is left is a chain that verifies."""
    with _db() as db:
        off = on = ()
        if db.get_bind().dialect.name == "postgresql":
            off = (text("ALTER TABLE audit_events DISABLE TRIGGER ALL"),)
            on = (text("ALTER TABLE audit_events ENABLE TRIGGER ALL"),)
        tamper(
            db,
            *off,
            text(f"DELETE FROM audit_content WHERE seq > {seq}"),
            text(f"DELETE FROM audit_events WHERE seq > {seq}"),
            text(
                f"UPDATE audit_chain_head SET seq = {seq}, hash = (SELECT hash FROM audit_events WHERE seq = {seq})"
            ),
            *on,
        )


def test_deleted_and_rewritten_history_show_without_any_checkpoint(app_client, other_host):
    for _ in range(3):
        app_client.post("/api/audit/verify", headers=bearer(app_client, "compliance"))
    assert other_host.run() == 0, other_host.err
    end = other_host.memory["seq"]

    _forget_events_after(end - 2)
    with _db() as db:
        assert verify_full_trail(db).ok  # Corvin's own check sees nothing wrong
    assert other_host.run() == 1
    assert "the newest events were deleted" in other_host.reports[-1]

    # New events under the old numbers: the length fits again, the hash does not.
    for _ in range(4):
        app_client.post("/api/audit/verify", headers=bearer(app_client, "compliance"))
    app_client.cookies.clear()
    assert other_host.run() == 1
    assert "history was rewritten" in other_host.reports[-1]


def test_an_old_copy_served_again_fails(app_client, other_host, verifier_token):
    post_webhook(app_client)
    app_client.cookies.clear()
    old = app_client.get(VERIFIER_EXPORT, headers=verifier_token).content
    other_host.answer = (200, old)
    assert other_host.run() == 0, other_host.err
    assert other_host.run() == 1
    assert "this is an old copy" in other_host.reports[-1]


def test_checkpoints_kept_outside_corvin_are_checked(app_client, other_host, monkeypatch, tmp_path):
    from test_audit_export import new_key

    from app.config import get_settings

    private, public = new_key()
    monkeypatch.setenv("AUDIT_SIGNING_KEY", private)
    get_settings.cache_clear()
    compliance = bearer(app_client, "compliance")
    kept = [app_client.post("/api/audit/checkpoint", headers=compliance).json() for _ in range(2)]
    app_client.cookies.clear()
    log = tmp_path / "signed.jsonl"
    log.write_text("".join(json.dumps(c) + "\n" for c in kept))

    assert other_host.run() == 0, other_host.err
    assert "Corvin supplied it" in other_host.reports[-1]
    assert "VERIFIER_PUBLIC_KEYS" in other_host.reports[-1]
    assert other_host.run(VERIFIER_CHECKPOINTS=str(log), VERIFIER_PUBLIC_KEYS=public) == 0, other_host.err
    assert "Checkpoints compared: 2." in other_host.reports[-1]
    # A pinned key that did not sign them.
    assert other_host.run(VERIFIER_PUBLIC_KEYS=new_key()[1]) == 1
    assert "not among the public keys given" in other_host.reports[-1]
    assert other_host.run(VERIFIER_CHECKPOINTS=str(tmp_path / "missing.jsonl")) == 2
    assert "VERIFIER_CHECKPOINTS cannot be read" in other_host.reports[-1]


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        ((401, b"{}"), "Corvin refused the token"),
        ((502, b"bad gateway"), "Corvin answered HTTP 502"),
        ((200, b"<html>Sign in</html>"), "not an audit export"),
        ((200, b"[]"), "not an audit export"),
        ((302, b"", [("Location", "/elsewhere")]), "redirects are not followed"),
    ],
)
def test_a_check_that_could_not_be_done_raises_the_alarm_too(other_host, answer, says):
    other_host.answer = answer
    assert other_host.run() == 2
    [report], [alert] = other_host.reports, other_host.alerts
    assert says in report and says in alert and says in other_host.err
    assert "Not checked" in report and "nobody knows until" in report
    assert other_host.heartbeats == 0 and not (other_host.folder / "last-good.json").exists()


@pytest.mark.parametrize(
    "export",
    [
        {"format": "corvin-audit-export/5", "scope": "full"},
        {
            "format": "corvin-audit-export/5",
            "scope": "full",
            "events": "none",
            "records": [],
            "record_keys": {},
        },
        {"format": "<script>alert(1)</script><!channel>"},
    ],
)
def test_an_answer_that_is_not_a_trail_fails_and_stays_text(other_host, export):
    other_host.answer = (200, json.dumps(export).encode())
    assert other_host.run() == 1
    assert "<script>" not in other_host.reports[-1] and "<!channel>" not in other_host.alerts[-1]


def test_one_incidents_trail_does_not_count_as_the_full_one(app_client, other_host):
    incident_id = post_webhook(app_client)["id"]
    compliance = bearer(app_client, "compliance")
    other_host.answer = (
        200,
        app_client.get(f"/api/incidents/{incident_id}/audit", headers=compliance).content,
    )
    assert other_host.run() == 1
    assert "one incident&#x27;s trail instead of the full one" in other_host.reports[-1]


def test_a_memory_that_cannot_be_read_or_written_is_not_a_first_check(other_host, monkeypatch):
    (other_host.folder / "last-good.json").write_text("{")
    assert other_host.run() == 2 and "last-good.json, cannot be read" in other_host.err
    (other_host.folder / "last-good.json").unlink()

    def full(*args):
        raise OSError("No space left on device")

    monkeypatch.setattr(daily_verify, "remember", full)
    assert other_host.run() == 2 and "could not be saved" in other_host.err
    assert len(other_host.alerts) == 2 and other_host.heartbeats == 0


def test_an_alert_or_heartbeat_that_does_not_arrive_is_said(other_host, monkeypatch):
    closed = "http://127.0.0.1:9"
    assert other_host.run(VERIFIER_HEARTBEAT_URL=closed) == 0
    assert "the monitor was not told" in other_host.err
    other_host.answer = (500, b"")
    assert other_host.run(VERIFIER_ALERT_WEBHOOK_URL=closed) == 2
    assert "The alert was not delivered" in other_host.err


@pytest.mark.parametrize(
    ("env", "says"),
    [
        ({"VERIFIER_TOKEN": ""}, "VERIFIER_TOKEN is not set"),
        ({"VERIFIER_CORVIN_URL": "http://corvin.example"}, "VERIFIER_CORVIN_URL must use https"),
        ({"VERIFIER_ALERT_WEBHOOK_URL": "ftp://x"}, "VERIFIER_ALERT_WEBHOOK_URL must be an https URL"),
        ({"VERIFIER_DIR": "/no/such/folder"}, "is not a folder"),
    ],
)
def test_settings_are_checked_first(other_host, env, says):
    assert other_host.run(**env) == 2
    assert says in other_host.err and TOKEN not in other_host.err
