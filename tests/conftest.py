"""Shared fixtures.

Tests run on SQLite by default so `pytest` needs nothing installed. Set
CORVIN_TEST_DATABASE_URL to a Postgres URL (CI does) to run the identical
suite against the production database engine; the schema is created and
dropped around every test. There the app runs as its own role, with only the
privileges scripts/migrate.py gives it (brief item M4), so a query the app is
not allowed to make fails the suite. Tests that tamper use tamper() or
owner_engine().
"""

import base64
import hashlib
import hmac
import json
import os
import re
import time
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.database import Base
from app.db_roles import create_role_if_missing, grant_app_privileges
from app.models import (  # noqa: F401  (import registers every model on Base's metadata)
    AuditEvent,
    ClassificationRun,
    CustomerConfig,
    Draft,
    Incident,
    Role,
    User,
)

PASSWORD = "password123"


def _secret(seed: str) -> str:
    """A Standard Webhooks secret: whsec_ and 32 random-looking bytes, base64."""
    return "whsec_" + base64.b64encode(hashlib.sha256(seed.encode()).digest()).decode()


# Brief item H2: every sending system has its own signing secret (two while
# one is being rotated), and the source is whichever secret verified.
WEBHOOK_SECRET = _secret("phishing-scanner")
ROTATED_SECRET = _secret("phishing-scanner, rotated")
OTHER_SOURCE_SECRET = _secret("siem")
WAZUH_SECRET = _secret("wazuh")
SOURCE_SECRETS = {"phishing-scanner": WEBHOOK_SECRET, "siem": OTHER_SOURCE_SECRET, "wazuh": WAZUH_SECRET}
WEBHOOK_SOURCES = {
    "phishing-scanner": {"secrets": [WEBHOOK_SECRET, ROTATED_SECRET]},
    "siem": {"secrets": [OTHER_SOURCE_SECRET]},
    "wazuh": {"secrets": [WAZUH_SECRET]},
}
USERS = {
    "analyst": ("analyst@example.com", "Alice Analyst", Role.ANALYST),
    "compliance": ("compliance@example.com", "Cara Compliance", Role.COMPLIANCE),
    "admin": ("admin@example.com", "Ada Admin", Role.ADMIN),
}

DB_OVERRIDE = os.environ.get("CORVIN_TEST_DATABASE_URL")
ON_POSTGRES = bool(DB_OVERRIDE) and make_url(DB_OVERRIDE).get_backend_name() == "postgresql"
APP_ROLE = "corvin_test_app"


def owner_engine() -> Engine:
    """The tables' owner: for tests that tamper with the database behind the
    app's back. The app's own engine on SQLite, which has no roles."""
    from app.database import get_engine

    return create_engine(DB_OVERRIDE, poolclass=NullPool, future=True) if ON_POSTGRES else get_engine()


def tamper(db: Session, *statements) -> None:
    """Change the database `db` uses behind the app's back, as the tables'
    owner: the app's own role may not (brief item M4)."""
    db.commit()
    with Session(db.info.get("owner") or owner_engine(), future=True) as owner:
        for statement in statements:
            owner.execute(statement)
        owner.commit()
    db.expire_all()


def app_role_url() -> str:
    """Set the app's role up on the current schema, as scripts/migrate.py
    does; returns the URL it signs in with."""
    engine = create_engine(DB_OVERRIDE)
    with engine.begin() as conn:
        create_role_if_missing(conn, APP_ROLE, APP_ROLE)
        grant_app_privileges(conn, APP_ROLE)
    engine.dispose()
    url = make_url(DB_OVERRIDE).set(username=APP_ROLE, password=APP_ROLE)
    return url.render_as_string(hide_password=False)


def reset_runtime_caches() -> None:
    from app.config import get_settings
    from app.database import get_engine, get_session_factory

    # Close the cached engine's pooled connections before forgetting it;
    # otherwise they are only closed when garbage-collected, which surfaces
    # as an "unclosed database" ResourceWarning in some later test.
    if get_engine.cache_info().currsize:
        get_engine().dispose()
    get_settings.cache_clear()
    get_engine.cache_clear()
    get_session_factory.cache_clear()


@pytest.fixture(autouse=True)
def _no_llm_endpoint_overrides(monkeypatch):
    """The EU data check reads the endpoint the SDK client really uses, and
    the SDKs read these from the environment. A developer's or CI runner's
    own values must not decide what a test sees."""
    for name in (
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_VERTEX_BASE_URL",
        "CLOUD_ML_REGION",
        "LLM_PROVIDER",
        "LLM_PROVIDER_REGION",
        "VERTEX_PROJECT_ID",
        "VERTEX_REGION",
        "ALLOW_NON_EU_LLM",
    ):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def db_session():
    """A bare SQLAlchemy session on a fresh schema, for service-level tests.
    Its info["owner"] is the owner's engine, which tamper() uses."""
    owner = create_engine(DB_OVERRIDE or "sqlite:///:memory:", future=True)
    Base.metadata.drop_all(owner)
    Base.metadata.create_all(owner)
    engine = create_engine(app_role_url(), future=True) if ON_POSTGRES else owner
    session = sessionmaker(bind=engine, future=True)(info={"owner": owner})
    try:
        yield session
    finally:
        session.close()
        engine.dispose()
        Base.metadata.drop_all(owner)
        owner.dispose()


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    """Point the app at a scratch database with known secrets and no LLM key."""
    monkeypatch.setenv("DATABASE_URL", DB_OVERRIDE or f"sqlite:///{tmp_path / 'app.db'}")
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-jwt-secret-long-enough-for-both-hs256-and-hs512-keys!!")
    monkeypatch.setenv("WEBHOOK_SOURCES", json.dumps(WEBHOOK_SOURCES))
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    reset_runtime_caches()

    from app.database import get_engine

    Base.metadata.drop_all(get_engine())
    yield
    get_engine().dispose()
    engine = owner_engine()
    Base.metadata.drop_all(engine)
    engine.dispose()
    reset_runtime_caches()


@pytest.fixture()
def app_client(app_env, monkeypatch):
    """The FastAPI app on a fresh schema with one user per role seeded."""
    from app.auth.security import hash_password
    from app.auth.throttle import login_throttle
    from app.database import get_engine, get_session_factory
    from app.main import app

    Base.metadata.create_all(get_engine())
    session = get_session_factory()()
    for email, name, role in USERS.values():
        session.add(User(email=email, full_name=name, role=role, hashed_password=hash_password(PASSWORD)))
    session.commit()
    session.close()
    login_throttle.clear()
    if ON_POSTGRES:
        monkeypatch.setenv("DATABASE_URL", app_role_url())
        reset_runtime_caches()

    with TestClient(app) as client:
        yield client


def bearer(client: TestClient, role: str) -> dict[str, str]:
    email = USERS[role][0]
    resp = client.post("/auth/token", data={"username": email, "password": PASSWORD})
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


# The DORA facts that ruleset v2 (Delegated Regulation 2024/1772, Articles 6
# and 9) asks for beyond v1, every one answered "not met". Tests that want a
# definite DORA answer spread this and then set the thresholds they mean.
DORA_V2_NOT_MET = {
    "malicious_unauthorised_access": False,
    "affected_clients_count": 0,
    "affected_transactions_count_pct": 0,
    "affected_transactions_value_pct": 0,
    "relevant_clients_or_counterparts_affected": False,
    "reputational_impact": False,
    "incident_duration_hours": 1,
    "downtime_affects_critical_functions": False,
    "data_loss_adverse_impact": False,
}

DEMO_WEBHOOK_PAYLOAD = {
    "schema_version": 1,
    "title": "Phishing-borne exfiltration of customer records",
    "description": "A mailbox was compromised via a phishing link; a CRM export was exfiltrated.",
    "source_system": "phishing-scanner",
    "source_reference": "PS-0001",
    "detected_at": "2026-03-10T08:00:00Z",
    "awareness_at": "2026-03-10T08:15:00Z",
    "facts": {
        "critical_services_affected": True,
        "malicious_unauthorised_access": True,
        "affected_clients_pct": 12,
        "affected_clients_count": 8600,
        "affected_financial_counterparts_pct": 0,
        "affected_transactions_count_pct": 0,
        "affected_transactions_value_pct": 0,
        "relevant_clients_or_counterparts_affected": False,
        "reputational_impact": False,
        "incident_duration_hours": 6,
        "downtime_minutes": 45,
        "downtime_affects_critical_functions": False,
        "member_states_affected_count": 1,
        "data_loss_confidentiality": True,
        "data_loss_adverse_impact": True,
        "economic_impact_amount_eur": 150000,
        "personal_data_involved": True,
        "breach_likely_risk_to_individuals": True,
        "breach_likely_high_risk_to_individuals": True,
        "data_subjects_affected_count": 4300,
        "severe_operational_disruption": False,
        "significant_financial_loss": False,
        "affects_other_persons_considerable_damage": False,
    },
}


def readable(events: list[dict]) -> list[dict]:
    """Audit events from GET .../audit or an export, with their summary and
    payload: a format 4 event keeps them in `content` (brief item H5)."""
    return [{**event, **(event.get("content") or {})} for event in events]


def sign(body: bytes, secret: str, msg_id: str | None = None, ts: int | None = None) -> dict[str, str]:
    """Standard Webhooks headers for `body`: HMAC-SHA256 over id.timestamp.body
    with the base64-decoded secret, as a sending system computes them."""
    msg_id = msg_id or f"msg_{uuid.uuid4().hex}"
    timestamp = str(int(time.time()) if ts is None else ts)
    key = base64.b64decode(secret.removeprefix("whsec_"))
    digest = hmac.new(key, f"{msg_id}.{timestamp}.".encode() + body, hashlib.sha256).digest()
    return {
        "webhook-id": msg_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": "v1," + base64.b64encode(digest).decode(),
    }


def send_webhook(client: TestClient, payload: dict | None = None, *, secret: str | None = None, **signing):
    """POST an alert signed with its source's secret; returns the response."""
    payload = {"schema_version": 1, **(payload or DEMO_WEBHOOK_PAYLOAD)}
    body = json.dumps(payload).encode()
    secret = secret or SOURCE_SECRETS[payload.get("source_system") or "phishing-scanner"]
    headers = {"Content-Type": "application/json", **sign(body, secret, **signing)}
    return client.post("/webhook/incidents", content=body, headers=headers)


def post_webhook(client: TestClient, payload: dict | None = None, *, confirm_awareness: bool = True) -> dict:
    """A new incident from a signed alert. Awareness starts at receipt (brief
    item H2); unless told not to, an analyst then confirms the time the
    sender claimed, as a person would, so tests keep their fixed clocks."""
    resp = send_webhook(client, payload)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    claimed = body.get("claimed_awareness_at")
    if not confirm_awareness or not claimed:
        return body
    from sqlalchemy import select

    from app.api.serializers import serialize_incident
    from app.database import get_session_factory
    from app.services import incident_service

    with get_session_factory()() as db:
        incident = db.get(Incident, body["id"])
        analyst = db.execute(select(User).where(User.email == USERS["analyst"][0])).scalar_one()
        incident_service.confirm_awareness(
            db, incident, awareness_at=incident.claimed_awareness_at, actor=analyst
        )
        return {**serialize_incident(incident), "repeat_delivery": False}


# Given on every confirmation in tests: a decision that settles a regime as
# not reportable while one of its criteria is met needs one (brief item C6).
CONFIRM_REASON = "Assessed by the test suite: below the thresholds."


def classify_and_confirm(
    client: TestClient, incident_id: str, headers: dict, reason: str | None = CONFIRM_REASON
) -> dict:
    run = client.post(f"/api/incidents/{incident_id}/classify", headers=headers).json()[
        "latest_classification"
    ]
    resp = client.post(
        f"/api/incidents/{incident_id}/classify/confirm",
        json={"classification_run_id": run["id"], "reason": reason},
        headers=headers,
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def approve_checks(client: TestClient, incident_id: str, role: str = "admin") -> dict:
    """Have a second person (`role`) agree with every decision on the
    incident that waits for one; returns the incident."""
    headers = bearer(client, role)
    body = client.get(f"/api/incidents/{incident_id}", headers=headers).json()
    for check in body["approvals"]:
        if check["status"] == "pending":
            resp = client.post(f"/api/approvals/{check['id']}/approve", json={}, headers=headers)
            assert resp.status_code == 200, resp.text
    return client.get(f"/api/incidents/{incident_id}", headers=headers).json()


# Recording a submission needs an approved draft with no placeholders and
# the hash of the file that was sent (brief item H1). Tests that are not
# about that use these helpers to get there.
SENT_FILE_SHA256 = hashlib.sha256(b"the file the test suite sent").hexdigest()
_PLACEHOLDER = re.compile(r"\[PLACEHOLDER: [^\]]+\]")


def filled(content: str) -> str:
    return _PLACEHOLDER.sub("filled in by the test suite", content)


def ready_to_send(client: TestClient, incident_id: str, draft_id: str, headers: dict) -> dict:
    """Fill the draft's placeholders and approve it; returns the draft."""
    base = f"/api/incidents/{incident_id}/drafts/{draft_id}"
    drafts = client.get(f"/api/incidents/{incident_id}", headers=headers).json()["drafts"]
    draft = next(d for d in drafts if d["id"] == draft_id)
    if draft["placeholders"]:
        resp = client.patch(base, json={"content": filled(draft["content"])}, headers=headers)
        assert resp.status_code == 200, resp.text
    resp = client.post(f"{base}/approve", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def send_draft(client: TestClient, incident_id: str, draft_id: str, headers: dict, **body):
    """Approve the draft and record it as sent; returns the response."""
    ready_to_send(client, incident_id, draft_id, headers)
    body.setdefault("sent_file_sha256", SENT_FILE_SHA256)
    return client.post(
        f"/api/incidents/{incident_id}/drafts/{draft_id}/submitted", json=body, headers=headers
    )


def record_sent(db, draft, actor, **kwargs):
    """Service level: fill the placeholders, approve and record as sent."""
    from app.models import DraftStatus
    from app.services import draft_service

    if draft.placeholders:
        draft_service.edit_draft(db, draft, content=filled(draft.content), actor=actor)
    if draft.status is not DraftStatus.APPROVED:
        draft_service.approve_draft(db, draft, actor=actor)
    kwargs.setdefault("sent_file_sha256", SENT_FILE_SHA256)
    return draft_service.mark_draft_submitted(db, draft, actor=actor, **kwargs)
