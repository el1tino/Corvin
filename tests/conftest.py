"""Shared fixtures.

Tests run on SQLite by default so `pytest` needs nothing installed. Set
CORVIN_TEST_DATABASE_URL to a Postgres URL (CI does) to run the identical
suite against the production database engine; the schema is created and
dropped around every test.
"""

import hashlib
import os
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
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
WEBHOOK_TOKEN = "test-webhook-token"
USERS = {
    "analyst": ("analyst@example.com", "Alice Analyst", Role.ANALYST),
    "compliance": ("compliance@example.com", "Cara Compliance", Role.COMPLIANCE),
    "admin": ("admin@example.com", "Ada Admin", Role.ADMIN),
}

DB_OVERRIDE = os.environ.get("CORVIN_TEST_DATABASE_URL")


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
    """A bare SQLAlchemy session on a fresh schema, for service-level tests."""
    engine = create_engine(DB_OVERRIDE or "sqlite:///:memory:", future=True)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, future=True)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


@pytest.fixture()
def app_env(tmp_path, monkeypatch):
    """Point the app at a scratch database with known secrets and no LLM key."""
    monkeypatch.setenv("DATABASE_URL", DB_OVERRIDE or f"sqlite:///{tmp_path / 'app.db'}")
    monkeypatch.setenv("JWT_SECRET_KEY", "test-only-jwt-secret-long-enough-for-both-hs256-and-hs512-keys!!")
    monkeypatch.setenv("WEBHOOK_TOKEN", WEBHOOK_TOKEN)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    reset_runtime_caches()

    from app.database import get_engine

    Base.metadata.drop_all(get_engine())
    yield
    engine = get_engine()
    Base.metadata.drop_all(engine)
    engine.dispose()
    reset_runtime_caches()


@pytest.fixture()
def app_client(app_env):
    """The FastAPI app on a fresh schema with one user per role seeded."""
    from app.api import webhook_auth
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
    webhook_auth._request_log.clear()
    login_throttle.clear()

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


def post_webhook(client: TestClient, payload: dict | None = None) -> dict:
    resp = client.post(
        "/webhook/incidents", json=payload or DEMO_WEBHOOK_PAYLOAD, headers={"X-Webhook-Token": WEBHOOK_TOKEN}
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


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
