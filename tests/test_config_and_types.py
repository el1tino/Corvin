"""Small guards that are easy to break silently: the production secret
check, UTC normalisation at the DB boundary, and clock helpers' defaults."""

import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import WEBHOOK_SOURCES
from dotenv import dotenv_values
from fastapi.testclient import TestClient

from app.clocks.utils import is_overdue, remaining
from app.config import Settings
from app.models.types import UTCDateTime

STRONG_JWT = "x" * 48


def test_built_in_defaults_are_weak():
    weak = Settings().weak_secrets()
    assert [w.split()[0] for w in weak] == ["JWT_SECRET_KEY", "WEBHOOK_SOURCES"]
    assert "phishing-scanner" in weak[1]
    assert Settings(jwt_secret_key=STRONG_JWT, webhook_sources=WEBHOOK_SOURCES).weak_secrets() == []
    assert Settings(app_env="Production").is_production


def test_every_secret_published_in_env_example_is_rejected():
    # Read the real file, so editing a placeholder there without updating
    # the guard fails here rather than silently letting it into production.
    env_example = (Path(__file__).resolve().parent.parent / ".env.example").read_text()
    published = dotenv_values(stream=io.StringIO(env_example))
    settings = Settings(
        jwt_secret_key=published["JWT_SECRET_KEY"], webhook_sources=json.loads(published["WEBHOOK_SOURCES"])
    )
    assert [w.split()[0] for w in settings.weak_secrets()] == ["JWT_SECRET_KEY", "WEBHOOK_SOURCES"]


@pytest.mark.parametrize(
    ("sources", "message"),
    [
        ({"siem": {"secrets": ["not-a-whsec-secret"]}}, "starts with whsec_"),
        ({"siem": {"secrets": ["whsec_***"]}}, "base64"),
        ({"siem": {"secrets": ["whsec_c2hvcnQ="]}}, "24 to 64"),
        ({"siem": {"secrets": []}}, "at least 1"),
        ({"siem": {"secrets": [WEBHOOK_SOURCES["siem"]["secrets"][0]] * 3}}, "at most 2"),
        ({"Bad Name": WEBHOOK_SOURCES["siem"]}, "lower-case"),
        ({"siem": {**WEBHOOK_SOURCES["siem"], "token": "x"}}, "Extra inputs"),
    ],
)
def test_a_misconfigured_webhook_source_fails_at_startup(sources, message):
    from pydantic import ValidationError

    with pytest.raises(ValidationError, match=message):
        Settings(webhook_sources=sources)


def test_misspelled_effort_fails_at_startup_not_on_every_draft():
    from pydantic import ValidationError

    assert Settings(anthropic_effort="high").anthropic_effort == "high"
    with pytest.raises(ValidationError, match="anthropic_effort"):
        Settings(anthropic_effort="hgih")


def test_settings_that_did_nothing_or_misled_are_gone(app_client, monkeypatch):
    """HOSTING_REGION was never read (the page always said EU), the declared
    LLM_PROVIDER_REGION was shown but never trusted, and JWT_ALGORITHM had one
    safe value. An old .env that still sets them loads."""
    from conftest import bearer

    from app.config import get_settings

    for name in ("HOSTING_REGION", "LLM_PROVIDER_REGION", "JWT_ALGORITHM"):
        monkeypatch.setenv(name, "none")
    get_settings.cache_clear()
    assert not {"hosting_region", "llm_provider_region", "jwt_algorithm"} & set(Settings.model_fields)

    admin = bearer(app_client, "admin")  # signed with HS256 whatever JWT_ALGORITHM says
    config = app_client.get("/api/config", headers=admin).json()
    assert "hosting_region" not in config and "provider_region" not in config["llm_residency"]
    app_client.post("/login", data={"username": "admin@example.com", "password": "password123"})
    page = app_client.get("/settings").text
    assert "LLM endpoint" in page and "Hosting region" not in page and "LLM_PROVIDER_REGION" not in page


def test_short_jwt_secret_is_rejected():
    weak = Settings(jwt_secret_key="a" * 31, webhook_sources=WEBHOOK_SOURCES).weak_secrets()
    assert weak == ["JWT_SECRET_KEY (shorter than 32 bytes)"]
    assert Settings(jwt_secret_key="a" * 32, webhook_sources=WEBHOOK_SOURCES).weak_secrets() == []


def test_app_refuses_to_start_in_production_with_placeholder_secrets(app_env, monkeypatch):
    from conftest import reset_runtime_caches

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("JWT_SECRET_KEY")
    reset_runtime_caches()
    from app.main import app

    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"), TestClient(app):
        pass


def test_production_refuses_the_demo_webhook_source(app_env, monkeypatch):
    from conftest import reset_runtime_caches

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("WEBHOOK_SOURCES")  # the built-in demo source and its published secret
    reset_runtime_caches()
    from app.main import app

    with pytest.raises(RuntimeError, match=r"WEBHOOK_SOURCES \(phishing-scanner"), TestClient(app):
        pass


def test_demo_seed_refuses_to_run_in_production(app_env, monkeypatch):
    from conftest import reset_runtime_caches
    from sqlalchemy import inspect

    from app.database import get_engine
    from scripts import demo_seed

    monkeypatch.setenv("APP_ENV", "production")
    reset_runtime_caches()
    with pytest.raises(demo_seed.DemoSeedRefused, match="production"):
        demo_seed.main()
    # Refused before touching the database: not even the tables were created.
    assert "users" not in inspect(get_engine()).get_table_names()


def test_demo_seed_runs_outside_production(app_env):
    from app.database import get_session_factory
    from app.models import CustomerConfig, User
    from app.models.customer_config import SINGLETON_ID
    from scripts import demo_seed

    demo_seed.main()
    db = get_session_factory()()
    try:
        emails = {u.email for u in db.query(User).all()}
        config = db.get(CustomerConfig, SINGLETON_ID)
    finally:
        db.close()
    assert {email for email, _, _ in demo_seed.DEMO_USERS} <= emails
    # The owner's demo: a Finnish bank, with applicability already set up.
    assert (config.member_state, config.default_timezone) == ("FI", "Europe/Helsinki")
    assert config.entity_type == "credit_institution" and config.regimes == ["dora", "gdpr"]
    assert "Finanssivalvonta" in config.dora_authority_name
    assert config.dora_authority_contact.endswith(".example")  # never a real mailbox


def test_utc_datetime_rejects_naive_writes_and_normalises_reads():
    column = UTCDateTime()
    with pytest.raises(ValueError, match="Naive datetime"):
        column.process_bind_param(datetime(2026, 1, 1), dialect=None)
    assert column.process_bind_param(None, dialect=None) is None
    read_back = column.process_result_value(datetime(2026, 1, 1, 12, 0), dialect=None)
    assert read_back.tzinfo is UTC
    assert column.process_result_value(None, dialect=None) is None


def test_clock_helpers_default_to_now():
    past = datetime.now(UTC) - timedelta(hours=1)
    future = datetime.now(UTC) + timedelta(hours=1)
    assert is_overdue(past) and not is_overdue(future)
    assert remaining(future) > timedelta(minutes=59)
