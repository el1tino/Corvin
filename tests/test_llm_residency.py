"""Item 12: incident data counts as staying in the EU only when the endpoint
the SDK client really connects to guarantees EU processing. Declaring
LLM_PROVIDER_REGION=eu is not enough on its own. Every external call is
logged with provider, model and a content hash, never the content."""

import hashlib
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import anthropic
import httpx2 as httpx
import pytest
from conftest import bearer, classify_and_confirm, post_webhook

from app.config import Settings
from app.drafting import llm_client
from app.drafting.llm_client import (
    AnthropicLLMClient,
    LlmEndpoint,
    LLMUnavailable,
    NonEuLlmBlocked,
    build_llm_client,
    residency_status,
)

ANTHROPIC = LlmEndpoint(provider="anthropic", host="api.anthropic.com", region=None)
VERTEX_EU = LlmEndpoint(provider="vertex", host="aiplatform.eu.rep.googleapis.com", region="eu")


def _vertex(region: str, **kw) -> Settings:
    return Settings(llm_provider="vertex", vertex_project_id="corvin-test", vertex_region=region, **kw)


def _expected_request_hash(system: str, user: str) -> str:
    # Recomputed independently: what was sent, as canonical JSON.
    body = {"messages": [{"content": user, "role": "user"}], "system": system}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


class FakeMessages:
    def __init__(self, outcome):
        self.outcome = outcome
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        outcome = self.outcome(kwargs) if callable(self.outcome) else self.outcome
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _sdk(outcome, host="api.anthropic.com"):
    messages = FakeMessages(outcome)
    sdk = SimpleNamespace(
        beta=SimpleNamespace(messages=messages), messages=messages, base_url=httpx.URL(f"https://{host}/v1")
    )
    return sdk, messages


def _response(text="polished", model="claude-opus-5-5", stop_reason="end_turn"):
    return SimpleNamespace(
        stop_reason=stop_reason, model=model, content=[SimpleNamespace(type="text", text=text)]
    )


# The check itself


def test_declared_eu_region_does_not_skip_the_keys_for_the_anthropic_api():
    settings = Settings(anthropic_api_key="sk-test", llm_provider_region="eu", allow_non_eu_llm=False)
    status = residency_status(settings, admin_allows_non_eu=False)
    assert not status.provider_is_eu and not status.allowed
    assert status.endpoint == ANTHROPIC
    assert "LLM_PROVIDER_REGION=eu" in status.detail and "api.anthropic.com" in status.detail
    assert len(status.missing) == 2
    with pytest.raises(NonEuLlmBlocked):
        build_llm_client(settings, admin_allows_non_eu=False)


def test_both_keys_still_open_the_anthropic_api():
    settings = Settings(anthropic_api_key="sk-test", llm_provider_region="eu", allow_non_eu_llm=True)
    client = build_llm_client(settings, admin_allows_non_eu=True)
    assert client is not None and client.endpoint == ANTHROPIC and not client.endpoint.eu_guaranteed


def test_vertex_eu_multi_region_counts_as_eu_without_any_key():
    status = residency_status(_vertex("eu"), admin_allows_non_eu=False)
    assert status.provider_is_eu and status.allowed and status.missing == []
    assert status.endpoint == VERTEX_EU
    assert "aiplatform.eu.rep.googleapis.com" in status.detail
    client = build_llm_client(_vertex("eu"), admin_allows_non_eu=False)
    assert client is not None and client.endpoint == VERTEX_EU


@pytest.mark.parametrize("region", ["global", "us", "us-east5"])
def test_other_vertex_endpoints_need_both_keys(region):
    status = residency_status(_vertex(region), admin_allows_non_eu=False)
    assert not status.provider_is_eu and not status.allowed and len(status.missing) == 2
    with pytest.raises(NonEuLlmBlocked):
        build_llm_client(_vertex(region), admin_allows_non_eu=False)


def test_a_base_url_override_is_judged_by_where_it_points(monkeypatch):
    # The SDK honours this variable, so the EU region setting alone says
    # nothing about where requests really go.
    monkeypatch.setenv("ANTHROPIC_VERTEX_BASE_URL", "https://llm-proxy.example.eu/v1")
    status = residency_status(_vertex("eu"), admin_allows_non_eu=False)
    assert status.endpoint.host == "llm-proxy.example.eu"
    assert not status.provider_is_eu and not status.allowed


def test_vertex_without_project_or_region_means_no_client_not_an_error():
    settings = Settings(llm_provider="vertex", vertex_region="eu")
    assert build_llm_client(settings, admin_allows_non_eu=True) is None
    status = residency_status(Settings(llm_provider="vertex"), admin_allows_non_eu=False)
    assert not status.allowed and status.endpoint.host == ""


# Logging every external call


def test_each_call_is_logged_with_provider_model_and_content_hash_but_not_content(caplog):
    sdk, _ = _sdk(_response(text="Polished note about Example Bank"))
    client = AnthropicLLMClient(model="claude-opus-5-5", sdk=sdk, endpoint=ANTHROPIC)
    with caplog.at_level(logging.INFO, logger="corvin.drafting.llm"):
        completion = client.complete(system="RULES", user="Outage at Example Bank, 4,000 clients")

    request_hash = _expected_request_hash("RULES", "Outage at Example Bank, 4,000 clients")
    assert completion.call == {
        "provider": "anthropic",
        "endpoint": "api.anthropic.com",
        "region": None,
        "eu_guaranteed": False,
        "model": "claude-opus-5-5",
        "served_by": "claude-opus-5-5",
        "request_sha256": request_hash,
        "response_sha256": hashlib.sha256(b"Polished note about Example Bank").hexdigest(),
        "outcome": "completed",
    }
    records = [r for r in caplog.records if r.name == "corvin.drafting.llm"]
    assert len(records) == 1
    line = records[0].getMessage()
    for part in ("provider=anthropic", "endpoint=api.anthropic.com", "model=claude-opus-5-5", request_hash):
        assert part in line
    assert "Example Bank" not in caplog.text and "RULES" not in caplog.text


def test_a_failed_call_is_logged_and_carried_on_the_error(caplog):
    sdk, _ = _sdk(anthropic.APIConnectionError(request=httpx.Request("POST", "https://x")))
    client = AnthropicLLMClient(model="claude-opus-5-5", sdk=sdk, endpoint=ANTHROPIC)
    with caplog.at_level(logging.INFO, logger="corvin.drafting.llm"), pytest.raises(LLMUnavailable) as exc:
        client.complete(system="RULES", user="Outage at Example Bank")
    call = exc.value.call
    assert call["outcome"] == "failed: could not reach provider"
    assert call["served_by"] is None and call["response_sha256"] is None
    assert call["request_sha256"] == _expected_request_hash("RULES", "Outage at Example Bank")
    assert "outcome=failed" in caplog.text and "Example Bank" not in caplog.text


# Run the way the Docker image runs it: uvicorn sets up only its own loggers.
_SERVER_LOGGING = """
import asyncio, logging
import uvicorn
from app.main import app, lifespan

uvicorn.Config("app.main:app")  # applies uvicorn's logging config, as `uvicorn app.main:app` does

async def main():
    async with lifespan(app):
        logging.getLogger("corvin.drafting.llm").info("External LLM call: provider=anthropic outcome=completed")

asyncio.run(main())
"""


def test_the_call_line_reaches_the_server_output_under_plain_uvicorn():
    # caplog catches the record whatever the handlers are, so the tests above
    # passed while a running server printed nothing at INFO.
    root = Path(__file__).resolve().parent.parent
    env = {k: v for k, v in os.environ.items() if not k.startswith("ANTHROPIC")}
    done = subprocess.run(
        [sys.executable, "-c", _SERVER_LOGGING], cwd=root, env=env, capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert "INFO:     corvin.drafting.llm: External LLM call: provider=anthropic" in done.stderr


def test_logging_a_deployment_sets_up_itself_is_left_alone():
    from app.main import _configure_logging

    corvin, root_logger = logging.getLogger("corvin"), logging.getLogger()
    own = logging.NullHandler()
    root_logger.addHandler(own)
    try:
        before = (list(corvin.handlers), corvin.level)
        _configure_logging()
        assert (list(corvin.handlers), corvin.level) == before
    finally:
        root_logger.removeHandler(own)


def test_vertex_requests_leave_out_what_vertex_does_not_support():
    sdk, messages = _sdk(_response(), host=VERTEX_EU.host)
    client = AnthropicLLMClient(model="claude-opus-5-5", sdk=sdk, endpoint=VERTEX_EU)
    completion = client.complete(system="s", user="u")
    call = messages.calls[0]
    # Server-side fallbacks are a Claude API feature; Vertex rejects them.
    assert "betas" not in call and "fallbacks" not in call
    assert call["output_config"] == {"effort": "medium"} and call["model"] == "claude-opus-5-5"
    assert completion.call["provider"] == "vertex" and completion.call["eu_guaranteed"] is True


def test_a_vertex_eu_call_really_goes_to_the_eu_host():
    # The real SDK client, with the network replaced: the URL it sends to is
    # the one the EU check approved.
    seen = {}

    def handler(request):
        seen["url"], seen["body"] = request.url, json.loads(request.content)
        body = {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-opus-5-5",
            "content": [{"type": "text", "text": "polished"}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
        return httpx.Response(200, json=body)

    sdk = anthropic.AnthropicVertex(
        region="eu",
        project_id="corvin-test",
        access_token="test-token",
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    client = AnthropicLLMClient(model="claude-opus-5-5", sdk=sdk, endpoint=VERTEX_EU)
    assert client.complete(system="s", user="u").text == "polished"
    assert seen["url"].host == "aiplatform.eu.rep.googleapis.com"
    assert "/locations/eu/" in seen["url"].path
    assert "fallbacks" not in seen["body"] and seen["body"]["output_config"] == {"effort": "medium"}


# End to end: the audit trail and the settings


def test_the_draft_audit_event_records_the_external_call(app_client, monkeypatch):
    from app.audit.service import list_all_events
    from app.config import get_settings
    from app.database import get_session_factory
    from app.drafting.generator import POLISH_SYSTEM_PROMPT

    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("ALLOW_NON_EU_LLM", "true")
    get_settings.cache_clear()
    # The fake provider echoes the template back, which passes the polish check.
    sdk, messages = _sdk(lambda kw: _response(text=kw["messages"][0]["content"]))
    monkeypatch.setattr(llm_client.anthropic, "Anthropic", lambda **kw: sdk)

    admin = bearer(app_client, "admin")
    stored = app_client.get("/api/config", headers=admin).json()
    editable = {k: v for k, v in stored.items() if k not in ("hosting_region", "llm_residency")}
    app_client.put("/api/config", json={**editable, "allow_non_eu_llm": True}, headers=admin)

    compliance = bearer(app_client, "compliance")
    incident = post_webhook(app_client)
    classify_and_confirm(app_client, incident["id"], compliance)
    resp = app_client.post(
        f"/api/incidents/{incident['id']}/drafts",
        json={"framework": "dora", "stage": "dora_initial"},
        headers=compliance,
    )
    assert resp.status_code == 201 and len(messages.calls) == 1
    sent = messages.calls[0]["messages"][0]["content"]

    db = get_session_factory()()
    try:
        event = next(e for e in list_all_events(db) if e.event_type == "draft.generated")
        call = event.payload["llm_call"]  # decrypted through the session (brief item H5)
    finally:
        db.close()
    assert call["provider"] == "anthropic" and call["endpoint"] == "api.anthropic.com"
    assert call["model"] == "claude-opus-5-5" and call["outcome"] == "completed"
    assert call["eu_guaranteed"] is False
    assert call["request_sha256"] == _expected_request_hash(POLISH_SYSTEM_PROMPT, sent)
    assert sent not in json.dumps(event.payload)


def test_settings_and_api_show_the_endpoint_and_why(app_client, monkeypatch):
    import re

    from app.config import get_settings

    monkeypatch.setenv("LLM_PROVIDER_REGION", "eu")
    get_settings.cache_clear()
    admin = bearer(app_client, "admin")
    residency = app_client.get("/api/config", headers=admin).json()["llm_residency"]
    assert residency["provider"] == "anthropic" and residency["endpoint"] == "api.anthropic.com"
    assert residency["eu_guaranteed"] is False and residency["allowed"] is False
    assert "LLM_PROVIDER_REGION=eu" in residency["reason"]

    app_client.post(
        "/login",
        data={"username": "admin@example.com", "password": "password123"},
        follow_redirects=False,
    )
    html = app_client.get("/settings").text
    assert "api.anthropic.com" in html
    result = re.search(r'id="residency-result">(.*?)</dd>', html, re.S).group(1)
    assert "blocked" in result and "does not guarantee EU processing" in result

    monkeypatch.setenv("LLM_PROVIDER", "vertex")
    monkeypatch.setenv("VERTEX_PROJECT_ID", "corvin-test")
    monkeypatch.setenv("VERTEX_REGION", "eu")
    get_settings.cache_clear()
    residency = app_client.get("/api/config", headers=admin).json()["llm_residency"]
    assert residency["endpoint"] == "aiplatform.eu.rep.googleapis.com"
    assert residency["eu_guaranteed"] is True and residency["allowed"] is True
