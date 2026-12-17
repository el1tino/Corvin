"""The Anthropic client wrapper, with the SDK stubbed out: every provider
outcome must map to either text or an LLMUnavailable the generator can
fall back from. No network."""

from types import SimpleNamespace

import anthropic
import httpx2 as httpx
import pytest

from app.config import Settings
from app.drafting import llm_client
from app.drafting.llm_client import (
    SERVER_SIDE_FALLBACK_BETA,
    AnthropicLLMClient,
    LlmEndpoint,
    LLMUnavailable,
    build_llm_client,
)


class FakeMessages:
    def __init__(self, outcome):
        self.outcome = outcome
        self.calls = []

    def create(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def _client(monkeypatch, outcome) -> tuple[AnthropicLLMClient, FakeMessages]:
    messages = FakeMessages(outcome)
    sdk = SimpleNamespace(beta=SimpleNamespace(messages=messages))
    endpoint = LlmEndpoint(provider="anthropic", host="api.anthropic.com", region=None)
    return AnthropicLLMClient(model="claude-opus-5-5", sdk=sdk, endpoint=endpoint), messages


def _response(stop_reason="end_turn", text="polished", model="claude-opus-5-5", extra_blocks=()):
    content = [*extra_blocks, SimpleNamespace(type="text", text=text)]
    return SimpleNamespace(stop_reason=stop_reason, model=model, content=content)


def _http_error(cls, status):
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    return cls("boom", response=httpx.Response(status, request=request), body=None)


def test_successful_completion_returns_text_and_sends_the_grounding_prompt(monkeypatch):
    client, messages = _client(monkeypatch, _response())
    completion = client.complete(system="rules", user="doc")
    assert completion.text == "polished" and completion.served_by == "claude-opus-5-5"
    call = messages.calls[0]
    assert call["model"] == "claude-opus-5-5" and call["system"] == "rules"
    assert call["messages"] == [{"role": "user", "content": "doc"}]
    assert call["max_tokens"] >= 8000
    # Effort is sent explicitly, never left to a model default that can shift.
    assert call["output_config"] == {"effort": "medium"}
    # A classifier false positive is retried server-side instead of failing.
    assert call["betas"] == [SERVER_SIDE_FALLBACK_BETA] and call["fallbacks"] == "default"
    # Thinking cannot be disabled on this model; sending it would be a 400.
    assert "thinking" not in call and "tool_choice" not in call


def test_only_text_blocks_are_returned(monkeypatch):
    # Responses can open with (empty) thinking blocks and, after a fallback,
    # carry a fallback block; neither is part of the draft.
    blocks = (SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="fallback"))
    client, _ = _client(monkeypatch, _response(extra_blocks=blocks))
    assert client.complete(system="s", user="u").text == "polished"


def test_fallback_model_is_reported_as_the_author(monkeypatch):
    client, _ = _client(monkeypatch, _response(model="claude-opus-5"))
    assert client.complete(system="s", user="u").served_by == "claude-opus-5"


@pytest.mark.parametrize(
    ("outcome", "reason"),
    [
        (_http_error(anthropic.RateLimitError, 429), "rate limit"),
        (_http_error(anthropic.InternalServerError, 500), "HTTP 500"),
        (anthropic.APIConnectionError(request=httpx.Request("POST", "https://x")), "reach"),
        (_response(stop_reason="refusal"), "declined"),
        (_response(stop_reason="max_tokens"), "truncated"),
    ],
)
def test_every_failure_mode_becomes_llm_unavailable(monkeypatch, outcome, reason):
    client, _ = _client(monkeypatch, outcome)
    with pytest.raises(LLMUnavailable, match=reason):
        client.complete(system="s", user="u")


def test_build_uses_configured_model_and_key(monkeypatch):
    monkeypatch.setattr(
        llm_client.anthropic,
        "Anthropic",
        lambda **kw: SimpleNamespace(kwargs=kw, base_url=httpx.URL("https://api.anthropic.com")),
    )
    # The Claude API is never EU-guaranteed, so both keys are needed to build it.
    settings = Settings(
        anthropic_api_key="sk-live",
        anthropic_model="claude-sonnet-5-5",
        anthropic_effort="low",
        allow_non_eu_llm=True,
    )
    client = build_llm_client(settings, admin_allows_non_eu=True)
    assert client.model == "claude-sonnet-5-5" and client.effort == "low"
    assert client.sdk.kwargs["api_key"] == "sk-live"
