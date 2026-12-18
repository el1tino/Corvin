"""The LLM is an optional prose-polishing layer. Every way it can fail must
degrade to the deterministic draft *with the reason recorded*, never to a
500 and never to a draft with a silently altered placeholder set."""

from dataclasses import dataclass

import pytest

from app.config import Settings
from app.drafting.generator import DETERMINISTIC_MODEL_LABEL, generate_draft
from app.drafting.llm_client import (
    Completion,
    LLMUnavailable,
    NonEuLlmBlocked,
    build_llm_client,
    residency_status,
)

CONTEXT = {
    "incident": {"id": "i-1", "title": "Test", "description": "Something happened"},
    "facts": {"affected_clients_pct": 12},
    "customer": {
        "entity_name": "Acme",
        "member_state": "NL",
        "dora_authority_name": "DNB",
        "dora_authority_contact": "",
        "nis2_csirt_or_authority_name": "",
        "nis2_csirt_or_authority_contact": "",
        "gdpr_supervisory_authority_name": "",
        "gdpr_supervisory_authority_contact": "",
    },
    "timestamps": {
        "detected_at": None,
        "awareness_at": "2026-01-01T00:00:00+00:00",
        "classification_confirmed_at": None,
        "classified_as_major_at": None,
    },
    "classification": {"explanations": ["[MET] something"]},
    "deadline_due_at": None,
    "deadline_basis": None,
    "data_subject_notification_required": False,
    "confirmed_by": "Cara (compliance)",
}


@dataclass
class FakeClient:
    model: str = "fake-model"
    behaviour: str = "polish"
    served_by: str | None = None  # set to simulate a server-side fallback

    def complete(self, *, system: str, user: str) -> Completion:
        if self.behaviour == "polish":
            text = user.replace("Something happened", "An incident occurred")
        elif self.behaviour == "fill_placeholder":
            text = user.replace("[PLACEHOLDER: downtime in minutes]", "45")
        elif self.behaviour == "unavailable":
            raise LLMUnavailable("provider rate limit")
        else:
            raise AssertionError(self.behaviour)
        return Completion(text=text, served_by=self.served_by or self.model)


def test_polished_output_is_used_when_placeholders_survive():
    result = generate_draft(stage="dora_initial", context=CONTEXT, llm_client=FakeClient())
    assert result.model_used == "fake-model"
    assert "An incident occurred" in result.content
    assert "polished" in result.llm_note and "fallback" not in result.llm_note


def test_draft_provenance_names_the_fallback_model_that_wrote_it():
    # An audit trail must say who actually wrote the text, not who was asked.
    client = FakeClient(model="claude-opus-5-5", served_by="claude-opus-5")
    result = generate_draft(stage="dora_initial", context=CONTEXT, llm_client=client)
    assert result.model_used == "claude-opus-5"
    assert "claude-opus-5-5 declined" in result.llm_note
    assert "fallback model claude-opus-5" in result.llm_note


def test_output_that_resolves_a_placeholder_is_rejected():
    result = generate_draft(
        stage="dora_initial", context=CONTEXT, llm_client=FakeClient(behaviour="fill_placeholder")
    )
    assert result.model_used == DETERMINISTIC_MODEL_LABEL
    assert "[PLACEHOLDER: downtime in minutes]" in result.content
    assert "rejected" in result.llm_note


def test_provider_failure_falls_back_with_reason():
    result = generate_draft(
        stage="dora_initial", context=CONTEXT, llm_client=FakeClient(behaviour="unavailable")
    )
    assert result.model_used == DETERMINISTIC_MODEL_LABEL
    assert "rate limit" in result.llm_note


def test_caller_supplied_note_is_preserved_when_no_client():
    result = generate_draft(
        stage="dora_initial", context=CONTEXT, llm_client=None, llm_note="blocked: non-EU"
    )
    assert result.llm_note == "blocked: non-EU"


def _non_eu(env_allows: bool) -> Settings:
    return Settings(anthropic_api_key="sk-test", llm_provider_region="non-eu", allow_non_eu_llm=env_allows)


def test_eu_residency_guard_blocks_non_eu_provider_by_default():
    with pytest.raises(NonEuLlmBlocked) as exc:
        build_llm_client(_non_eu(False), admin_allows_non_eu=False)
    assert "ALLOW_NON_EU_LLM" in str(exc.value) and "Settings" in str(exc.value)


@pytest.mark.parametrize(
    ("env_allows", "admin_allows", "blamed", "not_blamed"),
    [
        # The environment alone is not enough...
        (True, False, "no admin has confirmed", "ALLOW_NON_EU_LLM"),
        # ...and neither is the admin setting alone.
        (False, True, "ALLOW_NON_EU_LLM", "no admin has confirmed"),
    ],
)
def test_eu_residency_guard_needs_both_keys(env_allows, admin_allows, blamed, not_blamed):
    with pytest.raises(NonEuLlmBlocked) as exc:
        build_llm_client(_non_eu(env_allows), admin_allows_non_eu=admin_allows)
    assert blamed in str(exc.value) and not_blamed not in str(exc.value)


def test_eu_residency_guard_opens_only_when_environment_and_admin_agree():
    client = build_llm_client(_non_eu(True), admin_allows_non_eu=True)
    assert client is not None
    assert client.model == "claude-opus-5-5"
    assert client.effort == "medium"


def test_eu_guaranteed_endpoint_needs_no_opt_in():
    # Only an endpoint that guarantees EU processing skips the keys; a
    # declared LLM_PROVIDER_REGION=EU on the Claude API does not (item 12).
    settings = Settings(llm_provider="vertex", vertex_project_id="p", vertex_region="eu")
    assert build_llm_client(settings, admin_allows_non_eu=False) is not None
    declared = Settings(anthropic_api_key="sk-test", llm_provider_region="EU", allow_non_eu_llm=False)
    with pytest.raises(NonEuLlmBlocked):
        build_llm_client(declared, admin_allows_non_eu=False)


def test_residency_status_explains_itself():
    blocked = residency_status(_non_eu(False), admin_allows_non_eu=False)
    assert not blocked.allowed and len(blocked.missing) == 2
    assert blocked.reason.startswith("Blocked: the server environment") and blocked.reason.endswith(".")
    assert blocked.detail.startswith("The server environment does not set")

    allowed = residency_status(_non_eu(True), admin_allows_non_eu=True)
    assert allowed.allowed and allowed.missing == []
    assert (
        allowed.reason
        == "Allowed: the server environment permits non-EU providers and an admin confirmed it."
    )

    eu = residency_status(
        Settings(llm_provider="vertex", vertex_project_id="p", vertex_region="eu"), admin_allows_non_eu=False
    )
    assert eu.allowed and eu.reason == (
        "The endpoint in use (aiplatform.eu.rep.googleapis.com) is the Vertex AI EU multi-region "
        "endpoint, which serves requests only from EU regions."
    )


def test_no_api_key_means_no_client_not_an_error():
    assert build_llm_client(Settings(anthropic_api_key=""), admin_allows_non_eu=True) is None
