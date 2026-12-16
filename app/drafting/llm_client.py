"""LLM access, gated hard by data residency.

Build spec: "Do not send incident data to any LLM provider outside the EU
without an explicit configuration flag and a warning." This module is the
single choke point every drafting call goes through, so that guarantee
can't be bypassed by a new call site forgetting to check it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Protocol

import anthropic

from ..config import Settings

logger = logging.getLogger("corvin.drafting.llm")


class NonEuLlmBlocked(Exception):
    """A non-EU-hosted LLM provider would be used without the explicit
    opt-in flag. A compliance control, not a bug: callers fall back to the
    deterministic template renderer and record why."""


class LLMUnavailable(Exception):
    """The provider was reachable in principle but this call produced no
    usable text (rate limit, outage, refusal, truncation). Callers fall
    back to the deterministic renderer and record the reason."""


@dataclass(frozen=True)
class Completion:
    text: str
    # The model that actually wrote the text. With server-side fallbacks this
    # can differ from the one requested, and the audit trail must say which.
    served_by: str


class LLMClient(Protocol):
    model: str

    def complete(self, *, system: str, user: str) -> Completion: ...


# On a safety-classifier refusal the API re-runs the request on the model
# Anthropic recommends for that refusal category, inside the same call, so a
# false positive yields a polished draft instead of the plain template.
SERVER_SIDE_FALLBACK_BETA = "server-side-fallback-2026-07-01"


@dataclass
class AnthropicLLMClient:
    api_key: str
    model: str
    # Effort is the only control for how much the model thinks (it cannot be
    # turned off). Set explicitly: Claude Opus 5.5 defaults to "medium" while
    # earlier Opus models defaulted to "high", so leaving it out shifts quietly.
    effort: str = "medium"
    max_tokens: int = 16000
    _client: anthropic.Anthropic = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._client = anthropic.Anthropic(api_key=self.api_key, timeout=120.0, max_retries=2)

    def complete(self, *, system: str, user: str) -> Completion:
        try:
            response = self._client.beta.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=system,
                messages=[{"role": "user", "content": user}],
                output_config={"effort": self.effort},
                betas=[SERVER_SIDE_FALLBACK_BETA],
                fallbacks="default",
            )
        except anthropic.RateLimitError as exc:
            raise LLMUnavailable("provider rate limit") from exc
        except anthropic.APIStatusError as exc:
            raise LLMUnavailable(f"provider returned HTTP {exc.status_code}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMUnavailable("could not reach provider") from exc

        if response.stop_reason == "refusal":
            # With fallbacks on, this means every model in the chain declined.
            raise LLMUnavailable("model declined the request")
        if response.stop_reason == "max_tokens":
            # A truncated notification is worse than a plain one.
            raise LLMUnavailable("response was truncated")
        text = "".join(block.text for block in response.content if block.type == "text")
        return Completion(text=text, served_by=response.model)


@dataclass(frozen=True)
class ResidencyStatus:
    """Whether incident data may go to the configured LLM provider, and why."""

    provider_is_eu: bool
    environment_allows_non_eu: bool
    admin_allows_non_eu: bool

    @property
    def allowed(self) -> bool:
        # Two keys: the deployment must permit non-EU processing AND an admin
        # must confirm it. Either one alone keeps incident data in the EU.
        return self.provider_is_eu or (self.environment_allows_non_eu and self.admin_allows_non_eu)

    @property
    def missing(self) -> list[str]:
        """The keys still needed before data may leave the EU; empty when allowed."""
        if self.allowed:
            return []
        missing = []
        if not self.environment_allows_non_eu:
            missing.append("the server environment does not set ALLOW_NON_EU_LLM=true")
        if not self.admin_allows_non_eu:
            missing.append("no admin has confirmed non-EU drafting in Settings")
        return missing

    @property
    def detail(self) -> str:
        """Why, as a sentence, for a page that shows allowed/blocked beside it."""
        if self.provider_is_eu:
            return "The LLM provider is EU-hosted."
        if self.allowed:
            return "The server environment permits non-EU providers and an admin confirmed it."
        text = " and ".join(self.missing)
        return text[0].upper() + text[1:] + "."

    @property
    def reason(self) -> str:
        """The verdict and why, standing alone (API responses, logs)."""
        if self.provider_is_eu:
            return self.detail
        return ("Allowed: " if self.allowed else "Blocked: ") + self.detail[0].lower() + self.detail[1:]


def residency_status(settings: Settings, *, admin_allows_non_eu: bool) -> ResidencyStatus:
    return ResidencyStatus(
        provider_is_eu=settings.llm_provider_region.lower() == "eu",
        environment_allows_non_eu=settings.allow_non_eu_llm,
        admin_allows_non_eu=admin_allows_non_eu,
    )


def build_llm_client(settings: Settings, *, admin_allows_non_eu: bool) -> LLMClient | None:
    """Returns a ready client, or None when drafting should use the
    deterministic renderer only (no key configured, a fully supported
    mode, not a degraded one).

    `admin_allows_non_eu` is the customer's stored confirmation
    (CustomerConfig.allow_non_eu_llm). It is keyword-only and has no default
    so that no call site can forget the second key.

    Raises NonEuLlmBlocked if a key is configured but the provider region
    is non-EU and either key is missing.
    """
    if not settings.anthropic_api_key:
        return None

    status = residency_status(settings, admin_allows_non_eu=admin_allows_non_eu)
    if not status.allowed:
        logger.warning(
            "Refusing to send incident data to a non-EU LLM provider (LLM_PROVIDER_REGION=%s): %s",
            settings.llm_provider_region,
            status.reason,
        )
        raise NonEuLlmBlocked(
            f"LLM provider region '{settings.llm_provider_region}' is not EU-hosted and "
            f"{' and '.join(status.missing)}; incident data was not sent off-region."
        )
    if not status.provider_is_eu:
        logger.warning(
            "Sending incident data to a non-EU LLM provider (%s): ALLOW_NON_EU_LLM=true is set "
            "and an admin confirmed it; an operator decision, not a default.",
            settings.llm_provider_region,
        )

    return AnthropicLLMClient(
        api_key=settings.anthropic_api_key,
        model=settings.anthropic_model,
        effort=settings.anthropic_effort,
    )
