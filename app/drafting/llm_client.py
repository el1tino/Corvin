"""LLM access, gated hard by data residency.

Build spec: "Do not send incident data to any LLM provider outside the EU
without an explicit configuration flag and a warning." This module is the
single choke point every drafting call goes through, so that guarantee
can't be bypassed by a new call site forgetting to check it.

Whether a provider counts as EU is decided by the endpoint the SDK client
will really connect to, read back from the client itself. A declared region
(LLM_PROVIDER_REGION) is not evidence: the Claude API at api.anthropic.com
has no EU-only processing option, so it never counts as EU, whatever the
setting says. Anything that is not on the EU list needs both consent keys.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass
from typing import Any, Protocol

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
    back to the deterministic renderer and record the reason.

    `call` is the record of the external call that failed, for the audit
    trail, when a call was made."""

    def __init__(self, message: str, *, call: dict | None = None) -> None:
        super().__init__(message)
        self.call = call


# Endpoints whose operator documents that requests are processed only in the
# EU, keyed by (provider, host the SDK client connects to). Matching on the
# real host means a base-URL override, a proxy or a mistyped region can never
# count as EU by accident.
#
# Vertex AI's "eu" multi-region: "Requests go to any region in ... the
# European Union" (Claude on Vertex AI docs, "Global, multi-region, and
# regional endpoints"). The global endpoint routes anywhere, so it is not on
# the list. Single EU regions (europe-west1 and so on) are left off too: they
# serve only older models, and this list holds only what is verified.
EU_GUARANTEED_ENDPOINTS = {
    ("vertex", "aiplatform.eu.rep.googleapis.com"): (
        "the Vertex AI EU multi-region endpoint, which serves requests only from EU regions"
    ),
}


@dataclass(frozen=True)
class LlmEndpoint:
    """Where a drafting call goes, as read from the SDK client that makes it."""

    provider: str  # "anthropic" or "vertex"
    host: str  # empty when no client could be built from the settings
    region: str | None  # the Vertex region value; None for the Claude API

    @property
    def eu_guarantee(self) -> str | None:
        """Why this endpoint keeps processing in the EU, or None if nothing does."""
        return EU_GUARANTEED_ENDPOINTS.get((self.provider, self.host))

    @property
    def eu_guaranteed(self) -> bool:
        return self.eu_guarantee is not None

    @property
    def label(self) -> str:
        if not self.host:
            return f"{self.provider} (not configured)"
        return self.host if self.region is None else f"{self.host} (region {self.region})"


@dataclass(frozen=True)
class Completion:
    text: str
    # The model that actually wrote the text. With server-side fallbacks this
    # can differ from the one requested, and the audit trail must say which.
    served_by: str
    # The record of the external call (see AnthropicLLMClient._record).
    call: dict | None = None


class LLMClient(Protocol):
    model: str

    def complete(self, *, system: str, user: str) -> Completion: ...


# On a safety-classifier refusal the API re-runs the request on the model
# Anthropic recommends for that refusal category, inside the same call, so a
# false positive yields a polished draft instead of the plain template.
# A Claude API feature only: Vertex AI rejects it, and there a refusal falls
# back to the deterministic template like any other unusable answer.
SERVER_SIDE_FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def request_content_sha256(*, system: str, user: str) -> str:
    """Hash of the content sent: the system prompt and the message, as
    canonical JSON (sorted keys, no spaces, UTF-8), so anyone holding the
    texts can recompute it without the content ever being logged."""
    body = {"system": system, "messages": [{"role": "user", "content": user}]}
    return _sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


@dataclass
class AnthropicLLMClient:
    """One Claude model behind one SDK client (Claude API or Vertex AI)."""

    model: str
    # The SDK client (anthropic.Anthropic or anthropic.AnthropicVertex) and
    # the endpoint read from it; build_llm_client checks one against the other.
    sdk: Any
    endpoint: LlmEndpoint
    # Effort is the only control for how much the model thinks (it cannot be
    # turned off). Set explicitly: Claude Opus 5.5 defaults to "medium" while
    # earlier Opus models defaulted to "high", so leaving it out shifts quietly.
    effort: str = "medium"
    max_tokens: int = 16000

    def _record(self, *, request_sha256: str, served_by: str | None, text: str | None, outcome: str) -> dict:
        """Log the external call (never its content) and return the record."""
        call = {
            "provider": self.endpoint.provider,
            "endpoint": self.endpoint.host,
            "region": self.endpoint.region,
            "eu_guaranteed": self.endpoint.eu_guaranteed,
            "model": self.model,
            "served_by": served_by,
            "request_sha256": request_sha256,
            "response_sha256": _sha256(text) if text is not None else None,
            "outcome": outcome,
        }
        logger.info(
            "External LLM call: provider=%s endpoint=%s region=%s eu_guaranteed=%s model=%s "
            "served_by=%s request_sha256=%s response_sha256=%s outcome=%s",
            *(call[key] for key in call),
        )
        return call

    def _send(self, *, system: str, user: str) -> Any:
        request = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {"effort": self.effort},
        }
        if self.endpoint.provider == "vertex":
            return self.sdk.messages.create(**request)
        return self.sdk.beta.messages.create(
            **request, betas=[SERVER_SIDE_FALLBACK_BETA], fallbacks="default"
        )

    def complete(self, *, system: str, user: str) -> Completion:
        request_sha256 = request_content_sha256(system=system, user=user)

        def fail(reason: str, served_by: str | None = None) -> LLMUnavailable:
            call = self._record(
                request_sha256=request_sha256, served_by=served_by, text=None, outcome=f"failed: {reason}"
            )
            return LLMUnavailable(reason, call=call)

        try:
            response = self._send(system=system, user=user)
        except anthropic.RateLimitError as exc:
            raise fail("provider rate limit") from exc
        except anthropic.APIStatusError as exc:
            raise fail(f"provider returned HTTP {exc.status_code}") from exc
        except anthropic.APIConnectionError as exc:
            raise fail("could not reach provider") from exc

        if response.stop_reason == "refusal":
            # With fallbacks on, this means every model in the chain declined.
            raise fail("model declined the request", response.model)
        if response.stop_reason == "max_tokens":
            # A truncated notification is worse than a plain one.
            raise fail("response was truncated", response.model)
        text = "".join(block.text for block in response.content if block.type == "text")
        call = self._record(
            request_sha256=request_sha256, served_by=response.model, text=text, outcome="completed"
        )
        return Completion(text=text, served_by=response.model, call=call)


def llm_configured(settings: Settings) -> bool:
    """Whether drafting has a provider to call at all. Without one it uses
    the deterministic templates only: a supported mode, not a degraded one."""
    if settings.llm_provider == "vertex":
        return bool(settings.vertex_project_id and settings.vertex_region)
    return bool(settings.anthropic_api_key)


def _sdk_client(settings: Settings) -> Any:
    """The SDK client a drafting call will use. Building one sends nothing."""
    if settings.llm_provider == "vertex":
        # Credentials come from Google Application Default Credentials.
        return anthropic.AnthropicVertex(
            region=settings.vertex_region,
            project_id=settings.vertex_project_id,
            timeout=120.0,
            max_retries=2,
        )
    return anthropic.Anthropic(api_key=settings.anthropic_api_key or None, timeout=120.0, max_retries=2)


def _endpoint_of(settings: Settings, sdk: Any) -> LlmEndpoint:
    region = settings.vertex_region if settings.llm_provider == "vertex" else None
    return LlmEndpoint(provider=settings.llm_provider, host=sdk.base_url.host or "", region=region)


def resolve_endpoint(settings: Settings) -> LlmEndpoint:
    """The endpoint drafting would use with these settings, for display."""
    try:
        return _endpoint_of(settings, _sdk_client(settings))
    except Exception:  # noqa: BLE001  (an unbuildable client counts as unknown, never as EU)
        region = (settings.vertex_region or None) if settings.llm_provider == "vertex" else None
        return LlmEndpoint(provider=settings.llm_provider, host="", region=region)


@dataclass(frozen=True)
class ResidencyStatus:
    """Whether incident data may go to the configured LLM provider, and why."""

    endpoint: LlmEndpoint
    environment_allows_non_eu: bool
    admin_allows_non_eu: bool
    # LLM_PROVIDER_REGION as set. Shown, never trusted.
    declared_region: str = ""

    @property
    def provider_is_eu(self) -> bool:
        return self.endpoint.eu_guaranteed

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
    def _declared_eu_note(self) -> str:
        if self.provider_is_eu or self.declared_region.lower() != "eu":
            return ""
        where = self.endpoint.host or "no usable endpoint"
        return (
            f"LLM_PROVIDER_REGION=eu is set, but the endpoint in use ({where}) does not guarantee "
            "EU processing, so it is treated as non-EU. "
        )

    @property
    def _keys_text(self) -> str:
        if self.allowed:
            return "the server environment permits non-EU providers and an admin confirmed it."
        return " and ".join(self.missing) + "."

    @property
    def detail(self) -> str:
        """Why, as a sentence, for a page that shows allowed/blocked beside it."""
        if self.provider_is_eu:
            return f"The endpoint in use ({self.endpoint.host}) is {self.endpoint.eu_guarantee}."
        keys = self._keys_text
        return self._declared_eu_note + keys[0].upper() + keys[1:]

    @property
    def reason(self) -> str:
        """The verdict and why, standing alone (API responses, logs)."""
        if self.provider_is_eu:
            return self.detail
        verdict = "Allowed: " if self.allowed else "Blocked: "
        if self._declared_eu_note:
            return verdict + self.detail
        return verdict + self._keys_text


def residency_status(
    settings: Settings, *, admin_allows_non_eu: bool, endpoint: LlmEndpoint | None = None
) -> ResidencyStatus:
    return ResidencyStatus(
        endpoint=endpoint or resolve_endpoint(settings),
        environment_allows_non_eu=settings.allow_non_eu_llm,
        admin_allows_non_eu=admin_allows_non_eu,
        declared_region=settings.llm_provider_region,
    )


def build_llm_client(settings: Settings, *, admin_allows_non_eu: bool) -> LLMClient | None:
    """Returns a ready client, or None when drafting should use the
    deterministic renderer only (no provider configured).

    `admin_allows_non_eu` is the customer's stored confirmation
    (CustomerConfig.allow_non_eu_llm). It is keyword-only and has no default
    so that no call site can forget the second key.

    The residency check runs on the endpoint of the very SDK client that
    will make the call. Raises NonEuLlmBlocked if that endpoint does not
    guarantee EU processing and either key is missing.
    """
    if not llm_configured(settings):
        return None

    sdk = _sdk_client(settings)
    endpoint = _endpoint_of(settings, sdk)
    status = residency_status(settings, admin_allows_non_eu=admin_allows_non_eu, endpoint=endpoint)
    if not status.allowed:
        logger.warning(
            "Refusing to send incident data to an LLM endpoint without an EU guarantee (%s): %s",
            endpoint.label,
            status.reason,
        )
        raise NonEuLlmBlocked(
            f"The LLM endpoint {endpoint.label} does not guarantee EU processing and "
            f"{' and '.join(status.missing)}; incident data was not sent off-region."
        )
    if not status.provider_is_eu:
        logger.warning(
            "Sending incident data to an LLM endpoint without an EU guarantee (%s): "
            "ALLOW_NON_EU_LLM=true is set and an admin confirmed it; an operator decision, not a default.",
            endpoint.label,
        )

    return AnthropicLLMClient(
        model=settings.anthropic_model,
        sdk=sdk,
        endpoint=endpoint,
        effort=settings.anthropic_effort,
    )
