"""Draft generation: a deterministic, template-based renderer that is
always correct and always available, optionally polished into better prose
by an LLM under a hard grounding constraint.

Why deterministic-first: the build spec requires the LLM to "receive only
the incident's structured data and the template", "not invent facts", and
"leave a visible placeholder wherever information is missing". The surest
way to guarantee zero hallucinated facts is to not let the LLM decide what
the facts are: Jinja2 fills every field itself, verbatim from the
incident's own data, and marks anything missing with a `[PLACEHOLDER: ...]`
marker before the LLM ever sees the document. The LLM's only job, when
available, is to smooth prose without touching any placeholder or fact.
Its output is rejected if the placeholder set changes, if any field line
changes, or if the prose loses or gains a number, date, name, identifier
or yes/no (app/drafting/polish_guard.py). Accepted polish still needs a
named person to accept it before export (app/services/draft_service.py).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ..plain_text import number_text
from .llm_client import LLMClient, LLMUnavailable, NonEuLlmBlocked
from .polish_guard import check_polish

TEMPLATES_DIR = Path(__file__).parent / "templates"
PLACEHOLDER_PATTERN = re.compile(r"\[PLACEHOLDER: [^\]]+\]")
DETERMINISTIC_MODEL_LABEL = "deterministic-template"

TEMPLATE_BY_STAGE = {
    "dora_initial": "dora_initial.md.j2",
    "dora_intermediate": "dora_intermediate.md.j2",
    "dora_final": "dora_final.md.j2",
    "nis2_early_warning": "nis2_early_warning.md.j2",
    "nis2_notification": "nis2_notification.md.j2",
    "nis2_final": "nis2_final.md.j2",
    "gdpr_article_33": "gdpr_article33.md.j2",
}

POLISH_SYSTEM_PROMPT = """\
You are polishing the prose of a regulatory incident notification for readability only.

Hard rules, no exceptions:
1. Copy every line that starts with #, -, *, |, _ or a number followed by a dot \
EXACTLY as it is, character for character. These lines are headings and data fields.
2. You may reword ONLY the plain paragraphs between those lines, and only within \
the same section.
3. Never add, remove or change any number, date, name, identifier, or yes/no \
answer, and never turn a negative statement into a positive one or the reverse.
4. Every `[PLACEHOLDER: ...]` marker in the input MUST appear verbatim, unchanged, \
in your output, in the same relative position. Never fill in a placeholder yourself.
5. You may improve sentence structure, tone and grammar for a professional \
regulatory audience.
6. Output only the revised document text, with no preamble and no commentary.

Your output is checked automatically. If it breaks any rule it is discarded.
"""


def _placeholder(value: Any, description: str) -> str:
    if value is None or value == "":
        return f"[PLACEHOLDER: {description}]"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return number_text(value) if isinstance(value, int | float) else str(value)


def _build_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        autoescape=False,  # output is Markdown for DOCX/PDF export, never rendered as HTML
    )
    env.filters["ph"] = _placeholder
    return env


_ENV = _build_env()


@dataclass
class DraftResult:
    content: str
    placeholders: list[str]
    model_used: str
    prompt_used: str
    llm_note: str  # human-readable provenance: what the LLM did, or why it wasn't used
    # The template text the model started from, kept so a person can review
    # a diff before accepting polished text.
    deterministic_content: str = ""
    polished: bool = False
    # The external LLM call, if one was made: provider, endpoint, model and
    # content hashes, never the content (see llm_client.AnthropicLLMClient).
    llm_call: dict | None = None


def render_deterministic(stage: str, context: dict[str, Any]) -> str:
    template_name = TEMPLATE_BY_STAGE.get(stage)
    if template_name is None:
        raise ValueError(f"Unknown draft stage: {stage!r}")
    return _ENV.get_template(template_name).render(**context)


def extract_placeholders(content: str) -> list[str]:
    return sorted(set(PLACEHOLDER_PATTERN.findall(content)))


def generate_draft(
    *,
    stage: str,
    context: dict[str, Any],
    llm_client: LLMClient | None,
    llm_note: str | None = None,
) -> DraftResult:
    """Render the deterministic draft, then optionally polish it.

    `llm_note` lets the caller pass through why no client was supplied
    (e.g. the EU-residency guard fired) so the reason lands in the draft's
    provenance and the audit trail rather than being lost.
    """
    deterministic = render_deterministic(stage, context)
    placeholders = extract_placeholders(deterministic)

    def fallback(note: str, llm_call: dict | None = None) -> DraftResult:
        return DraftResult(
            content=deterministic,
            placeholders=placeholders,
            model_used=DETERMINISTIC_MODEL_LABEL,
            prompt_used="",
            llm_note=note,
            deterministic_content=deterministic,
            llm_call=llm_call,
        )

    if llm_client is None:
        return fallback(llm_note or "No LLM configured; deterministic template only.")

    try:
        completion = llm_client.complete(system=POLISH_SYSTEM_PROMPT, user=deterministic)
    except NonEuLlmBlocked as exc:
        return fallback(f"LLM blocked by EU data-residency guard: {exc}")
    except LLMUnavailable as exc:
        return fallback(f"LLM unavailable ({exc}); deterministic template only.", exc.call)

    if extract_placeholders(completion.text) != placeholders:
        # The model resolved, dropped, or altered a placeholder, exactly
        # what the grounding rule forbids. Fail safe to the deterministic text.
        return fallback(
            "LLM output rejected: placeholder set changed; deterministic template only.", completion.call
        )

    problems = check_polish(deterministic, completion.text)
    if problems:
        more = f" (and {len(problems) - 1} more)" if len(problems) > 1 else ""
        return fallback(
            f"LLM output rejected: {problems[0]}{more}; deterministic template only.", completion.call
        )

    served_by = completion.served_by
    note = f"Prose polished by {served_by}; field lines and facts unchanged; needs a person to accept it."
    if served_by != llm_client.model:
        note = (
            f"{llm_client.model} declined; prose polished by fallback model {served_by}; "
            "field lines and facts unchanged; needs a person to accept it."
        )
    return DraftResult(
        content=completion.text,
        placeholders=placeholders,
        model_used=served_by,
        prompt_used=POLISH_SYSTEM_PROMPT,
        llm_note=note,
        deterministic_content=deterministic,
        polished=True,
        llm_call=completion.call,
    )
