"""Draft generation: a deterministic, template-based renderer.

The build spec asks that a draft "not invent facts" and "leave a visible
placeholder wherever information is missing". Jinja2 fills every field
verbatim from the incident's own data, and marks anything missing with a
`[PLACEHOLDER: ...]` marker. No AI is involved (docs/decisions.md).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from ..plain_text import number_text

TEMPLATES_DIR = Path(__file__).parent / "templates"
PLACEHOLDER_PATTERN = re.compile(r"\[PLACEHOLDER: [^\]]+\]")
DETERMINISTIC_MODEL_LABEL = "deterministic-template"

TEMPLATE_BY_STAGE = {
    "dora_initial": "dora_report.md.j2",
    "dora_intermediate": "dora_report.md.j2",
    "dora_final": "dora_report.md.j2",
    "nis2_early_warning": "nis2_early_warning.md.j2",
    "nis2_notification": "nis2_notification.md.j2",
    "nis2_final": "nis2_final.md.j2",
    "gdpr_article_33": "gdpr_article33.md.j2",
    "uk_initial": "uk_report.md.j2",
    "uk_intermediate": "uk_report.md.j2",
    "uk_final": "uk_report.md.j2",
    "mas_initial": "mas_report.md.j2",
    "mas_final": "mas_report.md.j2",
    "dora_clients": "dora_clients.md.j2",
    "dora_withdrawal": "dora_withdrawal.md.j2",
    "dora_delay": "dora_delay.md.j2",
    "gdpr_individuals": "gdpr_individuals.md.j2",
    "pdpa_commission": "pdpa_commission.md.j2",
    "pdpa_individuals": "pdpa_individuals.md.j2",
}


# What gives a draft its structure (export.py and this file).
_STRUCTURE = re.compile(r"(?m)^\s*(?:#+\s+|(?:---|===)[-=]*\s*$)|\*\*|\[(?=PLACEHOLDER:)")


def quoted(text: str) -> str:
    """Alert text as plain words: it cannot start a section of the
    notification, set a field label or leave a gap to fill in."""
    return _STRUCTURE.sub("", text)


def _placeholder(value: Any, description: str, instead: str | None = None) -> str:
    """The value, or what stands in its place: a gap a person has to fill, or
    `instead` where the text may be sent without it."""
    if value is None or value == "":
        return instead or f"[PLACEHOLDER: {description}]"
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


def render_deterministic(stage: str, context: dict[str, Any]) -> str:
    template_name = TEMPLATE_BY_STAGE.get(stage)
    if template_name is None:
        raise ValueError(f"Unknown draft stage: {stage!r}")
    return _ENV.get_template(template_name).render(stage=stage, **context)


def extract_placeholders(content: str) -> list[str]:
    """The gaps in the order they come, each once."""
    return list(dict.fromkeys(PLACEHOLDER_PATTERN.findall(content)))


def generate_draft(*, stage: str, context: dict[str, Any]) -> DraftResult:
    content = render_deterministic(stage, context)
    return DraftResult(content=content, placeholders=extract_placeholders(content))
