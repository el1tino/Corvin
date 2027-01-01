"""What the official report forms have in common: the fields, what a person
may type in them, and a filled-in form as text.

The forms are dora_form.py (DORA), uk_form.py (the FCA and the PRA) and
mas_form.py (MAS). Each is one list of fields, which drives the page where
people fill it in, the check of what they typed, the reports and the blank
forms on paper.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from pydantic import TypeAdapter, ValidationError

from ..plain_text import readable, sentence_case
from ..schemas.base import CLOCK_SKEW, Time

YES, NO = "Yes", "No"


@dataclass(frozen=True)
class FormField:
    # The official number, or Corvin's own short name where a form has none.
    key: str
    name: str  # as on the form
    # "given": Corvin fills it in from Settings, the facts or its own records.
    # Otherwise a person does: "line", "text", "count", "yesno", "time",
    # "choice" (one), "choices" (any), or a kind of the form's own.
    kind: str
    only_if: str = ""
    choices: tuple[str, ...] = ()
    help: str = ""
    part: str = ""  # of the form, as its page shows it

    @property
    def title(self) -> str:
        """What stands before the answer in a report."""
        return self.name

    @property
    def lead(self) -> str:
        """The same with a colon, unless it is a question."""
        return self.title if self.title.endswith("?") else f"{self.title}:"

    @property
    def label(self) -> str:
        """The field in a message."""
        return self.name

    @property
    def heading(self) -> str:
        """The part of the report it belongs to."""
        raise NotImplementedError

    @property
    def group(self) -> str:
        """What a repeated set of fields is about, if it is in one."""
        return ""


@dataclass(frozen=True)
class Entry:
    """One field with what Corvin knows about it."""

    field: FormField
    text: str | None  # as the form writes it; None when there is nothing yet
    # Whether the field must be filled in, once a report asks for it. None
    # when only a person can tell: `why` says what it depends on.
    needed: bool | None
    why: str = ""
    source: str = ""  # of a given field: "Settings", "Facts" or "Corvin"
    ask: str = ""  # what to write, where the field's name does not say it
    # Whether the report the form is being filled in for has the field. One
    # that has not can still be answered early.
    due: bool = True

    @property
    def missing(self) -> bool:
        return self.text is None and self.needed is True


def rows_shown(answers: Iterable[str], name: str, most: int) -> tuple[list[int], int]:
    """A part of the form that is filled in once for each system or service,
    with fields called "name1.x", "name2.x": which rows have an answer, and
    the next empty one (0 when there is no room for another)."""
    answers = list(answers)
    used = [n for n in range(1, most + 1) if any(key.startswith(f"{name}{n}.") for key in answers)]
    return used, next((n for n in range(1, most + 1) if n not in used), 0)


def grouped(choices: tuple[str, ...], separator: str) -> list[tuple[str, list[tuple[str, str]]]]:
    """A long list by the first part of its answers: (heading, [(answer, label)])."""
    groups: dict[str, list[tuple[str, str]]] = {}
    for choice in choices:
        kind, found, label = choice.partition(separator)
        groups.setdefault(kind if found else "", []).append((choice, label if found else choice))
    return list(groups.items())


# --- what a person typed -------------------------------------------------------------


class AnswerError(ValueError):
    """An answer that cannot go on the form; the message names the field."""


Cleaner = Callable[[Any, Any], Any]  # (field, what was typed) to the answer

MAX_LENGTH = {"line": 500, "text": 5000}
_MAX_NUMBER = 10**15
_TIME = TypeAdapter(Time)


def clean(field: FormField, value: Any, cleaners: Mapping[str, Cleaner]) -> Any:
    """The answer to one field as Corvin stores it, or None for no answer."""
    if value is None or value == "" or value == []:
        return None
    try:
        return cleaners[field.kind](field, value)
    except AnswerError as exc:
        raise AnswerError(f"{field.label}: {exc}") from None


def written(value: Any, limit: int, *, one_line: bool = False) -> str | None:
    if not isinstance(value, str):
        raise AnswerError("write it as text")
    text = readable(value).strip()
    if len(text) > limit:
        raise AnswerError(f"at most {limit} characters")
    return (" ".join(text.split()) if one_line else text) or None


def _text(field: FormField, value: Any) -> str | None:
    return written(value, MAX_LENGTH[field.kind], one_line=field.kind == "line")


def number(value: Any) -> Decimal:
    try:
        found = Decimal(str(value).strip()) if not isinstance(value, bool) else None
    except ArithmeticError:
        found = None
    if found is None or not found.is_finite() or not 0 <= found <= _MAX_NUMBER:
        raise AnswerError("give a number, 0 or more")
    return found


def whole_number(_field: FormField, value: Any) -> int:
    found = number(value)
    if found != found.to_integral_value():
        raise AnswerError("give a whole number")
    return int(found)


def amount(_field: FormField, value: Any) -> int | float:
    found = number(value)
    if found == found.to_integral_value():
        return int(found)
    return float(found.quantize(Decimal("0.01"), ROUND_HALF_UP))


def percent(field: FormField, value: Any) -> int:
    share = whole_number(field, value)
    if share > 100:
        raise AnswerError("give a whole number from 0 to 100")
    return share


_DATED = re.compile(r"(\d{4}-\d{2}-\d{2})[\s:,.-]+(\S.*)")


def actions(_field: FormField, value: Any) -> str | None:
    """What will be done, one on a line, each with its date."""
    done = []
    for line in (written(value, MAX_LENGTH["text"]) or "").splitlines():
        if not line.strip():
            continue
        found = _DATED.fullmatch(line.strip())
        try:
            when = date.fromisoformat(found[1]) if found else None
        except ValueError:
            when = None
        if found is None or when is None:
            raise AnswerError("start each line with the date it will be done, e.g. 2027-05-01 Add a server")
        done.append(f"{when}: {found[2]}")
    return "\n".join(done) or None


def any_time(_field: FormField, value: Any) -> str:
    try:
        return _TIME.validate_python(value).astimezone(UTC).isoformat(timespec="seconds")
    except (ValidationError, OverflowError):
        raise AnswerError("give a date and time") from None


def past_time(field: FormField, value: Any) -> str:
    moment = any_time(field, value)
    if datetime.fromisoformat(moment) > datetime.now(UTC) + CLOCK_SKEW:
        raise AnswerError("the time is in the future")
    return moment


def _yesno(_field: FormField, value: Any) -> bool:
    if value in (True, "yes"):
        return True
    if value in (False, "no"):
        return False
    raise AnswerError("answer yes or no")


def _choice(field: FormField, value: Any) -> str:
    if value not in field.choices:
        raise AnswerError(f"choose one of: {'; '.join(field.choices)}")
    return str(value)


def several(field: FormField, value: Any) -> list[str]:
    chosen = [value] if isinstance(value, str) else value
    if not isinstance(chosen, list) or any(c not in field.choices for c in chosen):
        raise AnswerError(f"choose from: {'; '.join(field.choices)}")
    for alone in ("None", "Not Applicable"):
        if alone in chosen and len(set(chosen)) > 1:
            raise AnswerError(f"'{alone}' goes with no other answer")
    return [c for c in field.choices if c in chosen]


CLEANERS: dict[str, Cleaner] = {
    "line": _text,
    "text": _text,
    "count": whole_number,
    "time": past_time,
    "yesno": _yesno,
    "choice": _choice,
    "choices": several,
}


# --- as a report writes it -----------------------------------------------------------


def body(entries: list[Entry]) -> list[str]:
    """The filled-in form as text (app/drafting/export.py reads it), under the
    form's own headings. A field that is needed and empty is a gap to fill
    in; one that is empty for a reason is left out."""
    out: list[str] = []
    heading = ""
    for entry in entries:
        field = entry.field
        if entry.text is None and not entry.missing:
            continue
        if field.heading != heading:
            heading = field.heading
            out += [*([""] if out else []), f"## {heading}"]
        if entry.text is None:
            gap = f"{field.group}, {field.title}" if field.group else field.title
            out.append(f"- **{field.lead}** [PLACEHOLDER: {f'{gap}: {entry.ask}' if entry.ask else gap}]")
        elif "\n" in entry.text:
            out += [f"- **{field.lead}**", entry.text]
        else:
            out.append(f"- **{field.lead}** {entry.text}")
    return out


def report(entries: list[Entry]) -> str:
    """The form as text. What is empty for a reason is named at the end, so
    the reader can check it."""
    out = body(entries)
    empty: dict[str, list[str]] = {}
    for entry in entries:
        if entry.text is None and not entry.missing:
            empty.setdefault(entry.why, []).append(entry.field.label)
    if empty:
        out += ["", "## Fields left empty"]
        out += [f"- {sentence_case(why)}: {'; '.join(names)}" for why, names in empty.items()]
    return "\n".join(out)


def on_paper(field: FormField, known: str | None, how: str) -> list[str]:
    """One field of the form to fill in by hand; `how` says what to write."""
    if known:
        return [f"- **{field.lead}** {known}"]
    condition = f" (only if {field.only_if})" if field.only_if else ""
    label = f"- **{field.title}{condition}:**" if condition else f"- **{field.lead}**"
    if field.kind == "text":  # room for more than a line
        return [label, f"[PLACEHOLDER: {field.help.rstrip('.') or 'fill in'}]"]
    line = f"{label} [PLACEHOLDER: {how}]"
    return [line, f"Choose from: {'; '.join(field.choices)}."] if field.choices else [line]
