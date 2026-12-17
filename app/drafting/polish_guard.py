"""Checks that an AI-polished draft changed only free-text prose.

A deterministic draft is made of two kinds of lines:

- Field lines: headings, list items, bold labels, table rows, rules and the
  italic footer. They carry the structured facts and must come back
  character for character (trailing spaces aside).
- Prose: plain paragraphs between field lines (the incident description,
  narrative updates, the confirmation sentence). The model may reword
  these.

Because the field lines must match exactly, the prose between the k-th and
(k+1)-th field line of the original lines up with the same gap in the
polished text. Each gap is compared on its own, so prose cannot move to
another section, and must keep every:

- number (digits, and number words such as "twelve" or "twice");
- name (a capitalised word outside a list of common English words; months
  and weekdays are names, so a changed date is caught here or by its
  numbers);
- identifier (a token mixing letters or hyphens with digits, e.g. PS-0001);
- yes/no value: the explicit words yes/no/true/false, and the count of
  negations (not, no, never, unable, ...), so "could not pay" cannot become
  "could pay".

This is deliberately strict. A rejected polish costs nothing: the
deterministic text, which is correct by construction, is used instead. The
name check is a heuristic: it can reject a harmless rewording that drops a
capitalised word, and it cannot see a name written in lower case.
"""

from __future__ import annotations

import re
from collections import Counter

_FIELD_PREFIXES = ("#", "-", "*", "|", ">", "_", "+")
_NUMBERED_ITEM = re.compile(r"^\d+[.)]\s")

_NUMBER = re.compile(r"\d+(?:[.,]\d+)*")
_WORD = re.compile(r"[A-Za-z]+(?:['’][A-Za-z]+)?")
_CAPITALISED = re.compile(r"\b[A-Z][A-Za-z]*(?:['’][A-Za-z]+)?")
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/+-]*")


def _wordset(words: str) -> frozenset[str]:
    return frozenset(words.split())


NUMBER_WORDS = _wordset(
    """zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen
    fifteen sixteen seventeen eighteen nineteen twenty thirty forty fifty sixty seventy eighty
    ninety hundred hundreds thousand thousands million millions billion billions dozen dozens
    half quarter third thirds once twice thrice single double triple first second fourth fifth
    sixth seventh eighth ninth tenth"""
)
YES_NO_WORDS = frozenset({"yes", "no", "true", "false"})
NEGATIONS = _wordset(
    """not no never none nor neither nothing nobody nowhere without unable cannot
    unaffected unavailable"""
)
# Words that are capitalised only because they start a sentence or a title.
COMMON_WORDS = _wordset(
    """a about above according additionally after again against all also although an and
    any approximately are around as at be been before being below between both but by can
    could currently did do does due during each either even every following for from
    further furthermore had has have he her here his how however i if in including
    initially into is it its may meanwhile might more moreover most must nearly neither no
    nor not note now of on once only or other our over overall please prior regarding
    roughly shall she should since so some something still subsequently such than that the
    their them then there therefore these they this those through thus to under until upon
    us was we were what when where whereas which while who whom whose why will with within
    without would yet you your"""
)


def _is_field_line(line: str) -> bool:
    s = line.strip()
    return s.startswith(_FIELD_PREFIXES) or bool(_NUMBERED_ITEM.match(s))


def _split(text: str) -> tuple[list[str], list[str]]:
    """Field lines, and the prose in each gap around them (len = fields + 1)."""
    fields: list[str] = []
    gaps: list[list[str]] = [[]]
    for line in text.splitlines():
        if not line.strip():
            continue
        if _is_field_line(line):
            fields.append(line.rstrip())
            gaps.append([])
        else:
            gaps[-1].append(line.strip())
    return fields, [" ".join(g) for g in gaps]


def _numbers(text: str) -> set[str]:
    out = {n.replace(",", "") for n in _NUMBER.findall(text)}
    out |= {w.lower() for w in _WORD.findall(text) if w.lower() in NUMBER_WORDS}
    return out


def _names(text: str) -> set[str]:
    return {w for w in _CAPITALISED.findall(text) if w.lower() not in COMMON_WORDS}


def _identifiers(text: str) -> set[str]:
    out = set()
    for token in _TOKEN.findall(text):
        token = token.rstrip(".:,/+-")
        if any(c.isdigit() for c in token) and any(c.isalpha() or c == "-" for c in token):
            out.add(token)
    return out


def _yes_no(text: str) -> tuple[Counter, int]:
    words = [w.lower() for w in _WORD.findall(text)]
    explicit = Counter(w for w in words if w in YES_NO_WORDS)
    negations = sum(1 for w in words if w in NEGATIONS) + len(re.findall(r"n['’]t\b", text, re.I))
    return explicit, negations


def _difference(kind: str, where: str, before: set[str], after: set[str]) -> list[str]:
    removed, added = sorted(before - after), sorted(after - before)
    if not removed and not added:
        return []
    parts = []
    if removed:
        parts.append("removed " + ", ".join(removed))
    if added:
        parts.append("added " + ", ".join(added))
    return [f"{kind} changed {where}: " + "; ".join(parts)]


def check_polish(original: str, polished: str) -> list[str]:
    """Every way `polished` changes more than prose wording. Empty means safe."""
    original_fields, original_gaps = _split(original)
    polished_fields, polished_gaps = _split(polished)

    if original_fields != polished_fields:
        missing = [f for f in original_fields if f not in polished_fields]
        extra = [f for f in polished_fields if f not in original_fields]
        detail = []
        if missing:
            detail.append(f"missing or changed {missing[0]!r}")
        if extra:
            detail.append(f"new {extra[0]!r}")
        if not detail:
            detail.append("field lines reordered")
        return ["field line changed: " + "; ".join(detail)]

    problems: list[str] = []
    for i, (before, after) in enumerate(zip(original_gaps, polished_gaps, strict=True)):
        if before == after:
            continue
        where = "at the start" if i == 0 else f"after {original_fields[i - 1].strip()[:60]!r}"
        problems += _difference("number", where, _numbers(before), _numbers(after))
        problems += _difference("identifier", where, _identifiers(before), _identifiers(after))

        before_words = {w.lower() for w in _WORD.findall(before)}
        after_words = {w.lower() for w in _WORD.findall(after)}
        removed = {n for n in _names(before) if n.lower() not in after_words}
        added = {n for n in _names(after) if n.lower() not in before_words}
        problems += _difference("name", where, removed, added)

        if _yes_no(before) != _yes_no(after):
            problems.append(f"yes/no or negation changed {where}")
    return problems
