"""Text from outside, made safe to store and to put on one line.

Alert text is written by whoever caused the alert. Pages escape it like any
text; these take out what escaping leaves in: line breaks that would forge a
line of their own, characters nobody can see, and those that reverse the
reading direction ("invoice\\u202egpj.exe" reads as "invoiceexe.jpg"). The
alert as it was sent stays in the incident's raw payload.
"""

from __future__ import annotations


def _visible(text: str) -> str:
    return "".join(c if c.isprintable() else " " for c in text)


def one_line(text: str) -> str:
    """For titles and references; "" when nothing in it can be seen."""
    return " ".join(_visible(text).split())


def readable(text: str) -> str:
    """For longer text: its lines kept, whatever the line breaks were."""
    return "\n".join(_visible(line).rstrip() for line in text.splitlines())


def number_text(value: int | float) -> str:
    """A number as people write it: 150000, not 150000.0."""
    return str(int(value)) if isinstance(value, float) and value.is_integer() else str(value)


def sentence_case(text: str) -> str:
    """A capital first letter, the rest as it was: "FCA/PRA" stays."""
    return text[:1].upper() + text[1:]
