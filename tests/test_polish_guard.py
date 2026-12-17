"""AI polish may reword free-text prose and nothing else.

Field lines (headings, list items, bold labels, tables, the footer) must
come back exactly as they were, and the prose between them must keep every
number, date, name, identifier and yes/no or negation. Anything else is
rejected and the deterministic template text is used instead."""

import pytest

from app.drafting.polish_guard import check_polish

ORIGINAL = """\
# DORA Initial Notification

**Entity:** Acme Payments B.V.
**Member State:** NL

## Incident Reference
- Internal incident ID: PS-0001
- Awareness timestamp (UTC): 2026-03-10T08:15:00+00:00

## Incident Description
Something happened on 3 March in the Amsterdam data centre. About 12% of clients
could not pay, and no customer data left the environment. Ticket PS-0001 tracks it.

## Impact Summary
- Clients affected: 12%
- Reputational impact (Art. 9(2)): No

## Confirmation
This classification was reviewed and confirmed by: Cara Compliance (compliance)

---
*This is a DRAFT prepared for human review by Corvin.*
"""


def polish(old: str, new: str) -> str:
    assert old in ORIGINAL, old
    return ORIGINAL.replace(old, new, 1)


def test_unchanged_text_passes():
    assert check_polish(ORIGINAL, ORIGINAL) == []


def test_rewording_prose_is_allowed():
    polished = polish(
        "Something happened on 3 March in the Amsterdam data centre. About 12% of clients\n"
        "could not pay, and no customer data left the environment.",
        "An incident occurred in the Amsterdam data centre on 3 March. Around 12% of clients were\n"
        "unable to make payments; no customer data left the environment.",
    )
    assert check_polish(ORIGINAL, polished) == []


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        # field lines are fixed, character for character
        ("- Clients affected: 12%", "- Clients affected: 18%", "field line"),
        ("- Clients affected: 12%", "- Affected clients: 12%", "field line"),
        ("- Reputational impact (Art. 9(2)): No", "- Reputational impact (Art. 9(2)): Yes", "field line"),
        ("**Entity:** Acme Payments B.V.", "**Entity:** Acme Payments", "field line"),
        ("- Clients affected: 12%\n", "", "field line"),
        ("## Impact Summary\n", "## Impact Summary\n- Downtime: 45 minutes\n", "field line"),
        # numbers, dates, names, identifiers and yes/no in prose
        ("About 12% of clients", "About 18% of clients", "number"),
        ("About 12% of clients", "About twelve percent of clients", "number"),
        ("Something happened on 3 March", "Something happened on 4 March", "number"),
        ("Something happened on 3 March", "Something happened on 3 April", "name"),
        ("in the Amsterdam data centre", "in the Rotterdam data centre", "name"),
        ("in the Amsterdam data centre", "in the data centre", "name"),
        ("Something happened", "Something reported by Microsoft happened", "name"),
        ("Ticket PS-0001 tracks it.", "Ticket PS-0002 tracks it.", "identifier"),
        ("Ticket PS-0001 tracks it.", "", "identifier"),
        ("and no customer data left", "and customer data left", "yes/no"),
        ("could not pay", "could pay", "yes/no"),
        ("could not pay", "could not pay on two occasions", "number"),
        ("confirmed by: Cara Compliance", "confirmed by: Carl Compliance", "name"),
    ],
)
def test_changed_facts_are_rejected(old, new, reason):
    problems = check_polish(ORIGINAL, polish(old, new))
    assert problems, f"{old!r} -> {new!r} was accepted"
    assert any(reason in p for p in problems), problems


def test_prose_cannot_move_to_another_section():
    moved = ORIGINAL.replace(
        "## Incident Description\nSomething happened on 3 March in the Amsterdam data centre. About 12% of clients\n"
        "could not pay, and no customer data left the environment. Ticket PS-0001 tracks it.\n",
        "## Incident Description\n",
    ).replace(
        "## Confirmation\n",
        "## Confirmation\nSomething happened on 3 March in the Amsterdam data centre. About 12% of clients\n"
        "could not pay, and no customer data left the environment. Ticket PS-0001 tracks it.\n",
    )
    assert check_polish(ORIGINAL, moved)


def test_blank_lines_and_rewrapping_do_not_count_as_changes():
    rewrapped = polish(
        "About 12% of clients\ncould not pay,",
        "About 12% of clients could not pay,",
    ).replace("## Impact Summary\n", "\n## Impact Summary\n")
    assert check_polish(ORIGINAL, rewrapped) == []
