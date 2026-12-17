"""The README makes claims about compliance behaviour, so the ones the code
review flagged are pinned here: no unsourced statistics, no claim that the
audit trail "proves" knowledge, and the known limitations stated."""

import re
from pathlib import Path

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def test_no_unsourced_statistic_or_overclaim():
    assert "62% of" not in README and "Roughly 62" not in README
    assert "proves what the team knew" not in README
    assert "keeps a tamper-evident record of decisions and actions" in README


def test_limitations_are_stated():
    limitations = README.split("## Scope and honest limitations", 1)[1]
    for phrase in (
        "Recurring incidents",
        "progress reports for ongoing",
        "Deadline lengths",
        "Finnish guidance",
        "counts the NIS2 clocks from detection",
    ):
        assert phrase in limitations, phrase


def test_behaviour_sections_describe_the_review_changes():
    for phrase in (
        "DORA applies instead",  # applicability
        "noon",  # weekend and bank holiday rule
        "classification not confirmed",  # sign-off reminders
        "repeat_delivery",  # duplicate alerts
        "VERTEX_REGION=eu",  # EU data check by endpoint
        "named person",  # AI polish acceptance
    ):
        assert phrase in README, phrase


def test_audit_section_matches_the_v2_trail():
    assert "DO INSTEAD NOTHING" not in README.split("## Scope and honest limitations", 1)[0]
    for phrase in (
        "scripts/verify_audit_export.py",
        "AUDIT_SIGNING_KEY",
        "TRUNCATE",
        "hash format 1",
    ):
        assert phrase in README, phrase
    limitations = README.split("## Scope and honest limitations", 1)[1]
    for phrase in ("after the last checkpoint", "owns the audit table"):
        assert phrase in limitations, phrase


def test_links_to_repository_files_resolve():
    """Every relative link in the README and docs/ points at a file that exists."""
    root = Path(__file__).resolve().parent.parent
    for page in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", page.read_text()):
            if "://" in target or target.startswith("mailto:"):
                continue
            assert (page.parent / target).exists(), f"{page.name} links to missing {target}"
