"""The README and the pages under docs/ make claims about compliance
behaviour, so the ones the code review flagged are pinned here: no unsourced
statistics, no claim that the audit trail "proves" knowledge, and the known
limitations stated. The README keeps the short version; the detail moved to
docs/features.md and docs/limitations.md."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
FEATURES = (ROOT / "docs" / "features.md").read_text(encoding="utf-8")
LIMITATIONS = (ROOT / "docs" / "limitations.md").read_text(encoding="utf-8")
EVERYTHING = "\n".join(
    [README, *(page.read_text(encoding="utf-8") for page in sorted(ROOT.glob("docs/*.md")))]
)


def test_no_unsourced_statistic_or_overclaim():
    assert "62% of" not in EVERYTHING and "Roughly 62" not in EVERYTHING
    assert "proves what the team knew" not in EVERYTHING
    assert "keeps a tamper-evident record of decisions and actions" in README


def test_the_readme_states_the_known_limits_and_links_the_full_list():
    assert "## Known limits" in README and "docs/limitations.md" in README


def test_limitations_are_stated():
    for phrase in (
        "Repeat incidents",
        "progress reports for ongoing",
        "Deadline lengths",
        "Finnish guidance",
        "Only Finland's NIS2 rule is",
    ):
        assert phrase in LIMITATIONS, phrase


def test_behaviour_sections_describe_the_review_changes():
    for phrase in (
        "DORA applies instead",  # applicability
        "noon",  # weekend and bank holiday rule
        "classification not confirmed",  # sign-off reminders
        "repeat_delivery",  # duplicate alerts
        "named compliance user",  # approval of the final text
    ):
        assert phrase in EVERYTHING, phrase


def test_audit_section_matches_the_v2_trail():
    assert "DO INSTEAD NOTHING" not in README + FEATURES
    for phrase in (
        "scripts/verify_audit_export.py",
        "AUDIT_SIGNING_KEY",
        "TRUNCATE",
        "hash format 1",
    ):
        assert phrase in EVERYTHING, phrase
    for phrase in ("after the last checkpoint", "the role that owns the tables"):
        assert phrase in LIMITATIONS, phrase


def test_links_to_repository_files_resolve():
    """Every relative link in the README and docs/ points at a file that exists."""
    root = Path(__file__).resolve().parent.parent
    for page in [root / "README.md", *sorted((root / "docs").glob("*.md"))]:
        for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", page.read_text()):
            if "://" in target or target.startswith("mailto:"):
                continue
            assert (page.parent / target).exists(), f"{page.name} links to missing {target}"


def test_a_clone_on_windows_starts_too():
    """Git for Windows gives text files Windows line endings unless told not
    to, and then the container can't run its startup script."""
    files = ["docker/entrypoint.sh", ".env.example", "tests/fixtures/sample-trail/verify.sh"]
    said = subprocess.run(
        ["git", "check-attr", "eol", "--", *files], cwd=ROOT, capture_output=True, text=True, check=True
    )
    assert said.stdout.splitlines() == [f"{name}: eol: lf" for name in files]
