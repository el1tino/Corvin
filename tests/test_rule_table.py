"""docs/rules.md ties every legal rule to its article and its test. These
tests keep the page complete and its links true."""

import re
from pathlib import Path

from app.rules_engine.loader import load_all_rulesets
from app.services.clock_service import FRAMEWORK_STAGES, NOTICES

ROOT = Path(__file__).resolve().parent.parent
PAGE = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
ROWS = [
    [cell.strip() for cell in line.strip("|").split("|")]
    for line in PAGE.splitlines()
    if line.startswith("|") and "::" in line
]


def test_every_rule_deadline_and_notice_has_a_row():
    listed = set(re.findall(r"`([a-z0-9_.]+)`", " ".join(row[0] for row in ROWS)))
    rules = {rule.id for ruleset in load_all_rulesets().values() for rule in ruleset.rules}
    stages = {stage for stages in FRAMEWORK_STAGES.values() for stage in stages}
    assert rules and stages
    assert listed == rules | stages | set(NOTICES)


def test_every_row_names_its_article_and_tests_that_exist():
    assert len(ROWS) > 25
    for rule, source, tests in ROWS:
        assert re.search(
            r"(Articles?|sections?|SUP|Regulatory Reporting|paragraphs?|[Rr]egulation) \d", source
        ), rule
        named = re.findall(r"`(test_\w+\.py)::(test_\w+)`", tests)
        assert named, rule
        for file, test in named:
            code = (ROOT / "tests" / file).read_text(encoding="utf-8")
            assert re.search(rf"^def {test}\(", code, re.M), f"{file}::{test} ({rule})"


def test_the_pages_link_only_to_pages_that_exist():
    for page in (ROOT / "README.md", *(ROOT / "docs").glob("*.md")):
        for target in re.findall(r"\]\((?!https?:|#|mailto:)([^)#]+)", page.read_text(encoding="utf-8")):
            assert (page.parent / target).exists(), f"{page.name} links to {target}"
