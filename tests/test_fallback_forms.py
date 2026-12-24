"""The printable fallback forms for when Corvin or a portal is down, and
the PDF and Word rendering they share with the drafts."""

from __future__ import annotations

import io
import re
from datetime import UTC, datetime

import pytest
from conftest import PASSWORD, USERS, post_webhook
from docx import Document
from reportlab.pdfbase import pdfmetrics

from app.clocks import compute_dora_clock, compute_gdpr_clock, compute_nis2_clock
from app.drafting import dora_form
from app.drafting.export import BOLD_FONT, FONT, export_to_docx, export_to_pdf
from app.models import CustomerConfig
from app.services import fallback_service

NOW = datetime(2026, 12, 22, 9, tzinfo=UTC)
BANK = {
    "entity_name": "Demo Bank Oyj",
    "member_state": "FI",
    "default_timezone": "Europe/Helsinki",
    "entity_type": "credit_institution",
    "regimes": ["dora", "gdpr"],
    "nis2_override_reason": "",
    "dora_authority_name": "Finanssivalvonta",
    "dora_authority_contact": "+358 9 000 0000",
    "nis2_csirt_or_authority_name": "NCSC-FI",
    "nis2_csirt_or_authority_contact": "cert@example",
    "gdpr_supervisory_authority_name": "Tietosuojavaltuutettu",
    "gdpr_supervisory_authority_contact": "",
}
# Letters of the EU's official languages that Western European fonts lack.
EU_LETTERS = "ĄĆĘŁŃŚŹŻąćęłńśźż ČĎĚŇŘŤŮčďěňřťů ĂȘȚășț ŐŰőű ĀĒĢĪĶĻŅāēģīķļņ ĖĮŲėįų ĊĠĦċġħ ΑΩάέήίόύώ БДЖЩЮЯбджщюя"


def pack(**changes) -> str:
    return fallback_service.pack_text(CustomerConfig(**{**BANK, **changes}), now=NOW)


def test_the_pack_holds_contacts_and_a_blank_form_for_each_report_the_entity_may_owe():
    text = pack()
    cover, *forms = text.split("\n===\n")
    assert "Made 2026-12-22 11:00 EET" in cover
    assert "Finanssivalvonta" in cover and "+358 9 000 0000" in cover
    assert "(not set in Settings)" in cover  # the missing GDPR contact is pointed out
    titles = [form.lstrip().splitlines()[0] for form in forms]
    assert [t.split(":")[0] for t in titles] == [
        "# DORA Initial Notification",
        "# DORA Intermediate Report",
        "# DORA Final Report",
        "# GDPR Article 33 Notification",
    ]
    assert "NIS2" not in text  # DORA applies instead
    # "None" is one of the answers to field 3.31.
    assert "PLACEHOLDER" not in text and "None" not in text.replace("; None; Other.", "")
    assert "DRAFT" not in text
    for form in forms:
        assert "Demo Bank Oyj" in form and "- Date and time sent, with time zone: ___" in form


def test_the_dora_forms_are_the_official_one():
    """Implementing Regulation (EU) 2025/302, Annex I: every field once, on
    the form of the report that first needs it."""
    _, initial, intermediate, final, _ = pack(dora_lei="0000DEMO00KORPPI0032").split("\n===\n")
    for form, sections in ((initial, (1, 2)), (intermediate, (3,)), (final, (4,))):
        numbers = re.findall(r"^- \*\*(\d\.\d+) ", form, re.MULTILINE)
        same = [n for n in dora_form.SAME_IN_EVERY_REPORT if form is not initial]
        assert numbers == same + [f.number for f in dora_form.FIELDS if f.section in sections]
        # What Settings know is printed, and which report it is.
        assert (
            "- **1.3 Identification code of the entity submitting the report:** 0000DEMO00KORPPI0032" in form
        )
    assert "- **1.1 Type of submission:** final report" in final
    assert "Choose from: IT Security; staff;" in initial
    assert "(only if 3.23 includes 'Other'):** ___" in intermediate


def test_without_applicability_every_regime_is_in_the_pack():
    assert len(pack(entity_type="", regimes=[]).split("\n===\n")) == 1 + 7


def test_each_form_says_what_the_clocks_say():
    """The deadlines on paper are the clocks' own words, so they cannot drift apart."""
    text = pack(entity_type="", regimes=[])
    dora = compute_dora_clock(NOW, NOW, NOW, NOW)
    finland = compute_nis2_clock(NOW, NOW, detected_at=NOW, member_state="FI")
    for clock in (dora, finland, compute_gdpr_clock(NOW)):
        for deadline in clock.deadlines:
            assert f"- Basis: {deadline.basis}" in text
    assert "no later than 24 hours from awareness" in text
    assert "24 hours from detection (Finland, section 11(2))" in text
    # Elsewhere the national rule is not encoded, and the form says so.
    assert "National law for DE is not encoded" in pack(entity_type="", regimes=[], member_state="DE")


@pytest.mark.parametrize("role", ["analyst", "compliance", "admin"])
def test_anyone_signed_in_can_print_it_and_it_names_no_incident(app_client, role):
    incident = post_webhook(app_client)
    assert app_client.get("/fallback-forms", follow_redirects=False).status_code == 303
    app_client.post("/login", data={"username": USERS[role][0], "password": PASSWORD})
    assert "/fallback-forms?fmt=pdf" in app_client.get("/dashboard").text
    pdf = app_client.get("/fallback-forms?fmt=pdf")
    assert (
        pdf.content.startswith(b"%PDF") and "corvin-fallback-forms.pdf" in pdf.headers["Content-Disposition"]
    )
    word = app_client.get("/fallback-forms?fmt=docx")
    text = "\n".join(p.text for p in Document(io.BytesIO(word.content)).paragraphs)
    assert "Fallback forms" in text and incident["id"] not in text and incident["title"] not in text
    assert app_client.get("/fallback-forms?fmt=exe").status_code == 422


@pytest.mark.parametrize("font", [FONT, BOLD_FONT])
def test_the_pdf_font_has_the_letters_of_every_eu_language(font):
    glyphs = pdfmetrics.getFont(font).face.charToGlyph
    assert [letter for letter in EU_LETTERS if ord(letter) not in glyphs] == []
    assert font.encode() in export_to_pdf("# Title Ł\n\n**Ą** ę", title="x")


def test_the_closing_note_prints_as_a_note(tmp_path):
    """Also from drafts written when it was wrapped over three lines."""
    note = "This is a DRAFT prepared for human review by Corvin. It must be reviewed."
    for content in (f"---\n*{note}*", f"---\n*{note.replace('by ', 'by' + chr(10))}*"):
        paragraphs = Document(io.BytesIO(export_to_docx(content, title="x"))).paragraphs
        assert paragraphs[-1].text == note and paragraphs[-1].runs[0].italic


def test_a_line_that_starts_with_a_star_is_not_swallowed():
    text = "* first\n* second\n\n**bold** and **bold**\n*"
    paragraphs = [p.text for p in Document(io.BytesIO(export_to_docx(text, title="x"))).paragraphs]
    assert paragraphs == ["* first", "* second", "", "bold and bold", "*"]
