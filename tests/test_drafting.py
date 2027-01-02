from app.drafting.export import export_to_docx, export_to_pdf
from app.drafting.generator import extract_placeholders, generate_draft, render_deterministic


def _context(**facts_overrides):
    facts = {
        "affected_clients_pct": 15.0,
        "downtime_minutes": 200,
        "critical_services_affected": True,
        "member_states_affected_count": 3,
        "economic_impact_amount_eur": 500000,
    }
    facts.update(facts_overrides)
    return {
        "incident": {"id": "abc-123", "title": "Phishing-borne data exfiltration", "description": None},
        "facts": facts,
        "customer": {
            "entity_name": "Acme Fintech BV",
            "member_state": "NL",
            "dora_authority_name": "De Nederlandsche Bank",
            "dora_authority_contact": "dora@dnb.nl",
            "nis2_csirt_or_authority_name": "",
            "nis2_csirt_or_authority_contact": "",
            "gdpr_supervisory_authority_name": "",
            "gdpr_supervisory_authority_contact": "",
            "gdpr_dpo_contact": "",
        },
        "timestamps": {
            "detected_at": "2026-01-10 08:00:00",
            "awareness_at": "2026-01-10 08:00:00",
            "classification_confirmed_at": "2026-01-10 09:00:00",
            "classified_as_major_at": "2026-01-10 09:00:00",
        },
        "classification": {
            "explanations": [
                "[MET] Impact spreads to two or more EU member states (dora.geographical_spread)"
            ]
        },
        # The numbered fields come ready-made (tests/test_dora_form.py).
        "form": "## Content\n- **2.4 Description:** [PLACEHOLDER: 2.4 Description]",
        "deadline_due_at": "2026-01-10 13:00:00",
        "deadline_basis": "4 hours from classification as major",
        "gdpr": {
            "to_be_told": False,
            "people_told_at": None,
            "not_told": None,
            "to_follow": None,
            "previous_at": None,
            "previous_reference": None,
            "late": False,
            "late_heading": "Reasons for the Delay",
        },
        "confirmed_by": "Alice Analyst (analyst)",
    }


def test_deterministic_render_fills_known_facts_and_placeholders_unknowns():
    content = render_deterministic("gdpr_article_33", _context(data_subjects_affected_count=4300.0))
    assert "Acme Fintech BV" in content
    assert "4300" in content and "4300.0" not in content  # a whole number reads as one
    assert "[PLACEHOLDER: " in content
    # A field present in facts must never show up as a placeholder.
    assert not any("number of data subjects" in gap for gap in extract_placeholders(content))


def test_generate_draft_is_the_template_and_its_open_placeholders():
    result = generate_draft(stage="dora_initial", context=_context())
    assert result.content == render_deterministic("dora_initial", _context())
    assert result.placeholders == extract_placeholders(result.content) != []


def test_placeholder_extraction():
    """In the order they come, each once."""
    text = "Foo [PLACEHOLDER: qux] baz [PLACEHOLDER: bar] and [PLACEHOLDER: qux]"
    assert extract_placeholders(text) == ["[PLACEHOLDER: qux]", "[PLACEHOLDER: bar]"]


def test_gdpr_template_renders_high_risk_branch():
    ctx = _context()
    ctx["gdpr"]["to_be_told"] = True
    ctx["facts"]["personal_data_involved"] = True
    ctx["facts"]["breach_likely_risk_to_individuals"] = True
    content = render_deterministic("gdpr_article_33", ctx)
    assert "high risk to the rights and freedoms" in content and "have not been informed yet" in content


def test_docx_and_pdf_export_produce_nonempty_files():
    content = render_deterministic("dora_initial", _context())
    docx_bytes = export_to_docx(content, title="Test")
    pdf_bytes = export_to_pdf(content, title="Test")
    assert docx_bytes[:2] == b"PK"  # docx is a zip archive
    assert pdf_bytes[:5] == b"%PDF-"
    assert len(docx_bytes) > 1000
    assert len(pdf_bytes) > 1000
