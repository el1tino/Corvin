"""Exports a draft's Markdown-ish content to DOCX or PDF for manual
submission by a human (build spec: "Drafts are exported as DOCX or PDF for
manual submission"; actual submission to an authority portal is explicitly
out of scope).

The renderer understands a small, deliberate subset of Markdown: `#`/`##`
headings, `**bold**`, a line in `*italic*` and `- ` bullet lists, plus `===`
for a new page: enough for the templates in templates/*.md.j2 and the
fallback forms, without pulling in a full Markdown engine.

PDFs carry their own font (DejaVu Sans, in fonts/): the ones every PDF
reader has lack Polish, Czech, Greek and Bulgarian letters, among others,
and print a black box instead.
"""

from __future__ import annotations

import html
import io
import re
from pathlib import Path

from docx import Document
from docx.shared import Pt
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Flowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer

from ..plain_text import readable

_BOLD_PATTERN = re.compile(r"\*\*(.+?)\*\*")
# Drafts written before the closing note was one line hold it in three.
_CLOSING_NOTE = re.compile(r"(?m)^\*This is a DRAFT prepared for [^*]+\*$")

PAGE_BREAK = "==="

_FONTS = Path(__file__).parent / "fonts"
FONT, BOLD_FONT = "DejaVuSans", "DejaVuSans-Bold"
for _name in (FONT, BOLD_FONT):
    pdfmetrics.registerFont(TTFont(_name, _FONTS / f"{_name}.ttf"))
pdfmetrics.registerFontFamily(FONT, normal=FONT, bold=BOLD_FONT, italic=FONT, boldItalic=BOLD_FONT)


def _lines(content: str) -> list[tuple[str, str]]:
    """Each line's kind and text. Word files hold no control characters."""
    content = _CLOSING_NOTE.sub(lambda note: note.group().replace("\n", " "), readable(content))
    return [_line_kind(line) for line in content.split("\n")]


def _line_kind(line: str) -> tuple[str, str]:
    stripped = line.rstrip()
    if stripped.startswith("# "):
        return "h1", stripped[2:]
    if stripped.startswith("## "):
        return "h2", stripped[3:]
    if stripped.startswith("- "):
        return "bullet", stripped[2:]
    if stripped.startswith("---"):
        return "rule", ""
    if stripped == PAGE_BREAK:
        return "page", ""
    if len(stripped) > 2 and stripped[0] == stripped[-1] == "*" and "**" not in (stripped[:2], stripped[-2:]):
        return "note", stripped[1:-1]
    if not stripped.strip():
        return "blank", ""
    return "para", stripped


def export_to_docx(content: str, *, title: str) -> bytes:
    doc = Document()
    style = doc.styles["Normal"]
    style.font.size = Pt(10.5)

    for kind, text in _lines(content):
        if kind == "h1":
            doc.add_heading(text, level=1)
        elif kind == "h2":
            doc.add_heading(text, level=2)
        elif kind == "bullet":
            p = doc.add_paragraph(style="List Bullet")
            _add_runs(p, text)
        elif kind == "rule":
            doc.add_paragraph("_" * 40)
        elif kind == "page":
            doc.add_page_break()
        elif kind == "note":
            doc.add_paragraph().add_run(text).italic = True
        elif kind == "blank":
            doc.add_paragraph("")
        else:
            p = doc.add_paragraph()
            _add_runs(p, text)

    buffer = io.BytesIO()
    doc.save(buffer)
    return buffer.getvalue()


def _add_runs(paragraph, text: str) -> None:
    pos = 0
    for match in _BOLD_PATTERN.finditer(text):
        if match.start() > pos:
            paragraph.add_run(text[pos : match.start()])
        run = paragraph.add_run(match.group(1))
        run.bold = True
        pos = match.end()
    if pos < len(text):
        paragraph.add_run(text[pos:])


def export_to_pdf(content: str, *, title: str) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        title=title,
    )
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle(
        "CorvinH1", parent=styles["Heading1"], fontName=BOLD_FONT, fontSize=16, spaceAfter=10, keepWithNext=1
    )
    h2 = ParagraphStyle(
        "CorvinH2", parent=styles["Heading2"], fontName=BOLD_FONT, fontSize=12, spaceAfter=8, keepWithNext=1
    )
    body = ParagraphStyle(
        "CorvinBody", parent=styles["Normal"], fontName=FONT, fontSize=9, spaceAfter=6, leading=14
    )
    bullet = ParagraphStyle("CorvinBullet", parent=body, leftIndent=14, bulletIndent=4)
    note = ParagraphStyle("CorvinNote", parent=body, fontSize=8, leading=12, textColor=HexColor("#555555"))

    story: list[Flowable] = []
    for kind, text in _lines(content):
        # Paragraph reads its text as markup, and follows an <img> in it to
        # any file or address, so everything but our own bold is escaped.
        text = _BOLD_PATTERN.sub(r"<b>\1</b>", html.escape(text, quote=False))
        if kind == "h1":
            story.append(Paragraph(text, h1))
        elif kind == "h2":
            story.append(Paragraph(text, h2))
        elif kind == "bullet":
            story.append(Paragraph(f"&bull; {text}", bullet))
        elif kind == "rule":
            story.append(Spacer(1, 4 * mm))
        elif kind == "page":
            story.append(PageBreak())
        elif kind == "note":
            story.append(Paragraph(text, note))
        elif kind == "blank":
            story.append(Spacer(1, 2 * mm))
        else:
            story.append(Paragraph(text, body))

    doc.build(story)
    return buffer.getvalue()
