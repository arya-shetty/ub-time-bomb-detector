"""
Deliverable 4 — source-level report.

Renders an AnalyzeResponse to a PDF: per-finding source line, category + CWE,
the "works at -O0 / breaks at -O2-O3" behavior contrast, the offending IR
snippets, and a remediation suggestion.
"""
from __future__ import annotations

import io
from typing import List

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (HRFlowable, Paragraph, SimpleDocTemplate,
                                Preformatted, Spacer)

from models.schemas import AnalyzeResponse, UBBomb

_SEV_COLOR = {
    "critical": colors.HexColor("#b91c1c"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#4b5563"),
}


def _styles():
    ss = getSampleStyleSheet()
    ss.add(ParagraphStyle("Mono", fontName="Courier", fontSize=7.5, leading=9,
                          backColor=colors.HexColor("#f3f4f6")))
    ss.add(ParagraphStyle("Finding", parent=ss["Heading3"], spaceBefore=10, spaceAfter=2,
                          alignment=TA_LEFT))
    ss.add(ParagraphStyle("Body8", parent=ss["BodyText"], fontSize=9, leading=12))
    return ss


def _bomb_flowables(b: UBBomb, ss) -> list:
    sev = _SEV_COLOR.get(b.severity, colors.black)
    head = (f'<font color="{sev.hexval()}"><b>[{b.severity.upper()}]</b></font> '
            f'{b.category_label} &nbsp;<font size=8>({b.cwe})</font> '
            f'&nbsp;<font size=8 color="#6b7280">line {b.line} · conf {b.confidence} · '
            f'via {b.detected_by}</font>')
    items = [Paragraph(head, ss["Finding"]),
             Paragraph(b.description, ss["Body8"]),
             Paragraph(f"<b>At -O0:</b> {b.o0_behavior}", ss["Body8"]),
             Paragraph(f"<b>At -O2/-O3:</b> {b.opt_behavior}", ss["Body8"]),
             Paragraph(f"<b>Why (optimizer):</b> {b.compiler_reasoning}", ss["Body8"]),
             Paragraph(f"<b>Fix:</b> {b.suggestion}", ss["Body8"])]
    if b.source_snippet:
        items += [Spacer(1, 3), Paragraph("<b>Source</b>", ss["Body8"]),
                  Preformatted(b.source_snippet, ss["Mono"])]
    if b.ir_evidence:
        items += [Spacer(1, 3), Paragraph("<b>IR evidence</b>", ss["Body8"]),
                  Preformatted(b.ir_evidence, ss["Mono"])]
    items.append(HRFlowable(width="100%", color=colors.HexColor("#e5e7eb"), spaceBefore=6))
    return items


def build_pdf(resp: AnalyzeResponse) -> bytes:
    ss = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=letter, topMargin=0.7 * inch,
                            bottomMargin=0.7 * inch, leftMargin=0.7 * inch, rightMargin=0.7 * inch)
    story: list = [
        Paragraph("UB Time Bomb Report", ss["Title"]),
        Paragraph(f"File: <b>{resp.filename}</b> &nbsp; Language: {resp.language} "
                  f"&nbsp; {resp.clang_version}", ss["Body8"]),
        Paragraph(f"{len(resp.bombs)} finding(s) · "
                  f"{resp.summary.get('functions_changed', 0)} function(s) changed by the optimizer",
                  ss["Body8"]),
        HRFlowable(width="100%", color=colors.HexColor("#9ca3af"), spaceBefore=6, spaceAfter=4),
    ]
    if not resp.bombs:
        story.append(Paragraph("No UB time bombs detected.", ss["Body8"]))
    for b in resp.bombs:
        story.extend(_bomb_flowables(b, ss))

    doc.build(story)
    return buf.getvalue()
