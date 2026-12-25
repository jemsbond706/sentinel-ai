"""One neutral document, seven file formats: DOCX, PDF, XLSX, PPTX, CSV, HTML, JSON.

A document is {"title", "subtitle", "sections": [{"heading", "text": [..], "columns": [..], "rows": [[..]]}]}.
Everything is written as plain text: a value can never become a formula, a link or markup.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

FONTS = Path(__file__).with_name("fonts")
MEDIA = {
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json",
    "html": "text/html; charset=utf-8",
}


def plain_json(value):
    """The same data with times and ids as texts, ready for a jsonb column."""
    return json.loads(json.dumps(value, default=lambda v: v.isoformat() if hasattr(v, "isoformat") else str(v)))  # fmt: skip


def cell(value) -> str:
    text = "—" if value is None or value == "" else str(value)
    return "".join(ch for ch in text if ch >= " " or ch == "\n")


def guarded(value):
    """Spreadsheet programs run a text that starts like a formula; an apostrophe keeps it a text."""
    if isinstance(value, int | float) and not isinstance(value, bool):
        return value
    text = cell(value)
    return "'" + text if text[:1] in "=+-@\t\r" and text != "—" else text


def docx(doc: dict) -> bytes:
    from docx import Document
    from docx.shared import Pt

    out = Document()
    out.styles["Normal"].font.name = "Arial"
    out.styles["Normal"].font.size = Pt(11)
    out.core_properties.title = cell(doc["title"])
    out.core_properties.author = "NAZAR"
    out.add_heading(cell(doc["title"]), 0)
    out.add_paragraph(cell(doc["subtitle"]))
    for section in doc["sections"]:
        out.add_heading(cell(section["heading"]), 1)
        for text in section.get("text", ()):
            out.add_paragraph(cell(text))
        if section.get("rows"):
            table = out.add_table(rows=1, cols=len(section["columns"]))
            table.style = "Light Grid Accent 1"
            for at, name in enumerate(section["columns"]):
                table.rows[0].cells[at].text = cell(name)
            for row in section["rows"]:
                cells = table.add_row().cells
                for at, value in enumerate(row):
                    cells[at].text = cell(value)
    buffer = io.BytesIO()
    out.save(buffer)
    return buffer.getvalue()


def pdf(doc: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import (
        LongTable,
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        TableStyle,
    )

    if "Nazar" not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont("Nazar", str(FONTS / "DejaVuSans.ttf")))
        pdfmetrics.registerFont(
            TTFont("Nazar-Bold", str(FONTS / "DejaVuSans-Bold.ttf"))
        )
    body = ParagraphStyle(
        "body", fontName="Nazar", fontSize=10.5, leading=15, spaceAfter=5
    )
    small = ParagraphStyle("small", parent=body, fontSize=8.5, leading=11, spaceAfter=0)
    bold = ParagraphStyle("bold", parent=small, fontName="Nazar-Bold")
    head = ParagraphStyle(
        "head", parent=body, fontName="Nazar-Bold", fontSize=13, leading=17, spaceBefore=10, keepWithNext=1,
    )  # fmt: skip
    title = ParagraphStyle("title", parent=head, fontSize=18, leading=23, spaceBefore=0)

    def words(value, style):
        return Paragraph(escape(cell(value)).replace("\n", "<br/>"), style)

    def footer(canvas, page):
        canvas.setFont("Nazar", 8)
        canvas.drawRightString(190 * mm, 10 * mm, f"NAZAR · {page.page}")

    flow = [words(doc["title"], title), words(doc["subtitle"], body)]
    width = 170 * mm
    for section in doc["sections"]:
        flow.append(words(section["heading"], head))
        flow += [words(t, body) for t in section.get("text", ())]
        if section.get("rows"):
            data = [[words(c, bold) for c in section["columns"]]] + [
                [words(v, small) for v in row] for row in section["rows"]
            ]
            table = LongTable(
                data, colWidths=[width / len(data[0])] * len(data[0]), repeatRows=1
            )
            table.setStyle(TableStyle([
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#b8c2cc")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf2")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))  # fmt: skip
            flow += [table, Spacer(1, 6)]
    buffer = io.BytesIO()
    SimpleDocTemplate(
        buffer, pagesize=A4, title=cell(doc["title"]), author="NAZAR",
        leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
    ).build(flow, onFirstPage=footer, onLaterPages=footer)  # fmt: skip
    return buffer.getvalue()


def xlsx(doc: dict) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font

    book = Workbook()
    sheet = book.active
    sheet.title = "NAZAR"
    sheet.append([guarded(doc["title"])])
    sheet.append([guarded(doc["subtitle"])])
    sheet["A1"].font = Font(bold=True, size=14)
    for section in doc["sections"]:
        sheet.append([])
        sheet.append([guarded(section["heading"])])
        sheet.cell(sheet.max_row, 1).font = Font(bold=True, size=12)
        for text in section.get("text", ()):
            sheet.append([guarded(text)])
        if section.get("rows"):
            sheet.append([guarded(c) for c in section["columns"]])
            for each in sheet[sheet.max_row]:
                each.font = Font(bold=True)
            for row in section["rows"]:
                sheet.append([guarded(v) for v in row])
                for each in sheet[sheet.max_row]:
                    each.alignment = Alignment(vertical="top", wrap_text=True)
    for column in "ABCDEFG":
        sheet.column_dimensions[column].width = 30
    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()


def pptx(doc: dict) -> bytes:
    from pptx import Presentation
    from pptx.util import Inches, Pt

    deck = Presentation()
    deck.slide_width, deck.slide_height = Inches(13.333), Inches(7.5)
    blank = deck.slide_layouts[6]

    def write(slide, text, top, height, size, bold=False):
        frame = slide.shapes.add_textbox(
            Inches(0.6), Inches(top), Inches(12.1), Inches(height)
        ).text_frame
        frame.word_wrap = True
        for at, line in enumerate(text):
            part = frame.paragraphs[0] if at == 0 else frame.add_paragraph()
            run = part.add_run()
            run.text = cell(line)
            run.font.size, run.font.bold = Pt(size), bold

    first = deck.slides.add_slide(blank)
    write(first, [doc["title"]], 2.6, 1.2, 36, True)
    write(first, [doc["subtitle"]], 3.9, 1, 18)
    for section in doc["sections"]:
        rows = section.get("rows") or []
        # Eight rows are readable from the back of a room; longer tables continue on the next slide.
        for start in range(0, max(len(rows), 1), 8):
            slide = deck.slides.add_slide(blank)
            write(slide, [section["heading"]], 0.4, 0.8, 26, True)
            text = section.get("text", ()) if start == 0 else ()
            lines = sum(1 + len(cell(t)) // 105 for t in text)
            if text:
                write(slide, text, 1.3, 0.35 * lines, 16)
            part = rows[start : start + 8]
            if part:
                table = slide.shapes.add_table(
                    len(part) + 1, len(section["columns"]), Inches(0.6), Inches(1.4 + 0.36 * lines),
                    Inches(12.1), Inches(0.4 * (len(part) + 1)),
                ).table  # fmt: skip
                for y, row in enumerate([section["columns"], *part]):
                    for x, value in enumerate(row):
                        box = table.cell(y, x)
                        text_ = cell(value)
                        box.text = text_ if len(text_) <= 160 else text_[:157] + "…"
                        for each in box.text_frame.paragraphs:
                            for run in each.runs:
                                run.font.size = Pt(12)
    buffer = io.BytesIO()
    deck.save(buffer)
    return buffer.getvalue()


def table_csv(doc: dict) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([guarded(doc["title"]), guarded(doc["subtitle"])])
    for section in doc["sections"]:
        writer.writerow([])
        writer.writerow([guarded(section["heading"])])
        for text in section.get("text", ()):
            writer.writerow([guarded(text)])
        if section.get("rows"):
            writer.writerow([guarded(c) for c in section["columns"]])
            writer.writerows([[guarded(v) for v in row] for row in section["rows"]])
    return ("\ufeff" + buffer.getvalue()).encode()


def html(doc: dict) -> bytes:
    """One file that needs nothing from the network and runs no script; it prints as it looks."""
    esc = lambda v: escape(cell(v), {'"': "&quot;"}).replace("\n", "<br>")  # noqa: E731
    out = [
        '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{esc(doc['title'])}</title><style>body{{font:15px/1.5 system-ui,sans-serif;max-width:960px;margin:32px auto;padding:0 16px;color:#1c2733;background:#fff}}h1{{font-size:26px}}h2{{font-size:18px;margin-top:28px}}",
        "table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #b8c2cc;padding:5px 7px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#e8edf2}thead{display:table-header-group}tr{break-inside:avoid}</style></head><body>",
        f"<h1>{esc(doc['title'])}</h1><p>{esc(doc['subtitle'])}</p>",
    ]  # fmt: skip
    for section in doc["sections"]:
        out.append(f"<h2>{esc(section['heading'])}</h2>")
        out += [f"<p>{esc(t)}</p>" for t in section.get("text", ())]
        if section.get("rows"):
            head = "".join(f"<th>{esc(c)}</th>" for c in section["columns"])
            rows = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in r) + "</tr>" for r in section["rows"])  # fmt: skip
            out.append(f"<table><thead><tr>{head}</tr></thead><tbody>{rows}</tbody></table>")  # fmt: skip
    return "".join([*out, "</body></html>"]).encode()


def render(doc: dict, kind: str) -> bytes:
    if kind == "json":
        return json.dumps(doc, ensure_ascii=False, default=str, indent=1).encode()
    return {
        "docx": docx, "pdf": pdf, "xlsx": xlsx, "pptx": pptx, "csv": table_csv, "html": html,
    }[kind](doc)  # fmt: skip
