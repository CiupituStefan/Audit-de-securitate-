"""HTML and PDF renderers for the report document model (Sprint 06).

Security:

* HTML: Jinja2 ``SandboxedEnvironment`` with autoescape; the template is a constant in
  this module. Report text is passed as data only, so ``{{ ... }}`` written by a user
  stays literal. A Content-Security-Policy meta tag forbids scripts and remote content.
* PDF: every value is XML-escaped before it reaches a reportlab ``Paragraph`` (which
  understands a small markup language), so user text cannot inject markup or links.
* PDF metadata is generic (no organisation, person or audit names). ``invariant`` mode
  fixes the creation date and the document id: the same input gives the same bytes.
"""

from __future__ import annotations

import hashlib
import io
from functools import lru_cache
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from jinja2.sandbox import SandboxedEnvironment
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    BaseDocTemplate,
    Flowable,
    Frame,
    KeepTogether,
    LongTable,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

from app.services.reports.i18n import t
from app.services.reports.templates import Document

FONT_DIR = Path(__file__).with_name("fonts")
PDF_TITLE = "CYBERAUDIT PRO report"
RENDERER_VERSION = "report-render/1"

# --- HTML ------------------------------------------------------------------------------

_HTML = """<!DOCTYPE html>
<html lang="{{ doc.lang }}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'">
<meta name="referrer" content="no-referrer">
<title>{{ doc.title }}</title>
<style>
body{font-family:"DejaVu Sans",Arial,sans-serif;color:#1f2933;margin:0;padding:24px 32px;font-size:13px;line-height:1.45}
header.doc{border-bottom:2px solid #1f3a5f;margin-bottom:16px;padding-bottom:8px}
header.doc h1{margin:0;font-size:24px;color:#1f3a5f}
.subtitle{color:#52606d;margin-top:4px}
.mark{display:inline-block;margin-top:6px;padding:2px 8px;border-radius:3px;font-weight:bold;font-size:12px}
.mark.draft{background:#fde8e8;color:#9b1c1c;border:1px solid #9b1c1c}
.mark.final{background:#e6f4ea;color:#1e6b35;border:1px solid #1e6b35}
body.draft{background-image:repeating-linear-gradient(-45deg,transparent 0 220px,rgba(155,28,28,.04) 220px 440px)}
nav.toc{background:#f5f7fa;border:1px solid #d9e2ec;padding:8px 16px;margin:12px 0}
nav.toc ol{margin:4px 0;padding-left:20px}
h2.s{color:#1f3a5f;border-bottom:1px solid #d9e2ec;padding-bottom:3px;margin-top:28px;font-size:18px}
h3.s{color:#243b53;font-size:15px;margin-top:16px}
p.muted{color:#52606d;font-size:12px}
p.warning{background:#fff8e1;border-left:4px solid #b7791f;padding:6px 10px}
p.strong{font-weight:bold}
p.quote{border-left:3px solid #9fb3c8;padding-left:10px;white-space:pre-wrap}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:12px}
th,td{border:1px solid #d9e2ec;padding:4px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#1f3a5f;color:#fff}
table.kv th{background:#f0f4f8;color:#1f2933;width:32%}
footer.doc{margin-top:32px;border-top:1px solid #d9e2ec;padding-top:6px;color:#52606d;font-size:11px}
</style>
</head>
<body class="{{ 'final' if doc.final else 'draft' }}">
<header class="doc">
<h1>{{ doc.title }}</h1>
<div class="subtitle">{{ doc.subtitle }}</div>
<div class="mark {{ 'final' if doc.final else 'draft' }}">{{ mark }}</div>
</header>
<nav class="toc"><strong>{{ toc_title }}</strong><ol>
{% for item in toc %}<li><a href="#s{{ item[0] }}">{{ item[1] }}</a></li>
{% endfor %}</ol></nav>
{% for b in blocks %}
{% if b.t == 'h1' %}<h2 class="s" id="s{{ b.n }}">{{ b.text }}</h2>
{% elif b.t == 'h2' %}<h3 class="s">{{ b.text }}</h3>
{% elif b.t == 'p' %}<p class="{{ b.style }}">{{ b.text }}</p>
{% elif b.t == 'ul' %}<ul>{% for i in b['items'] %}<li>{{ i }}</li>{% endfor %}</ul>
{% elif b.t == 'kv' %}<table class="kv">{% for r in b.rows %}<tr><th>{{ r[0] }}</th><td>{{ r[1] }}</td></tr>{% endfor %}</table>
{% elif b.t == 'table' %}<table><thead><tr>{% for c in b.head %}<th>{{ c }}</th>{% endfor %}</tr></thead><tbody>
{% for r in b.rows %}<tr>{% for c in r %}<td>{{ c }}</td>{% endfor %}</tr>
{% endfor %}</tbody></table>
{% endif %}
{% endfor %}
<footer class="doc">{{ doc.header }} · {{ mark }} · {{ confidential }}</footer>
</body>
</html>
"""


@lru_cache(maxsize=1)
def _html_template() -> Any:
    env = SandboxedEnvironment(autoescape=True, trim_blocks=True, lstrip_blocks=True)
    return env.from_string(_HTML)


def _numbered(doc: Document) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    blocks, toc, n = [], [], 0
    for b in doc.blocks:
        if b["t"] == "h1":
            n += 1
            b = {**b, "n": n}
            toc.append((n, b["text"]))
        blocks.append(b)
    return blocks, toc


def render_html(doc: Document) -> bytes:
    blocks, toc = _numbered(doc)
    html = _html_template().render(
        doc=doc,
        blocks=blocks,
        toc=toc,
        toc_title=t(doc.lang, "toc"),
        mark=t(doc.lang, "mark.final" if doc.final else "mark.draft"),
        confidential=t(doc.lang, "confidential"),
    )
    return str(html).encode("utf-8")


# --- PDF -------------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _fonts() -> tuple[str, str]:
    pdfmetrics.registerFont(TTFont("CA-Sans", str(FONT_DIR / "DejaVuSans.ttf")))
    pdfmetrics.registerFont(TTFont("CA-Sans-Bold", str(FONT_DIR / "DejaVuSans-Bold.ttf")))
    pdfmetrics.registerFontFamily(
        "CA-Sans",
        normal="CA-Sans",
        bold="CA-Sans-Bold",
        italic="CA-Sans",
        boldItalic="CA-Sans-Bold",
    )
    return "CA-Sans", "CA-Sans-Bold"


def _styles(profile: str | None = None) -> dict[str, ParagraphStyle]:
    regular, bold = _fonts()
    navy = colors.HexColor("#1f3a5f")
    base = ParagraphStyle("base", fontName=regular, fontSize=9.5, leading=13, alignment=TA_LEFT)
    if profile is not None:
        # PDF/A: every glyph from an embedded font (reportlab draws bullets in the
        # non-embedded Helvetica by default). Not applied to the Sprint 06 profile, so
        # versions approved before keep reproducing byte for byte.
        base.bulletFontName = regular
    return {
        "base": base,
        "title": ParagraphStyle(
            "title", parent=base, fontName=bold, fontSize=24, leading=30, textColor=navy
        ),
        "subtitle": ParagraphStyle(
            "subtitle", parent=base, fontSize=12, leading=16, textColor=colors.HexColor("#52606d")
        ),
        "h1": ParagraphStyle(
            "h1",
            parent=base,
            fontName=bold,
            fontSize=14,
            leading=18,
            textColor=navy,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "h2",
            parent=base,
            fontName=bold,
            fontSize=11.5,
            leading=15,
            textColor=colors.HexColor("#243b53"),
            spaceBefore=8,
            spaceAfter=4,
        ),
        "normal": base,
        "muted": ParagraphStyle(
            "muted", parent=base, fontSize=8.5, textColor=colors.HexColor("#52606d")
        ),
        "strong": ParagraphStyle("strong", parent=base, fontName=bold),
        "quote": ParagraphStyle("quote", parent=base, leftIndent=8, borderPadding=4),
        "warning": ParagraphStyle(
            "warning",
            parent=base,
            backColor=colors.HexColor("#fff8e1"),
            borderColor=colors.HexColor("#b7791f"),
            borderWidth=0.5,
            borderPadding=4,
            spaceBefore=4,
            spaceAfter=6,
        ),
        "cell": ParagraphStyle("cell", parent=base, fontSize=7.5, leading=9.5),
        "head": ParagraphStyle(
            "head", parent=base, fontName=bold, fontSize=7.5, leading=9.5, textColor=colors.white
        ),
        "kvkey": ParagraphStyle("kvkey", parent=base, fontName=bold, fontSize=8.5, leading=11),
        "kvval": ParagraphStyle("kvval", parent=base, fontSize=8.5, leading=11),
        "toc1": ParagraphStyle("toc1", parent=base, fontSize=10, leading=15),
        "bullet": ParagraphStyle("bullet", parent=base, leftIndent=12, bulletIndent=2),
    }


def _x(text: Any) -> str:
    """Escape a value for a reportlab Paragraph (markup is never interpreted)."""
    return escape(str(text)).replace("\n", "<br/>")


class _Heading(Paragraph):  # type: ignore[misc]
    def __init__(self, text: str, style: ParagraphStyle, level: int, key: str) -> None:
        super().__init__(_x(text), style)
        self.toc_level = level
        self.toc_text = text
        self.toc_key = key


def _make_canvas(doc: Document) -> type[rl_canvas.Canvas]:
    regular, bold = _fonts()
    mark = t(doc.lang, "mark.final" if doc.final else "mark.draft")
    confidential = t(doc.lang, "confidential")

    class NumberedCanvas(rl_canvas.Canvas):  # type: ignore[misc]
        """Two-pass page numbering ("page X of Y"), header, footer, DRAFT watermark."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._pages: list[dict[str, Any]] = []

        def showPage(self) -> None:  # noqa: N802 (reportlab API)
            self._pages.append(dict(self.__dict__))
            self._startPage()

        def save(self) -> None:
            total = len(self._pages)
            for state in self._pages:
                self.__dict__.update(state)
                self._decorate(total)
                super().showPage()
            super().save()

        def _decorate(self, total: int) -> None:
            width, height = A4
            self.saveState()
            if not doc.final:
                self.setFont(bold, 64)
                self.setFillColor(colors.Color(0.61, 0.11, 0.11, alpha=0.08))
                self.translate(width / 2, height / 2)
                self.rotate(45)
                self.drawCentredString(0, 0, mark)
                self.rotate(-45)
                self.translate(-width / 2, -height / 2)
            self.setFillColor(colors.HexColor("#52606d"))
            self.setFont(regular, 7.5)
            self.drawString(18 * mm, height - 12 * mm, doc.header)
            self.setFont(bold, 7.5)
            self.drawRightString(width - 18 * mm, height - 12 * mm, mark)
            self.setStrokeColor(colors.HexColor("#d9e2ec"))
            self.line(18 * mm, height - 13.5 * mm, width - 18 * mm, height - 13.5 * mm)
            self.line(18 * mm, 13.5 * mm, width - 18 * mm, 13.5 * mm)
            self.setFont(regular, 7.5)
            self.drawString(18 * mm, 9 * mm, confidential)
            self.drawCentredString(width / 2, 9 * mm, mark)
            self.drawRightString(
                width - 18 * mm, 9 * mm, t(doc.lang, "page", n=self._pageNumber, total=total)
            )
            self.restoreState()

    return NumberedCanvas


class _DocTemplate(BaseDocTemplate):  # type: ignore[misc]
    def __init__(self, buf: io.BytesIO, profile: str | None = None) -> None:
        # With a profile the canvas starts in the embedded font: reportlab otherwise
        # opens every page in Helvetica (not embedded), even though no text uses it.
        extra = {"initialFontName": _fonts()[0]} if profile else {}
        super().__init__(
            buf,
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=20 * mm,
            bottomMargin=20 * mm,
            title=PDF_TITLE,
            author="",
            subject="",
            creator="CYBERAUDIT PRO",
            keywords="",
            invariant=1,
            **extra,
        )
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="body")
        self.addPageTemplates([PageTemplate(id="page", frames=[frame])])

    def afterFlowable(self, flowable: Flowable) -> None:  # noqa: N802 (reportlab API)
        if isinstance(flowable, _Heading) and flowable.toc_level == 0:
            self.canv.bookmarkPage(flowable.toc_key)
            self.canv.addOutlineEntry(flowable.toc_text, flowable.toc_key, level=0)
            self.notify("TOCEntry", (0, _x(flowable.toc_text), self.page, flowable.toc_key))


def _table(
    block: dict[str, Any], width: float, st: dict[str, ParagraphStyle], profile: str | None
) -> LongTable:
    head = [Paragraph(_x(c), st["head"]) for c in block["head"]]
    rows = [[Paragraph(_x(c), st["cell"]) for c in r] for r in block["rows"]]
    weights = block.get("widths") or [1.0] * len(head)
    total = sum(weights)
    widths = [width * w / total for w in weights]
    tbl = LongTable([head, *rows], colWidths=widths, repeatRows=1, splitByRow=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3a5f")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bcccdc")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return _embedded_cell_font(tbl, profile)


def _kv(
    block: dict[str, Any], width: float, st: dict[str, ParagraphStyle], profile: str | None
) -> LongTable:
    rows = [
        [Paragraph(_x(a), st["kvkey"]), Paragraph(_x(b), st["kvval"])] for a, b in block["rows"]
    ]
    tbl = LongTable(rows, colWidths=[width * 0.32, width * 0.68], splitByRow=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f0f4f8")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#bcccdc")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    return _embedded_cell_font(tbl, profile)


def _embedded_cell_font(tbl: LongTable, profile: str | None) -> LongTable:
    """PDF/A: reportlab selects the cell font (Helvetica by default, not embedded) for
    every cell, even when the cell holds a Paragraph with its own font. Only for a
    profile, so the Sprint 06 output stays byte-identical."""
    if profile is not None:
        tbl.setStyle(TableStyle([("FONTNAME", (0, 0), (-1, -1), _fonts()[0])]))
    return tbl


def render_pdf(doc: Document, profile: str | None = None) -> bytes:
    """Render the PDF. ``profile=None`` is the Sprint 06 output (versions approved
    before Sprint 06.1); a profile (``pdfa.PROFILE``) gives the input of ``to_pdfa``."""
    st = _styles(profile)
    buf = io.BytesIO()
    tpl = _DocTemplate(buf, profile)
    width = tpl.width
    mark = t(doc.lang, "mark.final" if doc.final else "mark.draft")
    story: list[Flowable] = [
        Spacer(1, 30 * mm),
        Paragraph(_x(doc.title), st["title"]),
        Spacer(1, 4 * mm),
        Paragraph(_x(doc.subtitle), st["subtitle"]),
        Spacer(1, 6 * mm),
        Paragraph(_x(mark), st["strong"]),
        Spacer(1, 10 * mm),
        Paragraph(_x(t(doc.lang, "toc")), st["h1"]),
    ]
    toc = TableOfContents()
    toc.levelStyles = [st["toc1"]]
    if profile is not None:  # PDF/A: the TOC table's cell font must be embedded too
        toc.tableStyle = TableStyle(
            [*toc.tableStyle.getCommands(), ("FONTNAME", (0, 0), (-1, -1), _fonts()[0])]
        )
    story += [toc, PageBreak()]
    n = 0
    for b in doc.blocks:
        kind = b["t"]
        if kind == "h1":
            n += 1
            story.append(_Heading(b["text"], st["h1"], 0, f"s{n}"))
        elif kind == "h2":
            story.append(KeepTogether([_Heading(b["text"], st["h2"], 1, f"s{n}h")]))
        elif kind == "p":
            story.append(Paragraph(_x(b["text"]), st.get(b["style"], st["normal"])))
            story.append(Spacer(1, 2 * mm))
        elif kind == "ul":
            for item in b["items"]:
                story.append(Paragraph(_x(item), st["bullet"], bulletText="•"))
            story.append(Spacer(1, 2 * mm))
        elif kind == "kv":
            story += [_kv(b, width, st, profile), Spacer(1, 3 * mm)]
        elif kind == "table":
            story += [_table(b, width, st, profile), Spacer(1, 3 * mm)]
    tpl.multiBuild(story, canvasmaker=_make_canvas(doc))
    return buf.getvalue()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
