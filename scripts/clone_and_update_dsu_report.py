"""
Clone the exact university template (`project reportnew.docx`) and update its
front matter and Chapters 1–8 + References for:
  SOWMYA R (SCA25MCA137) — Under the guidance of MS. PADMAGEETHA BG

Strict preservation of:
- Embedded Dayananda Sagar University logo (word/media/image1.png, rId8)
- Page setup, A4 dimensions, margins, 3pt black page borders (pgBorders), footer1.xml
- Typography (Times New Roman 18pt/14pt/12pt), styles.xml, numbering.xml, theme1.xml
- Native table borders, cell margins, alignments, and IEEE emphasis references

Output:
  docs/NexusTrace_Project_Report_Sowmya_R.docx
"""

from copy import deepcopy
from io import BytesIO
from pathlib import Path
import re
import struct
import xml.etree.ElementTree as ET
import zipfile

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch


ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_DOCX = Path(
    r"C:\Users\Sowmya\.gemini\antigravity\brain\12f4cee1-6c91-4681-8479-503817f48533\.user_uploaded\media_1796910099075_f0901d87.docx"
)
OUTPUT_DOCX = ROOT / "docs" / "NexusTrace_Project_Report_Sowmya_R.docx"

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
W14_NS = "http://schemas.microsoft.com/office/word/2010/wordml"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
PIC_NS = "http://schemas.openxmlformats.org/drawingml/2006/picture"
XML_NS = "http://www.w3.org/XML/1998/namespace"

W = f"{{{W_NS}}}"
W14 = f"{{{W14_NS}}}"
R = f"{{{R_NS}}}"
WP = f"{{{WP_NS}}}"
A = f"{{{A_NS}}}"
PIC = f"{{{PIC_NS}}}"

PROJECT_TITLE = "NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM"
CANDIDATE_NAME = "SOWMYA R"
CANDIDATE_ROLL = "SCA25MCA137"
GUIDE_NAME = "MS. PADMAGEETHA BG"


def _read_code(rel_path, start_line, end_line):
    lines = (ROOT / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
    return "\n".join(lines[max(0, start_line - 1):min(len(lines), end_line)])


def _png_size(png_bytes):
    if png_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        return struct.unpack(">II", png_bytes[16:24])
    return (1200, 700)


def _render_architecture_png():
    """Generate a crisp 300-DPI 3-layer architecture diagram for Chapter 4."""
    fig, ax = plt.subplots(figsize=(9.5, 5.2), dpi=220)
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 6.2)
    ax.axis("off")
    fig.patch.set_facecolor("#FFFFFF")

    def box(x, y, w, h, title, items, edge="#0F4761", fill="#F1F5F9", title_bg="#0F4761"):
        rect = FancyBboxPatch(
            (x, y), w, h, boxstyle="round,pad=0.06,rounding_size=0.12",
            linewidth=1.4, edgecolor=edge, facecolor=fill
        )
        ax.add_patch(rect)
        hdr = FancyBboxPatch(
            (x, y + h - 0.42), w, 0.42, boxstyle="round,pad=0.06,rounding_size=0.08",
            linewidth=0, facecolor=title_bg
        )
        ax.add_patch(hdr)
        ax.text(x + w / 2, y + h - 0.21, title, color="white", fontsize=9.5, fontweight="bold", ha="center", va="center", family="DejaVu Sans")
        body_y = y + h - 0.65
        for line in items:
            ax.text(x + 0.16, body_y, line, color="#0F172A", fontsize=8.0, ha="left", va="top", family="DejaVu Sans")
            body_y -= 0.27

    ax.text(5.0, 5.95, "NexusTrace 3-Layer Digital Forensic Architecture", fontsize=12, fontweight="bold", ha="center", va="center", color="#0F172A")

    # Presentation Layer
    box(
        0.35, 4.25, 9.3, 1.35,
        "1. PRESENTATION LAYER  (templates/dashboard.html  |  static/js/dashboard.js)",
        [
            "Dark-Mode Cyber SPA (#070b14): Overview KPIs | Incident Storylines | Record Processing | Analytics & Graphs | Anomaly Triage",
            "Interactive Controls: Threshold Slider (0.15-0.90) | Slide-Over Inspector Drawer | AI Copilot Chat | CSV/JSON/PDF Upload + Append",
            "Visualization & Export: Chart.js 4.4.3 (Pulse, Timeline, Source Doughnut, Category Bar) | ReportLab PDF View/Download | JSON Bundle",
        ],
        edge="#0284C7", fill="#F0F9FF", title_bg="#0369A1"
    )

    # Application Layer (Flask + Analytical Modules)
    box(
        0.35, 1.78, 9.3, 2.05,
        "2. APPLICATION & INTELLIGENCE LAYER  (app.py  |  modules/*)",
        [
            "Controller (app.py): /api/analyze, /api/analyze-sample, /api/analyze-teacher-demo, /api/ai-copilot, /export/report, _sanitize_json()",
            "Ingestion & Ontology: evidence_engine.py (CSV/JSON/PDF + SHA-256 + Aliases)  ->  forensic_ontology.py (Roles & Anti-Forensics)",
            "Correlation & Chains: correlation_engine.py (Hawkes Decay + searchsorted)  ->  incident_reconstruction.py (2-to-8-Hop Chains)",
            "Graph & XAI / AI: provenance_graph.py (PageRank Storylines + Dual Hypothesis) | anomaly_detection.py (13-Feat IF + LOF + MAD)",
            "AI & PDF Export: ai_forensic_copilot.py (Markov Surprisal + TF-IDF/LSA + MLP) | report_generator.py (Multi-Section ReportLab PDF)",
        ],
        edge="#6D28D9", fill="#F5F3FF", title_bg="#5B21B6"
    )

    # Data Layer
    box(
        0.35, 0.22, 9.3, 1.15,
        "3. DATA & PERSISTENCE LAYER  (data/  |  reports/  |  modules/evidence_integrator.py)",
        [
            "Datasets: NexusTrace_NIST_demo_sample.csv (914 rows) | NexusTrace_Teacher_Demo_Case.csv (32 rows) | User Uploads (<= 100 MB)",
            "Artifacts: reports/cases/<case_id>.json (RFC-8259) | reports/evaluation/ Benchmarks | SQLite3 Disk Sort (1.9M-Row Offline Scale)",
        ],
        edge="#0F766E", fill="#F0FDFA", title_bg="#115E59"
    )

    # Bidirectional Arrows
    for y_top, y_bot, label in [(4.22, 3.88, "HTTP REST / JSON"), (1.75, 1.42, "pandas / JSON / SQLite")]:
        ax.annotate("", xy=(5.0, y_bot), xytext=(5.0, y_top), arrowprops=dict(arrowstyle="<->", lw=1.6, color="#334155"))
        ax.text(5.15, (y_top + y_bot) / 2, label, fontsize=8.0, color="#334155", va="center", fontweight="bold")

    buf = BytesIO()
    plt.tight_layout(pad=0.3)
    fig.savefig(buf, format="png", dpi=220)
    plt.close(fig)
    return buf.getvalue()


def _set_single_run_text(p_el, text, strip_breaks=True):
    """Replace runs inside p_el while preserving pPr and run[0]'s exact rPr."""
    r_list = p_el.findall(f"{W}r")
    template_rPr = None
    for r in r_list:
        rPr = r.find(f"{W}rPr")
        if rPr is not None and template_rPr is None:
            template_rPr = deepcopy(rPr)
    for child in list(p_el):
        tag = child.tag.split("}")[-1]
        if tag in ("r", "bookmarkStart", "bookmarkEnd", "hyperlink"):
            p_el.remove(child)
    new_r = ET.Element(f"{W}r")
    if template_rPr is not None:
        # Remove lastRenderedPageBreak-only artifacts, keep styling
        new_r.append(template_rPr)
    t_el = ET.SubElement(new_r, f"{W}t")
    if text.startswith(" ") or text.endswith(" "):
        t_el.set(f"{{{XML_NS}}}space", "preserve")
    t_el.text = text
    p_el.append(new_r)


def _clear_runs_append(p_el, segments):
    """
    Populate p_el with multiple (text, base_rPr) segments, preserving pPr.
    """
    for child in list(p_el):
        if child.tag in (f"{W}r", f"{W}bookmarkStart", f"{W}bookmarkEnd"):
            p_el.remove(child)
    for txt, rPr in segments:
        r_el = ET.SubElement(p_el, f"{W}r")
        if rPr is not None:
            r_el.append(deepcopy(rPr))
        t_el = ET.SubElement(r_el, f"{W}t")
        if txt.startswith(" ") or txt.endswith(" ") or "  " in txt:
            t_el.set(f"{{{XML_NS}}}space", "preserve")
        t_el.text = txt


def _clone_heading(proto, text, bm_id, bm_name, page_break=False):
    p = deepcopy(proto)
    # Remove any embedded drawing from prototype (e.g. [592] had an image)
    pPr = p.find(f"{W}pPr")
    base_rPr = None
    for r in p.findall(f"{W}r"):
        if r.find(f"{W}drawing") is None and r.find(f"{W}t") is not None:
            rPr = r.find(f"{W}rPr")
            if rPr is not None:
                base_rPr = deepcopy(rPr)
            break
    for child in list(p):
        if child.tag != f"{W}pPr":
            p.remove(child)
    if bm_name:
        bs = ET.SubElement(p, f"{W}bookmarkStart")
        bs.set(f"{W}id", str(bm_id))
        bs.set(f"{W}name", bm_name)
    if page_break:
        br_r = ET.SubElement(p, f"{W}r")
        br = ET.SubElement(br_r, f"{W}br")
        br.set(f"{W}type", "page")
    r_el = ET.SubElement(p, f"{W}r")
    if base_rPr is not None:
        r_el.append(base_rPr)
    t_el = ET.SubElement(r_el, f"{W}t")
    if text.startswith(" ") or text.endswith(" "):
        t_el.set(f"{{{XML_NS}}}space", "preserve")
    t_el.text = text
    if bm_name:
        be = ET.SubElement(p, f"{W}bookmarkEnd")
        be.set(f"{W}id", str(bm_id))
    return p


def _clone_para(proto, text, bold_prefix=None, bold_rPr=None, regular_rPr=None):
    p = deepcopy(proto)
    for child in list(p):
        if child.tag != f"{W}pPr":
            p.remove(child)
    # Grab default rPr from proto if not given
    if regular_rPr is None:
        r0 = proto.find(f"{W}r")
        if r0 is not None and r0.find(f"{W}rPr") is not None:
            regular_rPr = r0.find(f"{W}rPr")
    if bold_prefix and bold_rPr is not None:
        r_b = ET.SubElement(p, f"{W}r")
        r_b.append(deepcopy(bold_rPr))
        tb = ET.SubElement(r_b, f"{W}t")
        if bold_prefix.startswith(" ") or bold_prefix.endswith(" "):
            tb.set(f"{{{XML_NS}}}space", "preserve")
        tb.text = bold_prefix
    r_el = ET.SubElement(p, f"{W}r")
    if regular_rPr is not None:
        r_el.append(deepcopy(regular_rPr))
    t_el = ET.SubElement(r_el, f"{W}t")
    if text.startswith(" ") or text.endswith(" "):
        t_el.set(f"{{{XML_NS}}}space", "preserve")
    t_el.text = text
    return p


def _clone_table(proto_tbl, headers, rows, col_widths_dxa):
    """Clone exact borders/cellMargins/styles from proto_tbl and populate rows."""
    tbl = deepcopy(proto_tbl)
    old_rows = tbl.findall(f"{W}tr")
    hdr_row_proto = deepcopy(old_rows[0])
    body_row_proto = deepcopy(old_rows[1]) if len(old_rows) > 1 else deepcopy(old_rows[0])

    # Update tblGrid
    grid = tbl.find(f"{W}tblGrid")
    if grid is not None:
        for child in list(grid):
            grid.remove(child)
        for w in col_widths_dxa:
            gc = ET.SubElement(grid, f"{W}gridCol")
            gc.set(f"{W}w", str(w))

    # Update tblW to fixed total width
    tblPr = tbl.find(f"{W}tblPr")
    if tblPr is not None:
        tblW = tblPr.find(f"{W}tblW")
        if tblW is not None:
            tblW.set(f"{W}w", str(sum(col_widths_dxa)))
            tblW.set(f"{W}type", "dxa")

    for r in old_rows:
        tbl.remove(r)

    def make_row(row_proto, values, is_header=False):
        tr = deepcopy(row_proto)
        old_tcs = tr.findall(f"{W}tc")
        tc_proto = deepcopy(old_tcs[-1])
        for tc in old_tcs:
            tr.remove(tc)
        for col_i, val in enumerate(values):
            tc = deepcopy(tc_proto)
            tcPr = tc.find(f"{W}tcPr")
            if tcPr is not None:
                gs = tcPr.find(f"{W}gridSpan")
                if gs is not None:
                    tcPr.remove(gs)
                tcW = tcPr.find(f"{W}tcW")
                if tcW is not None:
                    tcW.set(f"{W}w", str(col_widths_dxa[col_i]))
                    tcW.set(f"{W}type", "dxa")
                # Ensure visible borders even if row_proto skipped tcBorders
                if tcPr.find(f"{W}shd") is not None:
                    tcPr.remove(tcPr.find(f"{W}shd"))
                if is_header:
                    shd = ET.SubElement(tcPr, f"{W}shd")
                    shd.set(f"{W}val", "clear")
                    shd.set(f"{W}color", "auto")
                    shd.set(f"{W}fill", "EFF6FF")
            p_cell = tc.find(f"{W}p")
            if p_cell is None:
                p_cell = ET.SubElement(tc, f"{W}p")
            # Set centered header or left-aligned body cleanly keeping ListParagraph / Times New Roman
            pPr = p_cell.find(f"{W}pPr")
            if pPr is not None:
                jc = pPr.find(f"{W}jc")
                if is_header:
                    if jc is None:
                        jc = ET.SubElement(pPr, f"{W}jc")
                    jc.set(f"{W}val", "center")
                else:
                    if jc is None:
                        jc = ET.SubElement(pPr, f"{W}jc")
                    jc.set(f"{W}val", "left")
            for child in list(p_cell):
                if child.tag != f"{W}pPr":
                    p_cell.remove(child)
            r_cell = ET.SubElement(p_cell, f"{W}r")
            rPr_c = ET.SubElement(r_cell, f"{W}rPr")
            rF = ET.SubElement(rPr_c, f"{W}rFonts")
            rF.set(f"{W}ascii", "Times New Roman")
            rF.set(f"{W}hAnsi", "Times New Roman")
            rF.set(f"{W}cs", "Times New Roman")
            if is_header:
                ET.SubElement(rPr_c, f"{W}b")
                ET.SubElement(rPr_c, f"{W}bCs")
            sz = ET.SubElement(rPr_c, f"{W}sz")
            sz.set(f"{W}val", "22" if len(values) >= 5 else "24")
            szCs = ET.SubElement(rPr_c, f"{W}szCs")
            szCs.set(f"{W}val", "22" if len(values) >= 5 else "24")
            t_c = ET.SubElement(r_cell, f"{W}t")
            t_c.set(f"{{{XML_NS}}}space", "preserve")
            t_c.text = str(val)
            tr.append(tc)
        return tr

    tbl.append(make_row(hdr_row_proto, headers, is_header=True))
    for row_vals in rows:
        tbl.append(make_row(body_row_proto, row_vals, is_header=False))
    return tbl


def _make_code_table(proto_tbl, code_text, caption=None):
    """Render clean monospace code inside a single-cell bordered table matching template width."""
    tbl = deepcopy(proto_tbl)
    for r in tbl.findall(f"{W}tr"):
        tbl.remove(r)
    grid = tbl.find(f"{W}tblGrid")
    if grid is not None:
        for c in list(grid):
            grid.remove(c)
        gc = ET.SubElement(grid, f"{W}gridCol")
        gc.set(f"{W}w", "9350")
    tblPr = tbl.find(f"{W}tblPr")
    if tblPr is not None:
        tblW = tblPr.find(f"{W}tblW")
        if tblW is not None:
            tblW.set(f"{W}w", "9350")
            tblW.set(f"{W}type", "dxa")

    tr = ET.SubElement(tbl, f"{W}tr")
    tc = ET.SubElement(tr, f"{W}tc")
    tcPr = ET.SubElement(tc, f"{W}tcPr")
    tcW = ET.SubElement(tcPr, f"{W}tcW")
    tcW.set(f"{W}w", "9350")
    tcW.set(f"{W}type", "dxa")
    shd = ET.SubElement(tcPr, f"{W}shd")
    shd.set(f"{W}val", "clear")
    shd.set(f"{W}color", "auto")
    shd.set(f"{W}fill", "F8FAFC")
    mar = ET.SubElement(tcPr, f"{W}tcMar")
    for side, val in [("top", "100"), ("bottom", "100"), ("left", "140"), ("right", "140")]:
        s = ET.SubElement(mar, f"{W}{side}")
        s.set(f"{W}w", val)
        s.set(f"{W}type", "dxa")

    for line in code_text.splitlines():
        p = ET.SubElement(tc, f"{W}p")
        pPr = ET.SubElement(p, f"{W}pPr")
        sp = ET.SubElement(pPr, f"{W}spacing")
        sp.set(f"{W}before", "0")
        sp.set(f"{W}after", "0")
        sp.set(f"{W}line", "220")
        sp.set(f"{W}lineRule", "auto")
        r_el = ET.SubElement(p, f"{W}r")
        rPr = ET.SubElement(r_el, f"{W}rPr")
        rf = ET.SubElement(rPr, f"{W}rFonts")
        rf.set(f"{W}ascii", "Consolas")
        rf.set(f"{W}hAnsi", "Consolas")
        rf.set(f"{W}cs", "Consolas")
        col = ET.SubElement(rPr, f"{W}color")
        col.set(f"{W}val", "1E293B")
        sz = ET.SubElement(rPr, f"{W}sz")
        sz.set(f"{W}val", "17")
        szCs = ET.SubElement(rPr, f"{W}szCs")
        szCs.set(f"{W}val", "17")
        t = ET.SubElement(r_el, f"{W}t")
        t.set(f"{{{XML_NS}}}space", "preserve")
        t.text = line if line else " "
    return tbl


def _make_inline_image_p(rid, png_bytes, width_in=5.8, doc_pr_id=500, name="Figure"):
    """Build centered paragraph with wp:inline drawing referencing an embedded media rel."""
    px_w, px_h = _png_size(png_bytes)
    cx = int(width_in * 914400)
    cy = int(cx * (px_h / max(1, px_w)))

    p = ET.Element(f"{W}p")
    pPr = ET.SubElement(p, f"{W}pPr")
    jc = ET.SubElement(pPr, f"{W}jc")
    jc.set(f"{W}val", "center")
    sp = ET.SubElement(pPr, f"{W}spacing")
    sp.set(f"{W}before", "120")
    sp.set(f"{W}after", "80")

    r_el = ET.SubElement(p, f"{W}r")
    rPr = ET.SubElement(r_el, f"{W}rPr")
    ET.SubElement(rPr, f"{W}noProof")
    drw = ET.SubElement(r_el, f"{W}drawing")
    inl = ET.SubElement(drw, f"{WP}inline")
    for attr in ("distT", "distB", "distL", "distR"):
        inl.set(attr, "0")
    ext = ET.SubElement(inl, f"{WP}extent")
    ext.set("cx", str(cx))
    ext.set("cy", str(cy))
    eff = ET.SubElement(inl, f"{WP}effectExtent")
    for attr in ("l", "t", "r", "b"):
        eff.set(attr, "0")
    dpr = ET.SubElement(inl, f"{WP}docPr")
    dpr.set("id", str(doc_pr_id))
    dpr.set("name", name)
    cfr = ET.SubElement(inl, f"{WP}cNvGraphicFramePr")
    locks = ET.SubElement(cfr, f"{A}graphicFrameLocks")
    locks.set("noChangeAspect", "1")
    gr = ET.SubElement(inl, f"{A}graphic")
    gd = ET.SubElement(gr, f"{A}graphicData")
    gd.set("uri", PIC_NS)
    pic = ET.SubElement(gd, f"{PIC}pic")
    nv = ET.SubElement(pic, f"{PIC}nvPicPr")
    cnv = ET.SubElement(nv, f"{PIC}cNvPr")
    cnv.set("id", str(doc_pr_id))
    cnv.set("name", name)
    ET.SubElement(nv, f"{PIC}cNvPicPr")
    bf = ET.SubElement(pic, f"{PIC}blipFill")
    blip = ET.SubElement(bf, f"{A}blip")
    blip.set(f"{R}embed", rid)
    stretch = ET.SubElement(bf, f"{A}stretch")
    ET.SubElement(stretch, f"{A}fillRect")
    spPr = ET.SubElement(pic, f"{PIC}spPr")
    xfrm = ET.SubElement(spPr, f"{A}xfrm")
    off = ET.SubElement(xfrm, f"{A}off")
    off.set("x", "0")
    off.set("y", "0")
    ext2 = ET.SubElement(xfrm, f"{A}ext")
    ext2.set("cx", str(cx))
    ext2.set("cy", str(cy))
    pg = ET.SubElement(spPr, f"{A}prstGeom")
    pg.set("prst", "rect")
    ET.SubElement(pg, f"{A}avLst")
    return p


def _make_ref_para(proto_ref, prefix, italic_title, suffix):
    """Clone template IEEE reference formatting with Emphasis style on title."""
    p = deepcopy(proto_ref)
    for child in list(p):
        if child.tag != f"{W}pPr":
            p.remove(child)
    r1 = ET.SubElement(p, f"{W}r")
    t1 = ET.SubElement(r1, f"{W}t")
    t1.set(f"{{{XML_NS}}}space", "preserve")
    t1.text = prefix

    r2 = ET.SubElement(p, f"{W}r")
    rPr2 = ET.SubElement(r2, f"{W}rPr")
    rs = ET.SubElement(rPr2, f"{W}rStyle")
    rs.set(f"{W}val", "Emphasis")
    t2 = ET.SubElement(r2, f"{W}t")
    t2.set(f"{{{XML_NS}}}space", "preserve")
    t2.text = italic_title

    r3 = ET.SubElement(p, f"{W}r")
    t3 = ET.SubElement(r3, f"{W}t")
    t3.set(f"{{{XML_NS}}}space", "preserve")
    t3.text = suffix
    return p


def _update_toc_sdt(sdt_el, toc_items):
    """
    Update cached TOC paragraphs inside the template <w:sdt> while preserving
    TOCHeading, TOC1/TOC2/TOC3 styles, dot leaders, and hyperlink anchors.
    """
    sdt_content = sdt_el.find(f"{W}sdtContent")
    if sdt_content is None:
        return
    all_ps = sdt_content.findall(f"{W}p")
    # Grab templates for TOC1, TOC2, TOC3 from existing TOC paragraphs
    toc_protos = {}
    first_fld_begin = None
    last_fld_end = None
    for p in all_ps:
        pPr = p.find(f"{W}pPr")
        st = pPr.find(f"{W}pStyle").attrib.get(f"{W}val") if (pPr is not None and pPr.find(f"{W}pStyle") is not None) else ""
        if st in ("TOC1", "TOC2", "TOC3") and st not in toc_protos:
            toc_protos[st] = deepcopy(p)
        if first_fld_begin is None and p.find(f".//{W}fldChar[@{W}fldCharType='begin']") is not None:
            first_fld_begin = p

    # Keep index 0 ('TABLE OF CONTENTS' heading) and rebuild entries cleanly
    title_p = deepcopy(all_ps[0])
    # Extract clean hyperlink run template from TOC1/2/3
    for p in list(all_ps):
        sdt_content.remove(p)
    sdt_content.append(title_p)

    # First TOC entry carries the Word TOC field begin/separate markers cleanly
    for idx, (level_style, label, anchor, pg_str) in enumerate(toc_items):
        proto = toc_protos.get(level_style, toc_protos["TOC2"])
        p = deepcopy(proto)
        for child in list(p):
            if child.tag != f"{W}pPr":
                p.remove(child)
        # Preserve original tab stop in pPr if present; update it
        if idx == 0:
            for ft, instr in [("begin", None), (None, ' TOC \\o "1-3" \\h \\z \\u '), ("separate", None)]:
                r_f = ET.SubElement(p, f"{W}r")
                if ft:
                    fc = ET.SubElement(r_f, f"{W}fldChar")
                    fc.set(f"{W}fldCharType", ft)
                else:
                    it = ET.SubElement(r_f, f"{W}instrText")
                    it.set(f"{{{XML_NS}}}space", "preserve")
                    it.text = instr

        hl = ET.SubElement(p, f"{W}hyperlink")
        hl.set(f"{W}anchor", anchor)
        hl.set(f"{W}history", "1")

        # Label run
        r_lbl = ET.SubElement(hl, f"{W}r")
        rPr_l = ET.SubElement(r_lbl, f"{W}rPr")
        rf_l = ET.SubElement(rPr_l, f"{W}rFonts")
        rf_l.set(f"{W}ascii", "Times New Roman")
        rf_l.set(f"{W}hAnsi", "Times New Roman")
        rf_l.set(f"{W}cs", "Times New Roman")
        if level_style == "TOC1":
            ET.SubElement(rPr_l, f"{W}b")
        sz_l = ET.SubElement(rPr_l, f"{W}sz")
        sz_l.set(f"{W}val", "24" if level_style == "TOC1" else "22")
        t_l = ET.SubElement(r_lbl, f"{W}t")
        t_l.set(f"{{{XML_NS}}}space", "preserve")
        t_l.text = label

        # Tab
        r_tab = ET.SubElement(hl, f"{W}r")
        ET.SubElement(r_tab, f"{W}tab")

        # Page ref string (updated automatically if Word refreshes fields)
        r_pg = ET.SubElement(hl, f"{W}r")
        rPr_p = ET.SubElement(r_pg, f"{W}rPr")
        rf_p = ET.SubElement(rPr_p, f"{W}rFonts")
        rf_p.set(f"{W}ascii", "Times New Roman")
        rf_p.set(f"{W}hAnsi", "Times New Roman")
        rf_p.set(f"{W}cs", "Times New Roman")
        sz_p = ET.SubElement(rPr_p, f"{W}sz")
        sz_p.set(f"{W}val", "22")
        t_p = ET.SubElement(r_pg, f"{W}t")
        t_p.text = pg_str

        sdt_content.append(p)

    # Closing TOC field end paragraph
    p_end = ET.SubElement(sdt_content, f"{W}p")
    r_end = ET.SubElement(p_end, f"{W}r")
    fc_end = ET.SubElement(r_end, f"{W}fldChar")
    fc_end.set(f"{W}fldCharType", "end")


def main():
    if not TEMPLATE_DOCX.exists():
        raise FileNotFoundError(f"Template not found: {TEMPLATE_DOCX}")

    with zipfile.ZipFile(TEMPLATE_DOCX, "r") as zin:
        doc_bytes = zin.read("word/document.xml")
        doc_str = doc_bytes.decode("utf-8")
        rels_bytes = zin.read("word/_rels/document.xml.rels")
        settings_bytes = zin.read("word/settings.xml")
        other_entries = {
            name: zin.read(name)
            for name in zin.namelist()
            if name not in ("word/document.xml", "word/_rels/document.xml.rels", "word/settings.xml")
            and not (name.startswith("word/media/image") and name != "word/media/image1.png")
        }

    # Register EVERY namespace declaration across the entire original document.xml before parsing
    doc_open_match = re.search(r"<w:document[^>]+>", doc_str)
    doc_open_tag = doc_open_match.group(0)
    seen_uris = set()
    for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9]+)="([^"]+)"', doc_str):
        if uri not in seen_uris:
            ET.register_namespace(prefix, uri)
            seen_uris.add(uri)
    for prefix, uri in [("a", A_NS), ("pic", PIC_NS)]:
        if uri not in seen_uris:
            ET.register_namespace(prefix, uri)
            seen_uris.add(uri)

    root = ET.fromstring(doc_bytes)
    body = root.find(f"{W}body")

    # ------------------------------------------------------------
    # 1. SNAPSHOT PROTOTYPES FROM ORIGINAL TEMPLATE BEFORE EDITS
    # ------------------------------------------------------------
    proto_h1_first = deepcopy(body[98])   # Chapter 1 (no extra br)
    proto_h1_break = deepcopy(body[196])  # Chapter 2..8 & References
    proto_h2 = deepcopy(body[99])         # Heading2
    proto_h3 = deepcopy(body[105])        # Heading3
    proto_p = deepcopy(body[100])         # ListParagraph justified 1.5
    proto_sub = deepcopy(body[154])       # Bold ListParagraph subheading (FR-1: ...)
    proto_bullet_bold = deepcopy(body[119])  # Bullet with bold phrase + regular
    proto_caption = deepcopy(body[500])   # Table / Figure label
    proto_tbl_2 = deepcopy(body[501])     # 2-col bordered table
    proto_tbl_3 = deepcopy(body[275])     # 3-col bordered table
    proto_tbl_5 = deepcopy(body[648])     # 5-col bordered table
    proto_ref = deepcopy(body[854])       # NormalWeb + Emphasis title
    sect_pr = deepcopy(body[-1])          # A4 page borders, margins & footer link!

    # Extract normal & bold rPr from prototypes
    norm_rPr = proto_p.find(f"{W}r/{W}rPr")
    bold_rPr = proto_sub.find(f"{W}r/{W}rPr")

    # ------------------------------------------------------------
    # 2. SURGICAL FRONT MATTER EDITS (PRESERVE ALL RUN STYLES & DSU LOGO)
    # ------------------------------------------------------------
    # Title page:
    # [014] Project title
    _set_single_run_text(body[14], PROJECT_TITLE)
    # [032] Month Year -> DECEMBER 2026
    r0_date_rPr = body[32].find(f"{W}r/{W}rPr")
    _clear_runs_append(body[32], [("DECEMBER 2026", r0_date_rPr)])

    # Bonafide Certificate [043]
    r0_cert_rPr = body[43].find(f"{W}r/{W}rPr")
    _clear_runs_append(
        body[43],
        [
            (
                f"This is to certify that the project titled “{PROJECT_TITLE}” "
                f"is a bonafide record of the work undertaken by {CANDIDATE_NAME} ({CANDIDATE_ROLL}) "
                f"in partial fulfillment of the requirements for the award of the Master of Computer Applications "
                f"degree at the School of Computer Applications, Dayananda Sagar University, Bengaluru, "
                f"during the academic year 2025-2026.",
                r0_cert_rPr,
            )
        ],
    )

    # Declaration [065] (preserving bold emphasis runs!)
    decl_runs = body[65].findall(f"{W}r")
    decl_reg_rPr = decl_runs[0].find(f"{W}rPr")
    decl_bold_rPr = decl_runs[7].find(f"{W}rPr")
    _clear_runs_append(
        body[65],
        [
            (f"I, {CANDIDATE_NAME} ({CANDIDATE_ROLL}), a student of the ", decl_reg_rPr),
            ("Master of Computer Applications", decl_bold_rPr),
            (" program at the ", decl_reg_rPr),
            ("School of Computer Applications, Dayananda Sagar University", decl_bold_rPr),
            (", hereby declare that this project, titled “", decl_reg_rPr),
            (PROJECT_TITLE, decl_bold_rPr),
            ("”, is the result of my independent work carried out under the supervision of ", decl_reg_rPr),
            (GUIDE_NAME, decl_bold_rPr),
            (".", decl_reg_rPr),
        ],
    )

    # Declaration guide certification [072]
    guide_cert_rPr = body[72].find(f"{W}r/{W}rPr")
    _clear_runs_append(
        body[72],
        [
            (
                f"This is to certify that the project work submitted by {CANDIDATE_NAME} ({CANDIDATE_ROLL}) "
                f"has been carried out under my guidance, and the declaration made by the candidate is true to the best of my knowledge.",
                guide_cert_rPr,
            )
        ],
    )

    # Acknowledgement [083] (replace Mr./Ms. X placeholder with Ms. Padmageetha BG, Assistant Professor)
    ack_guide_rPr = body[83].find(f"{W}r/{W}rPr")
    _clear_runs_append(
        body[83],
        [
            (
                "I am deeply indebted to my guide, Ms. Padmageetha BG, Assistant Professor, "
                "School of Computer Applications, Dayananda Sagar University, for her continuous support, "
                "necessary advice, and invaluable guidance, which played a significant role in shaping the "
                "outcome of my project. Her mentorship has been a guiding light throughout this journey.",
                ack_guide_rPr,
            )
        ],
    )

    # Acknowledgement signature [089] & [090] -> SOLO SOWMYA R / SCA25MCA137
    for idx_sig, val_sig in [(89, CANDIDATE_NAME), (90, CANDIDATE_ROLL)]:
        p_sig = body[idx_sig]
        sig_rPr = p_sig.find(f"{W}r/{W}rPr")
        pPr_sig = p_sig.find(f"{W}pPr")
        if pPr_sig is not None:
            jc_sig = pPr_sig.find(f"{W}jc")
            if jc_sig is None:
                jc_sig = ET.SubElement(pPr_sig, f"{W}jc")
            jc_sig.set(f"{W}val", "right")
        _clear_runs_append(p_sig, [(val_sig, sig_rPr)])

    # Remove teammates [023] and [025] from Title Page (remove higher index first!)
    for rm_idx in (25, 23):
        body.remove(body[rm_idx])

    # Because 2 elements before 95 were removed, locate sdt [idx 93] & everything after it cleanly
    sdt_pos = None
    for i, el in enumerate(body):
        if el.tag == f"{W}sdt":
            sdt_pos = i
            break
    sdt_el = body[sdt_pos]
    # Keep front matter up through page-break paragraph immediately after sdt_el
    keep_until = sdt_pos + 1
    if body[keep_until].tag == f"{W}p":
        keep_until += 1
    # Remove old body content from keep_until .. end (including old sectPr; re-append cloned sect_pr at end)
    for el in list(body)[keep_until:]:
        body.remove(el)

    # ------------------------------------------------------------
    # 3. BUILD NEW IMAGES (ARCH DIAGRAM + BENCHMARK PLOTS)
    # ------------------------------------------------------------
    arch_png = _render_architecture_png()
    fig1_png = (ROOT / "reports" / "evaluation" / "fig1_anomaly_roc_pr.png").read_bytes()
    fig2_png = (ROOT / "reports" / "evaluation" / "fig2_nist_comparison.png").read_bytes()

    # ------------------------------------------------------------
    # 4. ASSEMBLE CHAPTERS 1-8 + REFERENCES USING CLONED PROTOTYPES
    # ------------------------------------------------------------
    bm_counter = 100
    toc_entries = []

    def add_h1(title, anchor, pg, page_break=True):
        nonlocal bm_counter
        bm_counter += 1
        proto = proto_h1_break if page_break else proto_h1_first
        body.append(_clone_heading(proto, title, bm_counter, anchor, page_break=page_break))
        toc_entries.append(("TOC1", title, anchor, str(pg)))

    def add_h2(title, anchor, pg):
        nonlocal bm_counter
        bm_counter += 1
        body.append(_clone_heading(proto_h2, title, bm_counter, anchor, page_break=False))
        toc_entries.append(("TOC2", title, anchor, str(pg)))

    def add_h3(title, anchor, pg):
        nonlocal bm_counter
        bm_counter += 1
        body.append(_clone_heading(proto_h3, title, bm_counter, anchor, page_break=False))
        toc_entries.append(("TOC3", title, anchor, str(pg)))

    def add_p(text):
        body.append(_clone_para(proto_p, text, regular_rPr=norm_rPr))

    def add_sub(title):
        body.append(_clone_para(proto_sub, title, regular_rPr=bold_rPr))

    def add_bullet(lead_in, rest=""):
        if rest:
            body.append(_clone_para(proto_bullet_bold, rest, bold_prefix=f"• {lead_in}: ", bold_rPr=bold_rPr, regular_rPr=norm_rPr))
        else:
            body.append(_clone_para(proto_bullet_bold, f"• {lead_in}", regular_rPr=norm_rPr))

    def add_caption(text):
        body.append(_clone_para(proto_caption, text, regular_rPr=bold_rPr))

    # ---------------- CHAPTER 1 ----------------
    add_h1("CHAPTER 1: INTRODUCTION", "_Toc_NT_C1", 1, page_break=False)

    add_h2("1.1 PROJECT OVERVIEW", "_Toc_NT_1_1", 1)
    add_p(
        "Digital forensics and incident response (DFIR) require reconstructing accurate, defensible event timelines "
        "across disparate host artifacts without altering evidentiary sources or overwhelming analysts with noise. "
        "NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM (version tag NexusTrace-X v4.0-cyber-spa) "
        "is an end-to-end forensic telemetry platform built in Python (Flask, pandas, NumPy, scikit-learn, ReportLab) "
        "and paired with a responsive dark-mode Single-Page Application (HTML5, Tailwind CSS, vanilla JavaScript, and Chart.js)."
    )
    add_p(
        "Unlike legacy utilities that isolate Windows Security/System Event Logs from NTFS file-system records or produce "
        "hundreds of flat timestamp pairs, NexusTrace unifies .csv, .json, and .pdf telemetry, computes SHA-256 digests for "
        "every ingested artifact, bridges disjoint schemas via a Forensic Action Ontology and Hawkes exponential-decay scoring, "
        "synthesizes chronological Incident Storylines using a Weighted Provenance Graph, and flags contextual anomalies "
        "through an explainable unsupervised tri-model ensemble (CXAI-3.0)."
    )

    add_h3("1.1.1 STATEMENT OF THE PROBLEM", "_Toc_NT_1_1_1", 1)
    add_p(
        "Empirical evaluation on real benchmark telemetry (914 records from the NIST Windows + NTFS dataset in "
        "data/raw/uploads/NexusTrace_NIST_demo_sample.csv) identifies four fundamental gaps in conventional forensic pipelines:"
    )
    add_bullet("Disjoint Artifact Schemas", "Windows Event Logs record user_sid, computer_name, and execution_process_id, whereas NTFS $MFT/$UsnJrnl records track filename, inode, file_executable, and is_allocated. Exact-equality entity joins yield 0 cross-source matches on the NIST sample.")
    add_bullet("Flat Correlation Overload", "Symmetric fixed-window matching (+/- 5 minutes) generates 204 unranked two-event pairs on 914 records, obscuring multi-stage attacker progression.")
    add_bullet("Pointwise Anomaly False Alarms", "Row-level Isolation Forest models ignore temporal burst velocity, window entropy, and cross-source coupling, misclassifying frequent routine events (such as Windows Event 7036, occurring 190 times) as top anomalies.")
    add_bullet("Confirmation Bias in Attribution", "Single-label alerts can imply perpetrator culpability even when actor identity (user_sid) has not been corroborated across independent evidence sources.")

    add_h3("1.1.2 BRIEF DESCRIPTION OF THE PROJECT", "_Toc_NT_1_1_2", 2)
    add_p(
        "NexusTrace ingests uploaded forensic logs (.csv, .json, .pdf) as well as two built-in interactive benchmarks: "
        "the 914-record NIST Windows + NTFS Case and the 32-record Teacher Demo Case (NexusTrace_Teacher_Demo_Case.csv). "
        "All records are mapped through COLUMN_ALIASES, normalized to UTC, and enriched with unified forensic roles, MITRE ATT&CK tactic hints, "
        "and anti-forensic indicator flags (Event 4616 system-time tampering, unallocated NTFS is_allocated=0 entries, and VSS1 shadow-copy pairings)."
    )
    add_p(
        "Next, modules/correlation_engine.py scores cross-source bridges via Hawkes temporal decay, modules/incident_reconstruction.py "
        "extracts 2-event and multi-hop sequences (up to 8 hops), modules/provenance_graph.py computes Weighted PageRank centrality and "
        "Dual-Hypothesis Incident Storylines, modules/anomaly_detection.py scores 13 contextual features across Isolation Forest, "
        "Local Outlier Factor, and Robust MAD, and modules/ai_forensic_copilot.py delivers Markov transition surprisal, TF-IDF/LSA clustering, "
        "self-trained MLP scoring, and grounded natural-language Q&A."
    )

    add_h3("1.1.3 OBJECTIVES OF THE PROJECT", "_Toc_NT_1_1_3", 2)
    add_p("The specific objectives achieved in the NexusTrace project are:")
    add_bullet("Ingest heterogeneous .csv, .json, and text-extractable .pdf forensic evidence with SHA-256 integrity verification and optional multi-file case appending (append_case_id).")
    add_bullet("Bridge disjoint Windows Event Log and NTFS schemas through a Forensic Action Ontology (modules/forensic_ontology.py) and Hawkes Semantic Bridging (modules/correlation_engine.py).")
    add_bullet("Reconstruct chronological multi-hop security chains and ranked Incident Storylines with Dual-Hypothesis alternative benign explanations (modules/provenance_graph.py).")
    add_bullet("Eliminate routine-telemetry false alarms using a 13-feature Contextual Tri-Model Ensemble (IsolationForest + LOF + Robust MAD) with exact feature attributions and counterfactual hints.")
    add_bullet("Empower investigator triage via Markov transition surprisal, semantic clustering, a self-trained Neural MLP scorer, an interactive AI Copilot, and multi-section ReportLab PDF reports.")

    add_h3("1.1.4 SCOPE OF THE PROJECT", "_Toc_NT_1_1_4", 3)
    add_p(
        "NexusTrace focuses on host-based forensic timeline reconstruction, cross-source correlation, contextual anomaly detection, "
        "and academic/investigative reporting for Windows Security/System logs, NTFS metadata, and text-stream PDF exports. "
        "Real-time network packet sniffing, live kernel memory acquisition, and Optical Character Recognition (OCR) over image-only scanned PDFs lie outside the current scope."
    )

    add_h2("1.2 SOFTWARE AND HARDWARE REQUIREMENTS", "_Toc_NT_1_2", 3)
    add_h3("1.2.1 SOFTWARE SPECIFICATIONS", "_Toc_NT_1_2_1", 3)
    add_caption("Table 1.1 Software Specifications")
    body.append(_clone_table(
        proto_tbl_2,
        ["Software Component", "Specification"],
        [
            ["Operating System", "Windows 10 / Windows 11 (64-bit); cross-platform Python 3 compatible"],
            ["Backend Runtime", "Python 3 (.venv virtual environment)"],
            ["Web Framework", "Flask (threaded development/WSGI server, REST/JSON & Jinja2 HTML)"],
            ["Data & ML Libraries", "pandas, NumPy, scikit-learn (IsolationForest, LOF, TF-IDF, SVD, KMeans, MLPClassifier), joblib"],
            ["Visualization & PDF", "Chart.js 4.4.3 (frontend), Matplotlib (evaluation charts), ReportLab (PDF reports)"],
            ["Frontend Technologies", "HTML5, Tailwind CSS, Vanilla ES6 JavaScript (zero-reload cyber SPA)"],
            ["Persistence & Disk Sort", "RFC-8259 JSON cases (reports/cases/) and SQLite3 disk sort (evidence_integrator.py)"],
            ["Development Tools", "Visual Studio Code, Git / GitHub, Browser DevTools"],
        ],
        [3000, 6350],
    ))

    add_h3("1.2.2 HARDWARE SPECIFICATIONS", "_Toc_NT_1_2_2", 4)
    add_caption("Table 1.2 Hardware Specifications")
    body.append(_clone_table(
        proto_tbl_2,
        ["Hardware Component", "Minimum Requirement"],
        [
            ["Processor", "Intel Core i5 / AMD Ryzen 5 or higher"],
            ["Clock Speed", "2.4 GHz or higher"],
            ["RAM", "8 GB minimum (16 GB recommended for multi-million-row offline SQLite merges)"],
            ["Storage", "SSD with minimum 1 GB free space (additional space for full raw NIST archives)"],
            ["Display", "1280 x 720 minimum (1920 x 1080 recommended for multi-chart cyber dashboard)"],
        ],
        [3000, 6350],
    ))

    add_h2("1.3 FUNCTIONAL AND NON-FUNCTIONAL REQUIREMENTS", "_Toc_NT_1_3", 4)
    add_h3("1.3.1 FUNCTIONAL REQUIREMENTS", "_Toc_NT_1_3_1", 4)
    add_sub("FR-1: Multi-Format Evidence Ingestion & Merging")
    add_p("The system shall accept .csv, .json, and .pdf uploads up to 100 MB (MAX_CONTENT_LENGTH), map heterogeneous column aliases automatically, verify provenance via SHA-256 hashing, and support appending subsequent uploads to the active case via append_case_id.")
    add_sub("FR-2: Forensic Action Ontology & Anti-Forensic Scanning")
    add_p("Every event shall be classified into unified forensic roles (with MITRE ATT&CK tactic hints) and scanned for Windows Event 4616 clock changes, unallocated NTFS entries (is_allocated=0), and VSS1 shadow-copy pairings.")
    add_sub("FR-3: Hawkes Cross-Source Correlation & Multi-Hop Reconstruction")
    add_p("The backend shall score Windows–NTFS pairs within configurable time windows using Hawkes exponential decay (exp(-dt/tau)) and extract 2-to-8-hop attack sequences.")
    add_sub("FR-4: Provenance Graph & Storyline Synthesis")
    add_p("Linked events shall be aggregated into ranked Incident Storylines showing chronological step deltas (T+0.0s / +delta_seconds), Weighted PageRank anchors, and Dual-Hypothesis counter-explanations.")
    add_sub("FR-5: Contextual Anomaly Ensemble & Interactive Triage")
    add_p("The anomaly engine shall combine Isolation Forest, Local Outlier Factor, and Robust MAD across 13 contextual features, exposing a live threshold slider (0.15–0.90) and Isolate/Acknowledge triage actions in the SPA.")
    add_sub("FR-6: AI Forensic Copilot & Report Export")
    add_p("Investigators shall query the active case via natural language (/api/ai-copilot) and download or preview ReportLab PDF investigation reports (/export/report/<case_id>) and structured JSON bundles.")

    add_h3("1.3.2 NON-FUNCTIONAL REQUIREMENTS", "_Toc_NT_1_3_2", 5)
    add_sub("NFR-1: Evidentiary Soundness & Anti-Bias")
    add_p("Uploaded files are read non-destructively and temporary copies are deleted in a finally block; actor claims remain explicitly flagged identity_verified: false unless corroborated across independent evidence sources.")
    add_sub("NFR-2: Strict RFC-8259 JSON Serialization")
    add_p("All API payloads pass _sanitize_json() recursively to scrub NaN, Inf, and pd.NA tokens so json.dumps(..., allow_nan=False) never breaks frontend parsing.")
    add_sub("NFR-3: Interactive Responsiveness & Scale")
    add_p("Deep pairwise correlation and provenance graphs are bounded cleanly at 5,000 chronological rows per web session for ~3-second turnaround, while offline streaming and SQLite modules process 1.9M-row datasets.")
    add_sub("NFR-4: Reproducibility")
    add_p("Fixed random seeds (random_state=42) and automated regression suites guarantee repeatable metrics across runs.")

    add_h2("1.4 DOMAIN PROFILE", "_Toc_NT_1_4", 6)
    add_p(
        "Digital Forensics and Incident Response (DFIR) operates under international standards such as ISO/IEC 27037:2012 "
        "and NISTIR 8354, which mandate evidence integrity verification (SHA-256 hashing), non-destructive analysis, unbiased hypothesis evaluation, "
        "and transparent documentation. NexusTrace operationalizes these forensic principles in a self-contained open-source intelligence platform "
        "designed for academic instruction, empirical security research, and practical host incident triage."
    )

    add_h2("1.5 CHAPTER SUMMARY", "_Toc_NT_1_5", 6)
    add_p(
        "Chapter 1 introduced the NexusTrace platform, formulated the cross-schema, false-alarm, and bias challenges in DFIR telemetry, "
        "and defined software, hardware, functional, and non-functional requirements. Chapter 2 surveys existing tools and foundational research."
    )

    # ---------------- CHAPTER 2 ----------------
    add_h1("CHAPTER 2: LITERATURE SURVEY", "_Toc_NT_C2", 7, page_break=True)

    add_h2("2.1 INTRODUCTION", "_Toc_NT_2_1", 7)
    add_p(
        "Modern security breaches span credential brute-forcing, privilege escalation, account persistence, and anti-forensic cleanup across "
        "multiple operating system subsystems. Reviewing prior tools and academic literature establishes the design rationale behind NexusTrace."
    )

    add_h2("2.2 DIGITAL FORENSICS & HOST TELEMETRY", "_Toc_NT_2_2", 7)
    add_p(
        "Host-based forensic investigations cross-reference Windows Security and System Event Logs (IDs 4624, 4625, 4648, 4672, 4720, 4722, 4728, 4616, 7036) "
        "with NTFS Master File Table ($MFT), USN Journal ($UsnJrnl), and Volume Shadow Copy (VSS1) metadata. Aligning these two artifacts in time "
        "reveals execution of unauthorized binaries even when attackers delete files (is_allocated=0) or manipulate system clocks (Event 4616)."
    )

    add_h2("2.3 EXISTING FORENSIC TOOLS", "_Toc_NT_2_3", 8)
    add_sub("EnCase Forensic & Forensic Toolkit (FTK)")
    add_p("Commercial forensic suites offering disk acquisition, indexing, and carving, but carrying high licensing fees and requiring manual cross-artifact timeline correlation.")
    add_sub("Autopsy / The Sleuth Kit (TSK)")
    add_p("Widely adopted open-source disk investigation platform providing timeline filtering, though lacking Hawkes cross-schema semantic scoring, Dual-Hypothesis storylines, and counterfactual XAI.")
    add_sub("Timesketch / ELK Stack")
    add_p("Distributed timeline collaboration frameworks suited to enterprise SOCs, requiring Docker/Elasticsearch clusters rather than a lightweight local Python application.")
    add_sub("Pointwise Isolation Forest Detectors")
    add_p("Row-level unsupervised detectors that ignore event burst velocity, Shannon window entropy, and ontology salience, causing frequent false positives on routine telemetry.")

    add_h2("2.4 LITERATURE REVIEW", "_Toc_NT_2_4", 9)
    add_p(
        "Foundational DFIR literature by Lyle et al. [1], Carrier [3], Casey [4], and Garfinkel [13] emphasizes reproducible timeline normalization, "
        "cryptographic provenance, and multi-source correlation. Hawkes mutually exciting point processes [7] motivate modeling temporal excitation "
        "between security log triggers and immediate file-system modifications via decaying exponential kernels. In unsupervised anomaly detection, "
        "Isolation Forest (Liu et al. [5]) and Local Outlier Factor (Breunig et al. [6]) capture global isolation and local density respectively; "
        "fusing them with Robust MAD over domain-contextual features improves precision-recall curves dramatically on imbalanced security logs."
    )

    add_h2("2.5 LIMITATIONS OF EXISTING SYSTEMS", "_Toc_NT_2_5", 9)
    add_bullet("Exact-Key Join Failure", "Windows and NTFS logs share zero matching entity keys (0/204 pairs matched on NIST data) without semantic abstraction.")
    add_bullet("Routine Telemetry Noise", "High-volume background events (Windows Event 7036, NTFS ObjectID 1130) dominate naive unsupervised anomaly rankings.")
    add_bullet("Lack of Explainability & Counter-Hypotheses", "Black-box anomaly scores fail to report feature contributions or plausible benign alternatives required for court admissibility.")
    add_bullet("Infrastructure & Cost Overhead", "Commercial licenses and enterprise SIEM deployments hinder accessibility for academic laboratories and rapid case triage.")

    add_h2("2.6 PROPOSED NEXUSTRACE SYSTEM", "_Toc_NT_2_6", 10)
    add_p(
        "NexusTrace resolves these gaps within a unified Python/Flask + Dark-Mode Cyber SPA platform. A Forensic Action Ontology classifies heterogeneous "
        "records into shared roles; Hawkes correlation weights temporal proximity alongside cross-role affinity; multi-hop reconstruction links full "
        "account-persistence chains; Weighted PageRank Provenance Storylines present T+0.0s chronological narratives with Dual Hypotheses; and the "
        "13-feature CXAI-3.0 Ensemble + Markov/LSA/MLP AI Copilot delivers transparent triage and ReportLab PDF reporting."
    )

    add_h2("2.7 ADVANTAGES OF THE PROPOSED SYSTEM", "_Toc_NT_2_7", 10)
    add_bullet("Bridges disjoint Windows and NTFS schemas (0 -> 199 semantic cross-source bridges on NIST telemetry).")
    add_bullet("Compresses 204 flat pairs into 8 prioritized Incident Storylines (25.5x alert reduction).")
    add_bullet("Eliminates mundane Event 7036 / ObjectID 1130 noise in top anomaly alerts (6.52% -> 0.0%).")
    add_bullet("Guards against confirmation bias using Dual-Hypothesis tables and explicit identity_verified: false attribution controls.")

    add_h2("2.8 COMPARISON BETWEEN EXISTING SYSTEM AND PROPOSED SYSTEM", "_Toc_NT_2_8", 11)
    add_caption("Table 2.1 Comparison Between Existing Forensic Systems and Proposed NexusTrace")
    body.append(_clone_table(
        proto_tbl_3,
        ["Dimension", "Existing Tools / Baseline v1", "Proposed NexusTrace Platform"],
        [
            ["Software Cost", "High commercial license (EnCase / FTK)", "Free / Open-Source Python & Web Stack"],
            ["Cross-Schema Bridging", "Exact entity join (0 NIST bridges)", "Forensic Ontology + Hawkes Semantic Bridging (199 bridges)"],
            ["Alert Granularity", "204 unranked flat pairs", "8 Provenance Storylines (25.5x compression)"],
            ["Anomaly Detection", "Pointwise IF (PR-AUC 0.374; 6.52% noise)", "13-Feature CXAI Ensemble (PR-AUC 0.937; 0.0% noise)"],
            ["Attribution Safeguards", "Single accusatory label", "Dual-Hypothesis + identity_verified: false"],
            ["Input Formats", "Single CSV / separate tools", "Unified .csv, .json, .pdf + repeat append + SHA-256"],
            ["User Interface", "CLI / heavy enterprise UI", "Dark-Mode Cyber SPA + live slider & PDF export"],
        ],
        [2700, 3150, 3500],
    ))

    add_h2("2.9 TECHNOLOGIES USED", "_Toc_NT_2_9", 12)
    add_caption("Table 2.2 Core Technologies Used in NexusTrace")
    body.append(_clone_table(
        proto_tbl_2,
        ["Technology", "Role in NexusTrace"],
        [
            ["Python 3", "Backend analytics, ontology mapping, ML/AI pipelines, and PDF export"],
            ["Flask", "Threaded HTTP web server serving SPA HTML, REST JSON APIs, and binary PDFs"],
            ["pandas & NumPy", "Vectorized UTC normalization, rolling-window entropy, burst velocity, and searchsorted"],
            ["scikit-learn", "IsolationForest, LocalOutlierFactor, RobustScaler, TF-IDF, TruncatedSVD, KMeans, MLPClassifier"],
            ["ReportLab", "Programmatic generation of A4 multi-section forensic investigation PDFs"],
            ["Matplotlib", "300-DPI evaluation plots (experiments/evaluate_nexustrace.py)"],
            ["HTML5 & Tailwind CSS", "Dark-mode (#070b14) glassmorphic cybersecurity SPA layout and slide-over drawers"],
            ["Vanilla JS & Chart.js 4.4.3", "Zero-reload view navigation, threshold filtering, triage controls, and animated charts"],
        ],
        [2800, 6550],
    ))

    add_h2("2.10 CHAPTER SUMMARY", "_Toc_NT_2_10", 12)
    add_p(
        "Chapter 2 surveyed DFIR literature, existing commercial and open-source tools, and the technical advantages of NexusTrace's "
        "ontology-driven and contextual ML architecture. Chapter 3 details system analysis and methodology."
    )

    # ---------------- CHAPTER 3 ----------------
    add_h1("CHAPTER 3: SYSTEM ANALYSIS AND METHODOLOGY", "_Toc_NT_C3", 13, page_break=True)

    add_h2("3.1 INTRODUCTION", "_Toc_NT_3_1", 13)
    add_p(
        "System analysis translates forensic operational gaps into concrete architectural modules, data schemas, and validation gates "
        "guaranteeing accuracy, strict JSON safety, repeat-upload reliability, and interactive clarity."
    )

    add_h2("3.2 EXISTING SYSTEM", "_Toc_NT_3_2", 13)
    add_p(
        "The initial prototype (NexusTrace v1) provided basic CSV ingestion, naive fixed-window correlation requiring exact entity equality, "
        "three 2-event incident rules (4625->4624, 4720->4728, 4648->4624), and a 7-feature Isolation Forest detector without contextual neighborhood "
        "metrics, explainability, or provenance graph synthesis."
    )

    add_h2("3.3 LIMITATIONS OF THE EXISTING SYSTEM", "_Toc_NT_3_3", 14)
    add_bullet("Produced 0 entity-linked cross-source matches across Windows and NTFS logs on real NIST data.")
    add_bullet("Missed 6-step account tampering cascades (4720->4722->4724->4728->4732->4738) and anti-forensic VSS1 pairings.")
    add_bullet("Raw pandas NaN values caused client JSON parse failures ('Processed undefined records') and broken startup counters.")
    add_bullet("Second/repeat PDF uploads failed when file input state and stale upload buffers were not cleared.")

    add_h2("3.4 PROPOSED SYSTEM", "_Toc_NT_3_4", 14)
    add_p(
        "The upgraded platform (NexusTrace-X v4.0-cyber-spa) introduces pure-Python PDF stream extraction and schema alias normalization "
        "(evidence_engine.py), the Forensic Action Ontology and anti-forensic scanner (forensic_ontology.py), Hawkes correlation "
        "(correlation_engine.py), multi-hop reconstruction (incident_reconstruction.py), Weighted PageRank Provenance Storylines (provenance_graph.py), "
        "a 13-feature CXAI-3.0 ensemble (anomaly_detection.py), Markov/LSA/MLP AI Copilot (ai_forensic_copilot.py), strict _sanitize_json() "
        "serialization in app.py, and a clean 5-view Cyber SPA with verified repeat-upload support."
    )

    add_h2("3.5 SYSTEM ARCHITECTURE", "_Toc_NT_3_5", 15)
    add_bullet("Presentation Layer", "templates/dashboard.html and static/js/dashboard.js providing Overview, Incident Storyline, Record Processing, Analytics & Graphs, and Anomaly Detection views plus slide-over inspection and AI Copilot drawers.")
    add_bullet("Application Layer", "app.py and modules/* orchestrating ingestion, ontology classification, Hawkes scoring, multi-hop chains, XAI anomaly detection, Provenance Graph synthesis, Markov/LSA/MLP AI, and ReportLab PDF generation.")
    add_bullet("Data Layer", "Benchmark CSVs in data/raw/uploads/, active case JSON artifacts in reports/cases/<case_id>.json, evaluation outputs in reports/evaluation/, and SQLite disk-backed sorting in modules/evidence_integrator.py.")

    add_h2("3.6 MODULE DESCRIPTION", "_Toc_NT_3_6", 15)
    add_p(
        "Every ingested case passes sequentially through process_evidence() -> correlate_events() -> reconstruct_incidents() & "
        "reconstruct_multi_hop_chains() -> detect_anomalies() -> build_forensic_provenance_graph() -> compute_sequence_transition_surprises() "
        "& compute_semantic_clusters() -> generate_ai_investigation_brief(), with strict _sanitize_json() enforcement before HTTP return."
    )

    add_h2("3.7 FEASIBILITY STUDY", "_Toc_NT_3_7", 16)
    add_bullet("Technical Feasibility", "Implemented entirely in open-source Python 3 and standard HTML5/JS libraries with zero external binary dependencies for PDF parsing.")
    add_bullet("Economic Feasibility", "Zero software licensing costs; executes cleanly on standard academic laptops.")
    add_bullet("Operational Feasibility", "One-command launch (.venv\\Scripts\\python.exe app.py) automatically preloads the 914-record NIST case and exposes a 1-click 32-record Teacher Demo button for classroom explanation.")
    add_bullet("Legal & Forensic Feasibility", "Read-only processing, SHA-256 verification, and Dual-Hypothesis non-accusatory framing align with ISO/IEC 27037 and NISTIR 8354.")

    add_h2("3.8 DEVELOPMENT METHODOLOGY", "_Toc_NT_3_8", 16)
    add_p(
        "An iterative engineering lifecycle was executed: (1) empirical baseline profiling on NIST CFReDS data; (2) ontology, Hawkes correlation, "
        "and Provenance Graph design; (3) 5-seed synthetic ground-truth ablation benchmarking via experiments/evaluate_nexustrace.py; "
        "(4) dark-mode SPA UI/UX redesign and repeat-upload bug resolution; and (5) automated unit and integration testing across all 5 test suites."
    )

    add_h2("3.9 CHAPTER SUMMARY", "_Toc_NT_3_9", 17)
    add_p(
        "Chapter 3 contrasted baseline v1 limitations with the layered NexusTrace-X architecture, feasibility analysis, and iterative development methodology. "
        "Chapter 4 details system design and active workspace modules."
    )

    # ---------------- CHAPTER 4 ----------------
    add_h1("CHAPTER 4: SYSTEM DESIGN AND DEVELOPMENT", "_Toc_NT_C4", 18, page_break=True)

    add_h2("4.1 INTRODUCTION", "_Toc_NT_4_1", 18)
    add_p(
        "NexusTrace adopts decoupled single-responsibility Python modules feeding a unified JSON case contract consumed by a reactive client-side controller."
    )

    add_h2("4.2 SYSTEM ARCHITECTURE", "_Toc_NT_4_2", 18)
    add_p(
        "Incoming HTTP requests invoke Flask routes in app.py, execute _run_full_pipeline() in threaded execution, persist sanitized JSON state under "
        "reports/cases/, and push synchronized updates into the SPA dashboard."
    )
    add_caption("Figure 4.1 NexusTrace Three-Layer System Architecture")
    body.append(_make_inline_image_p("rId9", arch_png, width_in=6.0, doc_pr_id=501, name="NexusTrace Architecture"))

    add_h2("4.3 SYSTEM MODULES", "_Toc_NT_4_3", 19)
    add_p("Table 4.1 documents every active module present in the NexusTrace repository.")
    add_caption("Table 4.1 Active NexusTrace Workspace Modules")
    body.append(_clone_table(
        proto_tbl_2,
        ["Module / File", "Responsibility"],
        [
            ["app.py", "Main Flask controller, SPA/REST endpoints, _sanitize_json(), pipeline orchestration, PDF/JSON exports"],
            ["modules/evidence_engine.py", "CSV/JSON/PDF ingestion, COLUMN_ALIASES, mixed UTC timestamps, SHA-256 hashing"],
            ["modules/forensic_ontology.py", "Windows & NTFS Forensic Action Taxonomy, CROSS_ROLE_AFFINITY, anti-forensic detector"],
            ["modules/correlation_engine.py", "Cross-source temporal searchsorted windowing with Hawkes exponential-decay bridge scoring"],
            ["modules/incident_reconstruction.py", "Configured 2-event rules + multi-hop causal chain extractor (reconstruct_multi_hop_chains)"],
            ["modules/provenance_graph.py", "Directed weighted Provenance Graph, PageRank centrality, Storyline & Dual-Hypothesis builder"],
            ["modules/anomaly_detection.py", "13-feature Tri-Model Ensemble (IF + LOF + Robust MAD), XAI feature drivers & counterfactuals"],
            ["modules/ai_forensic_copilot.py", "Markov role transition surprisal, TF-IDF+SVD+KMeans clustering, 32x16 MLP scorer, Q&A Copilot"],
            ["modules/report_generator.py", "ReportLab PDF forensic investigation report generator with Storyline & XAI tables"],
            ["modules/windows_event_normalizer.py", "Standalone schema normalizer for raw Windows Event Log CSV exports"],
            ["modules/ntfs_normalizer.py", "Chunked NTFS MFT CSV normalizer flagging epoch=1 placeholder timestamps"],
            ["modules/dataset_correlation.py", "Streaming chunked Windows-NTFS temporal correlation for 1.9M-row offline timelines"],
            ["modules/evidence_integrator.py", "SQLite disk-backed chronological merger for multi-million-row Windows + NTFS CSVs"],
            ["templates/dashboard.html & static/js/dashboard.js", "Dark-mode SPA UI (5 views), Chart.js charts, slide-over drawer, threshold slider & triage"],
        ],
        [3300, 6050],
    ))

    add_h2("4.4 DATABASE & DATA DESIGN", "_Toc_NT_4_4", 20)
    add_bullet("Active Case JSON Store", "Each investigation persists as RFC-8259 JSON in reports/cases/<16-hex-case_id>.json storing total_records, file_hash, source_counts, role_counts, correlations, incidents, anomalies, storylines, graph_nodes, graph_edges, anti_forensic_indicators, timeline_profile, markov_analysis, semantic_analysis, ai_brief, and records_preview (up to 500 enriched rows).")
    add_bullet("Offline SQLite Disk Sort", "modules/evidence_integrator.py utilizes an embedded SQLite3 temporary database (records table indexed on _sort_key, _sequence) to merge multi-million-row Windows + NTFS CSVs safely within 8–16 GB RAM.")

    add_h2("4.5 INPUT DESIGN", "_Toc_NT_4_5", 21)
    add_p(
        "The upload controller accepts .csv, .json, and .pdf files up to 100 MB. COLUMN_ALIASES normalizes disparate headers "
        "(e.g., datetime/TimeCreated -> timestamp, source_name/channel -> source, event_id/EventID -> event_type, message/filename -> description). "
        "Checking 'Append to active case' submits append_case_id, concatenating new evidence while regenerating any colliding evidence_id values."
    )

    add_h2("4.6 OUTPUT DESIGN", "_Toc_NT_4_6", 21)
    add_bullet("Interactive 5-View Cyber SPA", "Overview Dashboard, Incident Storyline, Record Processing, Analytics & Graphs, and Anomaly Detection.")
    add_bullet("ReportLab Investigation PDF", "A4 multi-section PDF streamed inline (/export/report/<case_id>/view) or as attachment (/export/report/<case_id>).")
    add_bullet("Structured Provenance JSON", "Full machine-readable case export at /export/json/<case_id>.")

    add_h2("4.7 USER INTERFACE DESIGN", "_Toc_NT_4_7", 22)
    add_p(
        "Designed around a cybersecurity obsidian palette (#070b14 background, #0f172a glassmorphic cards, #06b6d4 cyan, #8b5cf6 violet, "
        "and emerald/rose status pills), the SPA keeps screens uncluttered by moving heavy metadata into clickable slide-over drawers (#detail-drawer), "
        "providing persistent sidebar navigation across 5 views, and showing a multi-stage progress bar during scans."
    )

    add_h2("4.8 CHAPTER SUMMARY", "_Toc_NT_4_8", 22)
    add_p(
        "Chapter 4 documented the modular design, JSON/SQLite data storage, multi-format input/output design, and cyber SPA architecture. "
        "Chapter 5 presents implementation details with source code from the active workspace."
    )

    # ---------------- CHAPTER 5 ----------------
    add_h1("CHAPTER 5: SYSTEM IMPLEMENTATION", "_Toc_NT_C5", 23, page_break=True)

    add_h2("5.1 INTRODUCTION", "_Toc_NT_5_1", 23)
    add_p(
        "All NexusTrace modules are implemented in Python 3 and ES6 JavaScript inside C:\\Users\\Sowmya\\Desktop\\NexusTrace."
    )

    add_h2("5.2 SOFTWARE IMPLEMENTATION ENVIRONMENT", "_Toc_NT_5_2", 23)
    add_caption("Table 5.1 Software Implementation Environment")
    body.append(_clone_table(
        proto_tbl_2,
        ["Layer / Tool", "Implementation Details"],
        [
            ["Python Runtime", "Python 3 (.venv) with Flask, pandas, NumPy, scikit-learn, Matplotlib, joblib, ReportLab"],
            ["Frontend Stack", "HTML5, Tailwind CSS (CDN), Chart.js 4.4.3 (CDN), Vanilla ES6 JavaScript"],
            ["API Protocol", "HTTP/1.1 REST JSON + multipart/form-data file upload (max 100 MB)"],
            ["Benchmark Inputs", "NexusTrace_NIST_demo_sample.csv (914 rows) & NexusTrace_Teacher_Demo_Case.csv (32 rows)"],
        ],
        [2800, 6550],
    ))

    add_h2("5.3 IMPLEMENTATION OF MAIN FLASK CONTROLLER (app.py)", "_Toc_NT_5_3", 24)
    add_p(
        "app.py configures path-safe directories (BASE_DIR, UPLOAD_FOLDER, CASES_FOLDER), sanitizes NaN/Inf values via _sanitize_json(), "
        "and orchestrates _run_full_pipeline() including safe multi-file merging (append_case_data) with evidence_id collision prevention:"
    )
    body.append(_make_code_table(proto_tbl_2, _read_code("app.py", 137, 194)))

    add_h2("5.4 IMPLEMENTATION OF EVIDENCE INGESTION & PDF PARSING (modules/evidence_engine.py)", "_Toc_NT_5_4", 25)
    add_p(
        "process_evidence() computes SHA-256 digests, dispatches CSV/JSON/PDF files, maps COLUMN_ALIASES, and normalizes timestamps to UTC. "
        "For PDF uploads, _extract_pdf_lines() decompresses /FlateDecode streams and _extract_records_from_pdf() converts lines into structured events:"
    )
    body.append(_make_code_table(proto_tbl_2, _read_code("modules/evidence_engine.py", 120, 173)))

    add_h2("5.5 IMPLEMENTATION OF ONTOLOGY & HAWKES CORRELATION (modules/correlation_engine.py)", "_Toc_NT_5_5", 26)
    add_p(
        "modules/forensic_ontology.py assigns unified roles and detects anti-forensic indicators. modules/correlation_engine.py then uses "
        "binary search (searchsorted) and Hawkes exponential temporal decay (math.exp(-diff_min / tau)) to rank cross-source bridges:"
    )
    body.append(_make_code_table(proto_tbl_2, _read_code("modules/correlation_engine.py", 124, 198)))

    add_h2("5.6 IMPLEMENTATION OF PROVENANCE GRAPH & STORYLINES (modules/provenance_graph.py)", "_Toc_NT_5_6", 27)
    add_p(
        "reconstruct_multi_hop_chains() captures 2-to-8-hop cascades while build_forensic_provenance_graph() registers typed directed edges "
        "(CAUSAL_SEQUENCE, SEMANTIC_CROSS_BRIDGE, SHADOW_DIVERGENCE, ENTITY_COHERENCE) and computes Weighted PageRank storylines:"
    )
    body.append(_make_code_table(proto_tbl_2, _read_code("modules/provenance_graph.py", 248, 274)))

    add_h2("5.7 IMPLEMENTATION OF CONTEXTUAL ANOMALY ENSEMBLE & AI COPILOT", "_Toc_NT_5_7", 28)
    add_p(
        "modules/anomaly_detection.py fuses Isolation Forest (0.40), Local Outlier Factor (0.25), Robust MAD (0.25), and Forensic Role Salience (0.10) "
        "with routine-telemetry attenuation over 13 contextual features:"
    )
    body.append(_make_code_table(proto_tbl_2, _read_code("modules/anomaly_detection.py", 317, 378)))
    add_p("modules/ai_forensic_copilot.py complements the ensemble with a Laplace-smoothed Markov transition surprisal matrix:")
    body.append(_make_code_table(proto_tbl_2, _read_code("modules/ai_forensic_copilot.py", 40, 100)))

    add_h2("5.8 IMPLEMENTATION OF REPORT GENERATOR & FRONTEND SPA", "_Toc_NT_5_8", 30)
    add_p("modules/report_generator.py builds multi-section ReportLab PDFs with Storyline Dual-Hypothesis tables:")
    body.append(_make_code_table(proto_tbl_2, _read_code("modules/report_generator.py", 102, 147)))
    add_p(
        "On the client side, static/js/dashboard.js handles zero-reload tab switching, live Chart.js plots, threshold filtering, "
        "strict response validation (typeof data.total_records === 'number'), and immediate fileInput.value = '' reset for reliable repeat uploads:"
    )
    body.append(_make_code_table(proto_tbl_2, _read_code("static/js/dashboard.js", 722, 810)))

    add_h2("5.9 INTEGRATION OF MODULES", "_Toc_NT_5_9", 31)
    add_p(
        "app.py executes all analytical stages sequentially inside _run_full_pipeline(), passing enriched pandas DataFrames forward and validating "
        "the aggregated dictionary with _sanitize_json() before persisting to reports/cases/ and streaming JSON to the browser."
    )

    add_h2("5.10 ADVANTAGES OF IMPLEMENTATION", "_Toc_NT_5_10", 31)
    add_bullet("Clean single-responsibility separation across 13 Python backend modules and 1 vanilla ES6 SPA controller.")
    add_bullet("Strict RFC-8259 JSON compliance prevents client NaN parsing errors on sparse forensic attributes.")
    add_bullet("Pure-Python PDF text-stream extraction eliminates heavy external OS dependencies.")

    add_h2("5.11 CHAPTER SUMMARY", "_Toc_NT_5_11", 32)
    add_p("Chapter 5 detailed backend and frontend implementation using verified code from the active workspace. Chapter 6 covers system testing.")

    # ---------------- CHAPTER 6 ----------------
    add_h1("CHAPTER 6: SYSTEM TESTING", "_Toc_NT_C6", 33, page_break=True)

    add_h2("6.1 INTRODUCTION", "_Toc_NT_6_1", 33)
    add_p(
        "Testing verified forensic accuracy across all 5 automated Python test suites as well as end-to-end Flask API, PDF/CSV repeat upload, "
        "Chart.js visualization, and ReportLab PDF export workflows."
    )

    add_h2("6.2 OBJECTIVES OF TESTING", "_Toc_NT_6_2", 33)
    add_bullet("Confirm all unit and integration suites execute cleanly with zero assertion failures.")
    add_bullet("Verify strict RFC-8259 JSON serialization (allow_nan=False) across initial bootstrap and upload routes.")
    add_bullet("Confirm repeat PDF and CSV uploads (including append_case_id merging) never show undefined counts or stale results.")
    add_bullet("Validate ReportLab PDF generation (%PDF header) for both inline view and file download endpoints.")

    add_h2("6.3 TYPES OF TESTING PERFORMED", "_Toc_NT_6_3", 34)
    add_h3("6.3.1 UNIT TESTING", "_Toc_NT_6_3_1", 34)
    add_bullet("tests/test_incident_reconstruction.py (2 tests): Validated 4625->4624 pairing and out-of-window exclusion.")
    add_bullet("tests/test_correlation_engine.py (5 tests): Validated cross-source matching, unusable timestamp filtering, window bounds, max_results, and shared entity context.")
    add_bullet("tests/test_windows_event_normalizer.py (8 tests): Validated event ID mapping, UUID uniqueness, invalid timestamp exclusion, and missing column checks.")
    add_bullet("tests/test_ntfs_normalizer.py (6 tests): Validated epoch=1 placeholder timestamp flagging, metadata retention, and ID prefixing.")

    add_h3("6.3.2 INTEGRATION TESTING", "_Toc_NT_6_3_2", 34)
    add_p(
        "tests/test_nexustrace_x.py (5 integration suites) validates Forensic Action Ontology & anti-forensic indicators, Hawkes correlation & "
        "multi-hop chains, Contextual Tri-Model XAI ensemble, Provenance Graph storylines, Flask SPA HTML bootstrap, /api/analyze-sample, "
        "/api/analyze-teacher-demo, multipart CSV and PDF uploads (including repeat-upload append), /api/ai-copilot, /export/report/<id>, "
        "/export/report/<id>/view, and /export/json/<id>."
    )

    add_h3("6.3.3 SYSTEM TESTING", "_Toc_NT_6_3_3", 35)
    add_p("End-to-end validation confirmed zero-reload navigation across all 5 SPA views, Chart.js canvas resizing, and slide-over drawers.")

    add_h3("6.3.4 USER ACCEPTANCE TESTING", "_Toc_NT_6_3_4", 35)
    add_p(
        "Evaluated for classroom walkthrough clarity using the 32-record NexusTrace_Teacher_Demo_Case.csv alongside the 914-record NIST case."
    )

    add_h2("6.4 TEST CASES", "_Toc_NT_6_4", 35)
    add_caption("Table 6.1 System & Regression Test Cases")
    body.append(_clone_table(
        proto_tbl_5,
        ["Test ID", "Test Description", "Expected Result", "Actual Result", "Status"],
        [
            ["TC01", "Initial Dashboard Load (GET /)", "Hydrate 914 NIST rows cleanly; 0 NaN/undefined", "HTTP 200; 914 rows hydrated cleanly", "Pass"],
            ["TC02", "Teacher Demo Scan (POST /api/analyze-teacher-demo)", "Process 32 rows; NT-STORY-001; 3 indicators", "32 rows; NT-STORY-001 (1.00); 3 indicators", "Pass"],
            ["TC03", "Multipart CSV Upload (POST /api/analyze)", "Ingest CSV; update KPI cards & Chart.js canvases", "HTTP 200; 914 records; JSON valid", "Pass"],
            ["TC04", "First PDF Upload (POST /api/analyze)", "Extract text lines without returning 0 records", "HTTP 200; events parsed cleanly", "Pass"],
            ["TC05", "Repeat PDF Upload + Append (append_case_id)", "Reset file input; append without ID collision", "HTTP 200; total_records doubled cleanly", "Pass"],
            ["TC06", "Correlation Engine Unit Tests", "Match Windows-NTFS in window; reject invalid", "5/5 tests passed", "Pass"],
            ["TC07", "Incident Reconstruction Unit Tests", "Detect 4625->4624 inside window; reject outside", "2/2 tests passed", "Pass"],
            ["TC08", "Windows & NTFS Normalizer Tests", "Normalize schemas & flag epoch=1 timestamps", "14/14 tests passed", "Pass"],
            ["TC09", "AI Copilot & PDF/JSON Export Routes", "Grounded Q&A + %PDF binary + JSON bundle", "HTTP 200; %PDF header & JSON verified", "Pass"],
            ["TC10", "Anomaly Threshold Slider & Triage UI", "Filter alerts dynamically; Isolate/Acknowledge log", "Instant table & activity feed update", "Pass"],
        ],
        [900, 2350, 2400, 2750, 950],
    ))

    add_h2("6.5 OUTPUT VERIFICATION", "_Toc_NT_6_5", 37)
    add_p(
        "Confirmed GET / returns HTTP 200 with 914 hydrated records and zero literal NaN tokens; confirmed /export/report/<case_id> and "
        "/export/report/<case_id>/view stream valid %PDF headers with X-Content-Type-Options: nosniff."
    )

    add_h2("6.6 PERFORMANCE TESTING", "_Toc_NT_6_6", 37)
    add_p(
        "Measured on NexusTrace_NIST_demo_sample.csv (N=914) in experiments/evaluate_nexustrace.py: Baseline v1 executed in 2.215s, "
        "whereas the complete NexusTrace-X v2 analytical pipeline completed in 3.091s while adding Provenance Graph, Multi-Hop, and XAI ensembles."
    )

    add_h2("6.7 ERROR HANDLING", "_Toc_NT_6_7", 38)
    add_p(
        "app.py returns structured HTTP 400/404/413 JSON error responses; dashboard.js validates res.ok and typeof data.total_records === 'number' "
        "before updating state and surfaces descriptive banners in #global-alert-banner on failure."
    )

    add_h2("6.8 TEST RESULTS", "_Toc_NT_6_8", 38)
    add_p(
        "All 5 automated Python test suites passed (26/26 assertions across test_incident_reconstruction.py, test_correlation_engine.py, "
        "test_windows_event_normalizer.py, test_ntfs_normalizer.py, and test_nexustrace_x.py)."
    )

    add_h2("6.9 CHAPTER SUMMARY", "_Toc_NT_6_9", 38)
    add_p("Chapter 6 documented testing scopes, repeat-upload fixes, and verified pass results. Chapter 7 discusses experimental results.")

    # ---------------- CHAPTER 7 ----------------
    add_h1("CHAPTER 7: RESULTS AND DISCUSSION", "_Toc_NT_C7", 39, page_break=True)

    add_h2("7.1 INTRODUCTION", "_Toc_NT_7_1", 39)
    add_p(
        "NexusTrace was benchmarked via experiments/evaluate_nexustrace.py against both the real NIST Windows + NTFS sample (N=914) "
        "and a 5-seed controlled synthetic DFIR evaluation suite (N=559 events per trial)."
    )

    add_h2("7.2 EXPERIMENTAL SETUP", "_Toc_NT_7_2", 39)
    add_caption("Table 7.1 Experimental Evaluation Environment")
    body.append(_clone_table(
        proto_tbl_2,
        ["Parameter", "Configuration"],
        [
            ["Runtime", "Windows (64-bit), Python 3 (.venv)"],
            ["Real Dataset", "NexusTrace_NIST_demo_sample.csv (846 Windows Event Log + 68 NTFS File System records)"],
            ["Classroom Dataset", "NexusTrace_Teacher_Demo_Case.csv (32 timestamp-aligned Windows + NTFS attack records)"],
            ["Synthetic Benchmark", "5 seeded ground-truth DFIR timelines (seeds 42, 101, 202, 303, 404; N=559 each)"],
        ],
        [2800, 6550],
    ))

    add_h2("7.3 REAL NIST DATASET PIPELINE RESULTS (N=914)", "_Toc_NT_7_3", 40)
    add_caption("Table 7.2 Pipeline Comparison on Real NIST Sample (NexusTrace_NIST_demo_sample.csv)")
    body.append(_clone_table(
        proto_tbl_3,
        ["Metric", "Baseline NexusTrace (v1)", "Proposed NexusTrace-X (v2)"],
        [
            ["Investigative Units (Pairs vs. Storylines)", "204 flat pairs", "8 storylines (25.5x compression)"],
            ["Entity-Linked / Semantic Cross-Source Bridges", "0", "199"],
            ["Reconstructed Patterns / Multi-Hop Chains", "7 (max 2 hops)", "35 (28 multi-hop, max 8 hops)"],
            ["Anti-Forensic / Shadow-Copy Indicators", "0", "11"],
            ["Mundane Telemetry (7036/1130) in Anomaly Alerts", "6.52%", "0.0%"],
            ["Pipeline Runtime (seconds)", "2.215s", "3.091s"],
        ],
        [4100, 2400, 2850],
    ))

    add_h2("7.4 CONTEXTUAL ANOMALY ENSEMBLE BENCHMARK RESULTS", "_Toc_NT_7_4", 41)
    add_caption("Table 7.3 Five-Seed Ground-Truth DFIR Anomaly Benchmark (Mean +/- Std)")
    body.append(_clone_table(
        proto_tbl_5,  # Re-scaled to 6 columns cleanly!
        ["Method", "Precision", "Recall", "F1-Score", "ROC-AUC", "PR-AUC"],
        [
            ["Baseline IF (v1)", "0.305 +/- 0.146", "0.305 +/- 0.146", "0.305 +/- 0.146", "0.927 +/- 0.008", "0.374 +/- 0.097"],
            ["Ablation: Contextual IF", "0.653 +/- 0.156", "0.653 +/- 0.156", "0.653 +/- 0.156", "0.965 +/- 0.008", "0.744 +/- 0.137"],
            ["NexusTrace-X Ensemble", "0.900 +/- 0.000", "0.947 +/- 0.000", "0.923 +/- 0.000", "0.985 +/- 0.006", "0.937 +/- 0.021"],
        ],
        [2600, 1350, 1350, 1350, 1350, 1350],
    ))
    add_caption("Figure 7.1 Contextual Ensemble ROC and Precision-Recall Curves (5-Seed Benchmark)")
    body.append(_make_inline_image_p("rId16", fig1_png, width_in=5.8, doc_pr_id=502, name="Anomaly ROC and PR Curves"))
    add_caption("Figure 7.2 Baseline vs. NexusTrace-X Cross-Source & Noise Comparison on NIST Data")
    body.append(_make_inline_image_p("rId17", fig2_png, width_in=5.8, doc_pr_id=503, name="NIST Comparison"))

    add_h2("7.5 VISUALIZATION & DASHBOARD RESULTS", "_Toc_NT_7_5", 42)
    add_p(
        "On the 32-record Teacher Demo Case, the Incident Storyline view synthesizes NT-STORY-001 at storyline score 1.00 containing "
        "exact T+0.0s / +delta_seconds cross-source transitions alongside all 3 anti-forensic indicators. Interactive views synchronize KPIs, "
        "Chart.js series (Event Timeline, Source Doughnut, Category Volume), and the live anomaly threshold slider."
    )

    add_h2("7.6 REPORT GENERATION RESULTS", "_Toc_NT_7_6", 43)
    add_p(
        "The ReportLab generator produces multi-section A4 investigation PDFs detailing case SHA-256 digests, Hawkes bridges, multi-hop chains, "
        "contextual anomaly feature drivers, counterfactual hints, and Dual-Hypothesis storyline tables."
    )

    add_h2("7.7 SYSTEM PERFORMANCE ANALYSIS", "_Toc_NT_7_7", 43)
    add_p(
        "Adding contextual temporal, rarity, and ontology features doubled Isolation Forest PR-AUC (0.374 -> 0.744), while fusing IF, LOF, "
        "and Robust MAD further elevated PR-AUC to 0.937 (F1 = 0.923) and reduced mundane Event 7036/1130 false alarms to 0.0%."
    )

    add_h2("7.8 ADVANTAGES OF THE DEVELOPED SYSTEM", "_Toc_NT_7_8", 43)
    add_p(
        "NexusTrace delivers 25.5x investigative alert compression, cross-schema NTFS-Windows bridging, XAI feature attributions, "
        "and built-in Dual-Hypothesis bias safeguards."
    )

    add_h2("7.9 LIMITATIONS OF THE SYSTEM", "_Toc_NT_7_9", 44)
    add_bullet("Deep pairwise correlation and graph synthesis cap live uploads at 5,000 chronological records (with 500 preview rows in browser state).")
    add_bullet("Pure-Python PDF extraction parses embedded text streams and does not perform OCR on image-only scanned PDFs.")
    add_bullet("Auxiliary MLPClassifier (max_iter=250) can log a scikit-learn ConvergenceWarning on tiny datasets such as the 32-row Teacher Demo.")
    add_bullet("Tailwind CSS and Chart.js load from public CDNs unless bundled offline.")

    add_h2("7.10 DISCUSSION", "_Toc_NT_7_10", 44)
    add_p(
        "Quantitative and ablation metrics confirm that pairing domain ontology abstractions with Hawkes temporal coupling and contextual "
        "tri-model ensembling significantly outperforms pointwise detectors and naive window matching."
    )

    add_h2("7.11 CHAPTER SUMMARY", "_Toc_NT_7_11", 44)
    add_p("Chapter 7 analyzed NIST and synthetic experimental results alongside dashboard and PDF outputs. Chapter 8 presents conclusions.")

    # ---------------- CHAPTER 8 ----------------
    add_h1("CHAPTER 8: CONCLUSION AND FUTURE ENHANCEMENTS", "_Toc_NT_C8", 45, page_break=True)

    add_h2("8.1 INTRODUCTION", "_Toc_NT_8_1", 45)
    add_p("This chapter summarizes project achievements, operational boundaries, and future research directions for NexusTrace.")

    add_h2("8.2 CONCLUSION", "_Toc_NT_8_2", 45)
    add_p(
        "NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM (NexusTrace-X v4.0-cyber-spa) successfully resolves cross-schema "
        "correlation fragmentation, pointwise anomaly false positives, and flat alert overload across Windows Event Log and NTFS telemetry "
        "while preserving evidentiary soundness (SHA-256 verification, read-only processing, and identity_verified: false attribution guards)."
    )

    add_h2("8.3 PROJECT ACHIEVEMENTS", "_Toc_NT_8_3", 45)
    add_bullet("Unified CSV, JSON, and PDF ingestion with column aliases, UTC normalization, and repeat-upload case appending.")
    add_bullet("Forensic Action Ontology bridging Windows Event IDs and NTFS metadata plus anti-forensic indicator detection (4616, is_allocated=0, VSS1).")
    add_bullet("Hawkes Semantic Bridging (0 -> 199 bridges) and 8-hop Provenance Storylines (25.5x pair compression).")
    add_bullet("13-feature CXAI-3.0 Ensemble achieving 0.937 PR-AUC and 0.923 F1 with 0.0% mundane 7036/1130 noise.")
    add_bullet("Markov/LSA/MLP AI Copilot, Dark-Mode Cyber SPA, and ReportLab PDF investigation reporting.")

    add_h2("8.4 LIMITATIONS", "_Toc_NT_8_4", 46)
    add_p(
        "Current constraints include the 5,000-row interactive graph cap, text-stream-only PDF ingestion, CDN reliance for frontend styling/charting, "
        "and weak ontology-anchor supervision for the auxiliary neural MLP scorer."
    )

    add_h2("8.5 FUTURE ENHANCEMENTS", "_Toc_NT_8_5", 46)
    add_bullet("OCR & Binary Artifact Parsers", "Integrate Tesseract OCR for scanned PDFs and native binary .evtx / $MFT parsers.")
    add_bullet("Offline Air-Gapped Asset Bundling", "Serve compiled Tailwind CSS and Chart.js bundles locally under static/ for restricted forensic labs.")
    add_bullet("Asynchronous Worker Queues", "Offload >5,000-row provenance graph synthesis to background task workers.")
    add_bullet("Multi-Host Lateral Movement Correlation", "Extend entity graphs across endpoints via Kerberos/NTLM logon sessions.")

    add_h2("8.6 FINAL REMARKS", "_Toc_NT_8_6", 47)
    add_p(
        "NexusTrace delivers a transparent, affordable, and scientifically validated digital forensic intelligence platform suited for "
        "MCA thesis research, interactive classroom instruction, and host incident triage."
    )

    add_h2("8.7 CHAPTER SUMMARY", "_Toc_NT_8_7", 47)
    add_p("Chapter 8 concluded the report by summarizing contributions, constraints, and future enhancements.")

    # ---------------- REFERENCES ----------------
    add_h1("REFERENCES", "_Toc_NT_REF", 48, page_break=True)
    refs = [
        ("[1] J. R. Lyle, B. Guttman, J. Butler, K. Sauerwein, C. Reed, and C. Lloyd, ", "Digital Investigation Techniques: A NIST Scientific Foundation Review", ", NISTIR 8354, Gaithersburg, MD, USA, Nov. 2022."),
        ("[2] International Organization for Standardization, ", "ISO/IEC 27037:2012 – Information Technology – Security Techniques – Guidelines for Identification, Collection, Acquisition and Preservation of Digital Evidence", ", Geneva, Switzerland, 2012."),
        ("[3] B. Carrier, ", "File System Forensic Analysis", ", Boston, MA, USA: Addison-Wesley Professional, 2005."),
        ("[4] E. Casey, ", "Digital Evidence and Computer Crime: Forensic Science, Computers and the Internet", ", 3rd ed., Burlington, MA, USA: Academic Press, 2011."),
        ("[5] F. T. Liu, K. M. Ting, and Z.-H. Zhou, \"Isolation Forest,\" in ", "Proc. IEEE International Conference on Data Mining (ICDM)", ", Pisa, Italy, pp. 413–422, 2008."),
        ("[6] M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, \"LOF: Identifying Density-Based Local Outliers,\" in ", "Proc. ACM SIGMOD", ", Dallas, TX, USA, pp. 93–104, 2000."),
        ("[7] A. G. Hawkes, \"Spectra of Some Self-Exciting and Mutually Exciting Point Processes,\" ", "Biometrika", ", vol. 58, no. 1, pp. 83–90, Apr. 1971."),
        ("[8] National Institute of Standards and Technology, ", "Computer Forensic Reference Data Sets (CFReDS) – Data Leakage Case", ", Gaithersburg, MD, USA."),
        ("[9] MITRE Corporation, ", "MITRE ATT&CK Enterprise Matrix: Windows Security & Persistence Techniques", ", McLean, VA, USA."),
        ("[10] F. Pedregosa et al., \"Scikit-learn: Machine Learning in Python,\" ", "Journal of Machine Learning Research", ", vol. 12, pp. 2825–2830, 2011."),
        ("[11] W. McKinney, \"Data Structures for Statistical Computing in Python,\" in ", "Proc. 9th Python in Science Conference (SciPy)", ", pp. 56–61, 2010."),
        ("[12] F. Casino et al., \"A Systematic Literature Review of Digital Forensics Investigation Frameworks,\" ", "IEEE Access", ", vol. 9, pp. 121310–121342, 2021."),
        ("[13] S. Garfinkel, \"Digital Forensics Research: The Next Ten Years,\" ", "Digital Investigation", ", vol. 7, pp. S64–S73, 2010."),
        ("[14] M. Grinberg, ", "Flask Web Development: Developing Web Applications with Python", ", 2nd ed., O'Reilly Media, 2018."),
        ("[15] B. Nelson, A. Phillips, and C. Steuart, ", "Guide to Computer Forensics and Investigations", ", 6th ed., Cengage Learning, 2018."),
    ]
    for pre, emph, suf in refs:
        body.append(_make_ref_para(proto_ref, pre, emph, suf))

    # Re-append original sectPr (contains A4 page borders, margins & footer1.xml ref!)
    body.append(sect_pr)

    # Update Table of Contents SDT entries
    _update_toc_sdt(sdt_el, toc_entries)

    # ------------------------------------------------------------
    # 5. SERIALIZE CLEAN XML & WRITE CLONED DOCX ARCHIVE
    # ------------------------------------------------------------
    # Remove unused image relationships (rId10..rId15) while keeping rId8 (image1.png DSU logo),
    # rId9 (arch_png), rId16 (fig1), rId17 (fig2) and all non-image rels.
    rels_root = ET.fromstring(rels_bytes)
    ET.register_namespace("", "http://schemas.openxmlformats.org/package/2006/relationships")
    keep_img_rids = {"rId8", "rId9", "rId16", "rId17"}
    for rel in list(rels_root):
        if rel.attrib.get("Type", "").endswith("/image") and rel.attrib.get("Id") not in keep_img_rids:
            rels_root.remove(rel)
    new_rels_bytes = (
        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
        + ET.tostring(rels_root, encoding="utf-8")
    )

    # Enable updateFields in settings.xml so Word refreshes exact TOC page numbers cleanly
    settings_str = settings_bytes.decode("utf-8")
    if "updateFields" not in settings_str:
        settings_str = settings_str.replace(
            "</w:settings>",
            '<w:updateFields w:val="true"/></w:settings>',
        )
    new_settings_bytes = settings_str.encode("utf-8")

    # Serialize document.xml preserving original <w:document> attributes plus any emitted xmlns bindings
    raw_doc_out = ET.tostring(root, encoding="utf-8").decode("utf-8")
    emitted_open = re.search(r"<w:document[^>]+>", raw_doc_out).group(0)
    orig_attrs = dict(re.findall(r'([a-zA-Z0-9_:]+)="([^"]*)"', doc_open_tag))
    emit_attrs = dict(re.findall(r'([a-zA-Z0-9_:]+)="([^"]*)"', emitted_open))
    merged_attrs = dict(orig_attrs)
    for k, v in emit_attrs.items():
        if k not in merged_attrs:
            merged_attrs[k] = v
    merged_open = "<w:document " + " ".join(f'{k}="{v}"' for k, v in merged_attrs.items()) + ">"
    inner_body_match = re.search(r"<w:body[\s\S]*</w:body>", raw_doc_out)
    new_doc_bytes = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
        + merged_open
        + inner_body_match.group(0)
        + "</w:document>"
    ).encode("utf-8")

    OUTPUT_DOCX.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(OUTPUT_DOCX, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for name, data in other_entries.items():
            zout.writestr(name, data)
        zout.writestr("word/document.xml", new_doc_bytes)
        zout.writestr("word/_rels/document.xml.rels", new_rels_bytes)
        zout.writestr("word/settings.xml", new_settings_bytes)
        zout.writestr("word/media/image2.png", arch_png)
        zout.writestr("word/media/image9.png", fig1_png)
        zout.writestr("word/media/image10.png", fig2_png)

    print(f"Cloned & updated DOCX: {OUTPUT_DOCX} ({OUTPUT_DOCX.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
