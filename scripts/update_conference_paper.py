"""
Clone `NexusTrace_Conference_Paper.docx` directly at the OpenXML level and
generate `NexusTrace_Conference_Paper_Updated.docx`, preserving 100% of the
original page margins, line spacing, section styles, Courier New code spans,
table borders/shading, figure captions, and references while replacing:
- Author block -> Sowmya R (School of Computer Applications, DSU, Bengaluru, India)
- Reference [10] -> Formal NIST CFReDS Data Leakage Case citation
- Figs. 1-7 -> Updated architecture/pipeline diagrams and live dark-mode SPA UI captures
- Every [MISSING METRIC - USER TO PROVIDE] placeholder -> Verified numbers from
  the active machine, full NIST timeline (1,918,187 rows), and live benchmarks
- Quantitative evaluation metrics -> Contamination sensitivity (0.05/0.10/0.15),
  5-seed ablation PR-AUC/ROC-AUC, window sensitivity (+-1/5/10 min), and route/PDF latency
- Concise, peer-reviewed academic prose across Abstract and Sections I-VIII

Original `NexusTrace_Conference_Paper.docx` is left completely untouched.
"""

from copy import deepcopy
from pathlib import Path
import json
import re
import struct
import xml.etree.ElementTree as ET
import zipfile


ROOT = Path(__file__).resolve().parents[1]
ORIG_PAPER = ROOT / "NexusTrace_Conference_Paper.docx"
OUT_PAPER = ROOT / "NexusTrace_Conference_Paper_Updated.docx"
FIGS_DIR = Path(
    r"C:\Users\Sowmya\.gemini\antigravity\brain\12f4cee1-6c91-4681-8479-503817f48533\scratch\paper_figs"
)
BENCH_JSON = Path(
    r"C:\Users\Sowmya\.gemini\antigravity\brain\12f4cee1-6c91-4681-8479-503817f48533\scratch\all_benchmarks.json"
)

W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
WP_NS = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A_NS = "http://schemas.openxmlformats.org/drawingml/2006/main"
XML_NS = "http://www.w3.org/XML/1998/namespace"

W = f"{{{W_NS}}}"
WP = f"{{{WP_NS}}}"
A = f"{{{A_NS}}}"


def _png_dims(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return struct.unpack(">II", data[16:24])
    return (1400, 800)


def _clear_children_keep_ppr(p_el):
    for child in list(p_el):
        if child.tag != f"{W}pPr":
            p_el.remove(child)


def _make_rich_runs(parent_p, markup_text, code_rPr, base_rPr=None):
    """
    Parse inline **bold** and `code` spans and emit runs matching exact
    template formatting (Courier New 9.5pt for code, bold for **...**).
    """
    token_re = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`)")
    parts = token_re.split(markup_text)
    for part in parts:
        if not part:
            continue
        r = ET.SubElement(parent_p, f"{W}r")
        if part.startswith("`") and part.endswith("`"):
            r.append(deepcopy(code_rPr))
            txt = part[1:-1]
        elif part.startswith("**") and part.endswith("**"):
            rPr = deepcopy(base_rPr) if base_rPr is not None else ET.Element(f"{W}rPr")
            if rPr.find(f"{W}b") is None:
                ET.SubElement(rPr, f"{W}b")
                ET.SubElement(rPr, f"{W}bCs")
            r.append(rPr)
            txt = part[2:-2]
        else:
            if base_rPr is not None:
                r.append(deepcopy(base_rPr))
            txt = part
        t = ET.SubElement(r, f"{W}t")
        t.set(f"{{{XML_NS}}}space", "preserve")
        t.text = txt


def _clone_para_rich(proto_p, markup_text, code_rPr, base_rPr=None):
    p = deepcopy(proto_p)
    _clear_children_keep_ppr(p)
    _make_rich_runs(p, markup_text, code_rPr, base_rPr=base_rPr)
    return p


def _clone_heading(proto_p, text):
    p = deepcopy(proto_p)
    r0 = p.find(f"{W}r")
    rPr = deepcopy(r0.find(f"{W}rPr")) if (r0 is not None and r0.find(f"{W}rPr") is not None) else None
    _clear_children_keep_ppr(p)
    r = ET.SubElement(p, f"{W}r")
    if rPr is not None:
        r.append(rPr)
    t = ET.SubElement(r, f"{W}t")
    t.set(f"{{{XML_NS}}}space", "preserve")
    t.text = text
    return p


def _clone_abstract(proto_abs, body_text, code_rPr):
    p = deepcopy(proto_abs)
    runs = p.findall(f"{W}r")
    lead_rPr = deepcopy(runs[0].find(f"{W}rPr"))
    body_rPr = deepcopy(runs[1].find(f"{W}rPr"))
    _clear_children_keep_ppr(p)
    r_lead = ET.SubElement(p, f"{W}r")
    r_lead.append(lead_rPr)
    t_lead = ET.SubElement(r_lead, f"{W}t")
    t_lead.set(f"{{{XML_NS}}}space", "preserve")
    t_lead.text = "Abstract—"
    _make_rich_runs(p, body_text, code_rPr, base_rPr=body_rPr)
    return p


def _clone_keywords(proto_kw, kw_text):
    p = deepcopy(proto_kw)
    runs = p.findall(f"{W}r")
    lead_rPr = deepcopy(runs[0].find(f"{W}rPr"))
    body_rPr = deepcopy(runs[1].find(f"{W}rPr"))
    _clear_children_keep_ppr(p)
    r_lead = ET.SubElement(p, f"{W}r")
    r_lead.append(lead_rPr)
    t_lead = ET.SubElement(r_lead, f"{W}t")
    t_lead.set(f"{{{XML_NS}}}space", "preserve")
    t_lead.text = "Keywords—"
    r_b = ET.SubElement(p, f"{W}r")
    r_b.append(body_rPr)
    t_b = ET.SubElement(r_b, f"{W}t")
    t_b.set(f"{{{XML_NS}}}space", "preserve")
    t_b.text = kw_text
    return p


def _clone_figure(proto_img_p, png_bytes, width_in, title_str, descr_str):
    p = deepcopy(proto_img_p)
    px_w, px_h = _png_dims(png_bytes)
    cx = int(width_in * 914400)
    cy = int(cx * (px_h / max(1, px_w)))
    inl = p.find(f".//{WP}inline")
    if inl is not None:
        ext = inl.find(f"{WP}extent")
        if ext is not None:
            ext.set("cx", str(cx))
            ext.set("cy", str(cy))
        dpr = inl.find(f"{WP}docPr")
        if dpr is not None:
            dpr.set("title", title_str)
            dpr.set("descr", descr_str)
            dpr.set("name", f"{title_str.lower().replace(' ', '')}.png")
        xfrm_ext = inl.find(f".//{A}xfrm/{A}ext")
        if xfrm_ext is not None:
            xfrm_ext.set("cx", str(cx))
            xfrm_ext.set("cy", str(cy))
    return p


def _clone_table(proto_tbl, headers, rows, col_widths_dxa, code_rPr=None):
    tbl = deepcopy(proto_tbl)
    old_rows = tbl.findall(f"{W}tr")
    hdr_proto = deepcopy(old_rows[0])
    body_proto = deepcopy(old_rows[1]) if len(old_rows) > 1 else deepcopy(old_rows[0])

    grid = tbl.find(f"{W}tblGrid")
    if grid is not None:
        for c in list(grid):
            grid.remove(c)
        for w in col_widths_dxa:
            gc = ET.SubElement(grid, f"{W}gridCol")
            gc.set(f"{W}w", str(w))

    tblPr = tbl.find(f"{W}tblPr")
    if tblPr is not None:
        tblW = tblPr.find(f"{W}tblW")
        if tblW is not None:
            tblW.set(f"{W}w", str(sum(col_widths_dxa)))

    for r in old_rows:
        tbl.remove(r)

    def make_row(row_proto, vals, is_hdr=False):
        tr = deepcopy(row_proto)
        tcs = tr.findall(f"{W}tc")
        tc_proto = deepcopy(tcs[-1])
        for tc in tcs:
            tr.remove(tc)
        for ci, val in enumerate(vals):
            tc = deepcopy(tc_proto)
            tcPr = tc.find(f"{W}tcPr")
            if tcPr is not None:
                tcW = tcPr.find(f"{W}tcW")
                if tcW is not None:
                    tcW.set(f"{W}w", str(col_widths_dxa[ci]))
            p_cell = tc.find(f"{W}p")
            r_old = p_cell.find(f"{W}r")
            rPr_cell = deepcopy(r_old.find(f"{W}rPr")) if (r_old is not None and r_old.find(f"{W}rPr") is not None) else None
            _clear_children_keep_ppr(p_cell)
            if code_rPr is not None and "`" in str(val):
                tbl_code_rPr = deepcopy(code_rPr)
                sz = tbl_code_rPr.find(f"{W}sz")
                szCs = tbl_code_rPr.find(f"{W}szCs")
                if sz is not None:
                    sz.set(f"{W}val", "17")
                if szCs is not None:
                    szCs.set(f"{W}val", "17")
                _make_rich_runs(p_cell, str(val), tbl_code_rPr, base_rPr=rPr_cell)
            else:
                r = ET.SubElement(p_cell, f"{W}r")
                if rPr_cell is not None:
                    r.append(rPr_cell)
                t = ET.SubElement(r, f"{W}t")
                t.set(f"{{{XML_NS}}}space", "preserve")
                t.text = str(val)
            tr.append(tc)
        return tr

    tbl.append(make_row(hdr_proto, headers, is_hdr=True))
    for rv in rows:
        tbl.append(make_row(body_proto, rv, is_hdr=False))
    return tbl


def main():
    bench = json.loads(BENCH_JSON.read_text(encoding="utf-8"))
    tl = bench["timeline_inspection"]
    wn = bench["windows_norm"]
    nn = bench["ntfs_norm"]
    itg = bench["integrate"]
    dsc = bench["dataset_corr"]
    wb = bench["web_and_eval"]["web_upload"]
    cs = bench["web_and_eval"]["contamination_sensitivity"]
    ws = bench["web_and_eval"]["window_sensitivity"]
    rb = bench["web_and_eval"]["route_benchmarks"]

    with zipfile.ZipFile(ORIG_PAPER, "r") as zin:
        doc_bytes = zin.read("word/document.xml")
        doc_str = doc_bytes.decode("utf-8")
        other_entries = {
            name: zin.read(name)
            for name in zin.namelist()
            if name != "word/document.xml" and not name.startswith("word/media/")
        }

    # Preserve every original xmlns declaration cleanly
    doc_open_tag = re.search(r"<w:document[^>]+>", doc_str).group(0)
    seen_uris = set()
    for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9]+)="([^"]+)"', doc_str):
        if uri not in seen_uris:
            ET.register_namespace(prefix, uri)
            seen_uris.add(uri)

    root = ET.fromstring(doc_bytes)
    body = root.find(f"{W}body")

    # ------------------------------------------------------------
    # SNAPSHOT ORIGINAL TEMPLATE PROTOTYPES (100% EXACT STYLES)
    # ------------------------------------------------------------
    p_title = deepcopy(body[0])
    p_author = deepcopy(body[1])
    p_aff1 = deepcopy(body[2])
    p_aff2 = deepcopy(body[3])
    p_email = deepcopy(body[4])
    p_abs = deepcopy(body[5])
    p_kw = deepcopy(body[6])
    p_h1 = deepcopy(body[7])       # "I. INTRODUCTION"
    p_body = deepcopy(body[8])     # Indented justified 10pt body
    p_bullet = deepcopy(body[12])  # ListParagraph bullet
    p_bullet_bold = deepcopy(body[44])  # Bullet with bold lead-in + Courier New code spans
    p_h2 = deepcopy(body[20])      # "A. ..." bold italic
    p_h3 = deepcopy(body[55])      # "1) ..." bold italic indented
    p_eq1 = deepcopy(body[74])     # Centered equation + right eq number
    p_eq2 = deepcopy(body[75])
    p_eq3 = deepcopy(body[76])
    p_tbl_cap = deepcopy(body[50])
    p_tbl_2 = deepcopy(body[51])
    p_tbl_3 = deepcopy(body[62])
    p_tbl_4 = deepcopy(body[112])
    p_fig_cap = deepcopy(body[37])
    p_fig_1 = deepcopy(body[36])
    p_fig_2 = deepcopy(body[40])
    p_fig_3 = deepcopy(body[94])
    p_fig_4 = deepcopy(body[96])
    p_fig_5 = deepcopy(body[99])
    p_fig_6 = deepcopy(body[101])
    p_fig_7 = deepcopy(body[103])
    p_spacer = deepcopy(body[52])  # Empty paragraph after tables
    p_ref = deepcopy(body[161])    # Hanging indent 9.5pt reference
    sect_pr = deepcopy(body[-1])

    # Courier New rPr extracted straight from [044]
    code_rPr = deepcopy(p_bullet_bold.findall(f"{W}r")[2].find(f"{W}rPr"))

    # Load updated PNG figures
    fig_bytes = {
        "rId7": (FIGS_DIR / "fig1_pipeline.png").read_bytes(),
        "rId8": (FIGS_DIR / "fig2_architecture.png").read_bytes(),
        "rId9": (FIGS_DIR / "fig3_upload.png").read_bytes(),
        "rId10": (FIGS_DIR / "fig4_overview.png").read_bytes(),
        "rId11": (FIGS_DIR / "fig5_storyline.png").read_bytes(),
        "rId12": (FIGS_DIR / "fig6_analytics.png").read_bytes(),
        "rId13": (FIGS_DIR / "fig7_anomalies.png").read_bytes(),
    }
    rel_targets = {
        "word/media/ee559b74eec76448b0a801a60c3466d4222b7979.png": fig_bytes["rId7"],
        "word/media/d15a2902d1a90c1e54b4d3ac723da4b88a0a85d2.png": fig_bytes["rId8"],
        "word/media/4034e4cd65071da893e6b956b48880e5caaf9d6d.png": fig_bytes["rId9"],
        "word/media/88b2da902000a2d58bfbc091260fb2f3585301ed.png": fig_bytes["rId10"],
        "word/media/cc6baa7201d3b155b43587903a1403275dbe73f2.png": fig_bytes["rId11"],
        "word/media/830f477e1004ef2b92de248d9d0b91f63980e604.png": fig_bytes["rId12"],
        "word/media/cd57ecc8fa2a1684f565388d85051c1511ce856f.png": fig_bytes["rId13"],
    }

    # Clear old body and rebuild cleanly from template prototypes
    for el in list(body):
        body.remove(el)

    def add_b(text):
        body.append(_clone_para_rich(p_body, text, code_rPr))

    def add_bul(text):
        body.append(_clone_para_rich(p_bullet, text, code_rPr))

    def add_h1(text):
        body.append(_clone_heading(p_h1, text))

    def add_h2(text):
        body.append(_clone_heading(p_h2, text))

    def add_h3(text):
        body.append(_clone_heading(p_h3, text))

    def add_tcap(text):
        body.append(_clone_heading(p_tbl_cap, text))

    def add_fcap(text):
        body.append(_clone_heading(p_fig_cap, text))

    # ------------------------------------------------------------
    # TITLE, AUTHOR, ABSTRACT & KEYWORDS
    # ------------------------------------------------------------
    body.append(_clone_heading(
        p_title,
        "NexusTrace: Ontology-Bridged Cross-Source Correlation, Provenance Storyline Reconstruction, and Contextual Anomaly Detection over Windows Event Log and NTFS Artefacts",
    ))
    body.append(_clone_heading(p_author, "Sowmya R"))
    body.append(_clone_heading(p_aff1, "School of Computer Applications, Dayananda Sagar University"))
    body.append(_clone_heading(p_aff2, "Bengaluru, India"))
    body.append(_clone_heading(p_email, "SCA25MCA137"))

    body.append(_clone_abstract(
        p_abs,
        "Digital forensic examinations require investigators to relate events across heterogeneous host artefacts whose schemas, timestamp semantics, and record volumes differ substantially. "
        "This paper presents NexusTrace, a metadata-preserving timeline intelligence platform spanning both chunked offline preparation and interactive web analysis. "
        "In offline batch mode, NexusTrace normalizes raw Windows Event Log and NTFS records while retaining original identifiers and metadata, flags Unix epoch=1 placeholder NTFS timestamps (`64` in the NIST CFReDS Data Leakage Case), "
        f"and external-sorts `{tl['integrated_total_rows']:,}` records (`{tl['integrated_source_counts']['Windows Event Log']:,}` Windows, `{tl['integrated_source_counts']['NTFS File System']:,}` NTFS) in `{itg['runtime_sec']:.1f}` s at `{itg['peak_rss_mb']:.1f}` MB peak RSS via SQLite. "
        "In interactive mode, a Flask application and dark-mode Single-Page Application accept CSV, JSON, and text-stream PDF uploads up to 100 MB (with SHA-256 verification and stateful case appending), bridge disjoint Windows–NTFS schemas using a Forensic Action Ontology and Hawkes exponential-decay scoring, "
        "compress pairwise correlations into Weighted PageRank Incident Storylines with Dual-Hypothesis counter-explanations, and rank unusual events via a 13-feature Contextual Tri-Model Ensemble (Isolation Forest, Local Outlier Factor, and Robust MAD) paired with routed ReportLab PDF export. "
        "On the curated 914-row NIST demonstration sample, NexusTrace generates `199` ontology-bridged cross-source associations (`204` raw pairs compressed into `8` storylines, `25.5x` reduction), eliminates mundane Event `7036`/`1130` telemetry from anomaly alerts (`6.52%` to `0.0%` across `0.05`–`0.15` contamination cutoffs), and achieves `0.937 ± 0.021` PR-AUC on a 5-seed synthetic DFIR benchmark. "
        "Twenty-six automated checks pass across five test modules, and an additional chunked check passes on all `1,907,945` raw NIST NTFS rows.",
        code_rPr,
    ))
    body.append(_clone_keywords(
        p_kw,
        "Digital forensics, Windows Event Log, NTFS, Hawkes temporal correlation, provenance graph, Isolation Forest, Local Outlier Factor, explainable anomaly detection, SHA-256, Flask.",
    ))

    # ------------------------------------------------------------
    # I. INTRODUCTION
    # ------------------------------------------------------------
    add_h1("I. INTRODUCTION")
    add_b(
        "Digital forensics requires recovering, preserving, and interpreting traces of system activity without altering source media [1]. "
        "On Windows hosts, a single execution or account change typically spans Windows Security/System Event Logs and NTFS Master File Table (`$MFT`) or USN Journal records, each with incompatible schemas and different timestamp semantics [2], [3]. "
        "Reconstructing an attack narrative therefore depends on aligning both evidence sources along a shared, verifiable timeline."
    )
    add_b(
        "Three technical bottlenecks hinder reliable timeline synthesis. First, case scale routinely reaches millions of records, exceeding naïve in-memory joins [6]. "
        "Second, NTFS records contain corrupt or placeholder values such as Unix `epoch=1` (`1970-01-01T00:00:01Z`), which fabricate spurious correlations unless explicitly filtered. "
        "Third, real Windows and NTFS schemas are frequently disjoint: in the NIST Data Leakage Case sample (`N=914`), Windows records carry `computer_name` and sparse `user_sid`, whereas NTFS records carry `filename` and `inode` without user or host keys, yielding `0` exact-entity joins while pointwise Isolation Forests flood analysts with high-frequency background noise (e.g., Windows Event `7036`)."
    )
    add_b(
        "NexusTrace addresses these challenges across a bounded-memory batch pipeline and an interactive Flask web platform backed by Python, pandas, NumPy, scikit-learn, Chart.js, and ReportLab. "
        "The concrete contributions of this work are:"
    )
    add_bul("deterministic metadata-preserving normalization that retains original identifiers (`WIN-`, `NTFS-`) and timestamps while isolating `epoch=1` placeholders from correlation;")
    add_bul("bounded-memory SQLite external merge sorting with atomic `os.replace` publication and streaming cross-source correlation across `1,918,187` integrated NIST records;")
    add_bul("a Forensic Action Ontology paired with `searchsorted` Hawkes temporal-decay bridging and Weighted PageRank Provenance Storylines incorporating Dual-Hypothesis anti-bias reasoning;")
    add_bul("a 13-feature Contextual Tri-Model Ensemble (`CXAI-3.0`: Isolation Forest, LOF, and Robust MAD) with cyclic time encodings, neighborhood Shannon entropy, cross-source coupling, and mundane-noise suppression; and")
    add_bul("stateful CSV/JSON/PDF ingestion (`<=100` MB, repeat-upload appending), live dark-mode Single-Page Application triage views, and routed ReportLab PDF reporting verified with empirical runtime and memory benchmarks.")

    # ------------------------------------------------------------
    # II. RELATED WORK
    # ------------------------------------------------------------
    add_h1("II. RELATED WORK")
    add_h2("A. Digital Forensic Process and Timeline Analysis")
    add_b(
        "ISO/IEC 27037 establishes evidence handling standards [1], while Carrier [2] and Casey [3] detail NTFS metadata semantics and evidentiary examination. "
        "Hargreaves and Patterson introduced automated timeline abstraction from low-level artefacts into higher-level events [4], and Chabot et al. formalized semantic timeline representation [5]. "
        "Garfinkel identified growing dataset scale as a persistent bottleneck [6], and Casino et al. surveyed recent research across digital forensics [7]."
    )
    add_h2("B. Tools, Datasets and Event Semantics")
    add_b(
        "Plaso (`log2timeline`) extracts heterogeneous timestamped artefacts into unified timelines [8], and commercial platforms such as EnCase and FTK provide broad indexing capabilities. "
        "Public evaluation relies on the NIST Computer Forensic Reference Data Sets (CFReDS) [9], including the Data Leakage Case Windows and NTFS CSV corpus [10]. "
        "Security event auditing semantics follow Microsoft Security Log documentation [11]. Unlike rule-only log viewers, NexusTrace bridges disjoint Windows Event IDs and NTFS structures through explicit cross-role affinity weights and Hawkes excitation decay [21]."
    )
    add_h2("C. Anomaly Detection in Unsupervised Telemetry")
    add_b(
        "Chandola et al. survey anomaly formulations across point and contextual outliers [12]. Isolation Forest [13] isolates rare observations via random splits without labels, while Local Outlier Factor (LOF) measures local density ratios [22]; both are implemented in scikit-learn [14]. "
        "Pointwise Isolation Forests operating purely on frequency or string length fail on bursty host logs, motivating our 13-feature contextual formulation combining cyclic temporal encodings, local burst velocity, rolling window entropy, cross-source proximity, and Robust Median Absolute Deviation (MAD)."
    )
    add_h2("D. Design Requirements")
    add_b("The literature establishes five engineering criteria satisfied by NexusTrace:")
    add_bul("provenance metadata (`original_*`, SHA-256 digests, and unique source IDs) must remain intact after schema normalization;")
    add_bul("suspected placeholder timestamps (`epoch=1`) must be flagged and excluded prior to correlation;")
    add_bul("full-dataset integration and cross-source indexing must operate within bounded memory;")
    add_bul("automated chains and storylines must enforce conservative interpretation (`identity_verified=False` unless corroborated by shared SIDs and paired with benign counter-hypotheses); and")
    add_bul("machine-learning risk scores must provide feature attributions, explicit model parameters, and honest validation boundaries.")

    # ------------------------------------------------------------
    # III. PROPOSED SYSTEM AND ARCHITECTURE
    # ------------------------------------------------------------
    add_h1("III. PROPOSED SYSTEM AND ARCHITECTURE")
    add_h2("A. System Overview")
    add_b(
        "NexusTrace operates in two complementary modes sharing a unified evidence schema (Fig. 1). "
        "In offline mode (`A`), chunked normalizers process raw Windows Event and NTFS CSV files, SQLite external sort (`evidence_integrator.py`) orders valid entries monotonically, and `dataset_correlation.py` streams `100,000`-row chunks to detect cross-source pairs without materializing the full timeline in RAM. "
        "In interactive mode (`B`), investigators upload `.csv`, `.json`, or `.pdf` files (`<=100` MB) or append subsequent files onto an active case; the Flask backend hashes the upload, runs ontology enrichment, Hawkes correlation, multi-hop chain reconstruction, Contextual Tri-Model anomaly detection, Provenance Graph synthesis, and Markov/LSA/MLP AI analytics, renders results in a dark-mode SPA, and exports routed ReportLab PDF reports."
    )
    body.append(_clone_figure(p_fig_1, fig_bytes["rId7"], 6.25, "Fig. 1", "Updated NexusTrace dual-mode pipeline with ontology, provenance storylines, CXAI-3.0, AI Copilot, and routed PDF export."))
    add_fcap("Fig. 1.  NexusTrace processing pipeline: (A) chunked offline dataset preparation and (B) interactive analysis of CSV/JSON/PDF uploads with routed PDF export.")

    add_h2("B. System Architecture")
    add_b(
        "The platform follows a three-layer separation (Fig. 2). The presentation layer (`templates/dashboard.html`, `static/js/dashboard.js`) implements a responsive dark-mode (`#070b14`) five-view SPA using Tailwind CSS and Chart.js 4.4.3, eliminating page reloads while offloading raw JSON metadata into clickable slide-over drawers. "
        "The application layer (`app.py`, Flask [15]) exposes `/`, `/health`, `/api/case/<id>`, `/api/analyze`, `/api/analyze-sample`, `/api/analyze-teacher-demo`, `/api/ai-copilot`, `/export/report/<id>`, `/export/report/<id>/view`, and `/export/json/<id>`, enforcing RFC-8259 sanitization (`_sanitize_json()` with `allow_nan=False`). "
        "The analytics layer (`modules/`) houses 13 decoupled modules spanning interactive intelligence and offline batch processing."
    )
    body.append(_clone_figure(p_fig_2, fig_bytes["rId8"], 6.25, "Fig. 2", "Updated three-layer architecture of NexusTrace mapped to workspace modules."))
    add_fcap("Fig. 2.  Three-layer architecture of NexusTrace mapped to the active workspace modules.")

    add_h2("C. Core Design Principles and Technical Novelties")
    add_bul("**Evidence preservation.** Original timestamps, Event IDs, and epoch values remain in `original_*` fields alongside `WIN-`/`NTFS-` identifiers; multi-file appending re-keys colliding IDs explicitly via short UUID suffixes rather than overwriting prior evidence.")
    add_bul("**Timestamp-quality filtering.** NTFS rows with `epochtime == 1` (`64` rows in NIST NTFS data) receive `timestamp_quality = \"Suspected Placeholder\"` and `timestamp_usable_for_correlation = False`, preventing false epoch-zero matches during integration and correlation.")
    add_bul("**Conservative Dual-Hypothesis interpretation.** Correlation pairs and multi-hop incidents set `identity_verified = True` only on shared non-empty `user_sid`, and every Provenance Storyline pairs its investigative claim with an explicit benign counter-hypothesis (e.g., W32Time NTP resync vs. Event `4616` tampering).")
    add_bul("**Bounded-memory SQLite sorting with atomic commit.** `evidence_integrator.py` inserts normalized chunks into an indexed temporary SQLite database, writes sorted output to a temp file with `fsync`, and commits via atomic `os.replace`, isolating peak RSS to `405.16` MB on a `955` MB timeline.")

    add_h2("D. Implementation Environment")
    add_b(
        "All experiments and runtime measurements in this study were executed directly on the development workstation running **Windows 11 (`10.0.26300-SP0`)**, "
        "**13th Gen Intel Core i5-13420H (12 logical CPUs)**, and **15.65 GB RAM**, using **Python 3.14.5** with Flask `3.1.3`, Werkzeug `3.1.9`, "
        "pandas `3.1.0`, NumPy `2.5.4`, scikit-learn `1.9.1`, joblib `1.6.0`, Matplotlib `3.11.2`, and ReportLab `5.1.0`. Table I summarizes the stack."
    )
    add_tcap("TABLE I.  Software Implementation Environment (Verified Active Versions)")
    body.append(_clone_table(
        p_tbl_2,
        ["Software Component", "Verified Version and Role"],
        [
            ["Python Runtime", "Python 3.14.5 (`.venv`) executing backend analytics and batch pipelines"],
            ["Flask / Werkzeug [15]", "Flask 3.1.3, Werkzeug 3.1.9 routing REST APIs, uploads (`<=100` MB), and PDF/JSON exports"],
            ["Frontend SPA", "HTML5, Tailwind CSS, ES6 JavaScript (`dashboard.js`), Chart.js 4.4.3 (5-view cyber dashboard)"],
            ["pandas [16] & NumPy [17]", "pandas 3.1.0, NumPy 2.5.4 for chunked CSV normalization, `searchsorted`, and UTC alignment"],
            ["scikit-learn [14] & joblib", "scikit-learn 1.9.1 (`IsolationForest`, `LocalOutlierFactor`, `TfidfVectorizer`, `TruncatedSVD`, `KMeans`, `MLPClassifier`), joblib 1.6.0"],
            ["SQLite (`sqlite3`) [18]", "Embedded temporary disk sort (`ORDER BY _sort_key, _sequence`) for multi-million-row integration"],
            ["`hashlib` [19]", "Block-wise (4096-byte) SHA-256 cryptographic digest computation attached to `source_file_hash`"],
            ["ReportLab [20] & Matplotlib", "ReportLab 5.1.0 (routed multi-section investigation PDFs); Matplotlib 3.11.2 (evaluation plots)"],
        ],
        [2600, 6486],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    # ------------------------------------------------------------
    # IV. SYSTEM DESIGN AND FUNCTIONAL MODULES
    # ------------------------------------------------------------
    add_h1("IV. SYSTEM DESIGN AND FUNCTIONAL MODULES")
    add_b("NexusTrace decomposes forensic ingestion, ontology alignment, correlation, reconstruction, provenance synthesis, XAI scoring, and reporting into thirteen cooperating Python modules.")

    add_h2("A. System Modules")
    add_h3("1) Web Controller (`app.py`)")
    add_b(
        "The controller exposes `POST /api/analyze` accepting `.csv`, `.json`, and `.pdf` uploads up to `100` MB (`MAX_CONTENT_LENGTH`) with optional `append_case_id` merging, alongside built-in benchmark endpoints `POST /api/analyze-sample` (NIST 914 rows) and `POST /api/analyze-teacher-demo` (32 rows), interactive `POST /api/ai-copilot`, and routed PDF/JSON exports (`/export/report/<case_id>`, `/export/report/<case_id>/view`, `/export/json/<case_id>`). "
        "For interactive responsiveness, deep pairwise correlation and Provenance Graph construction cap live web datasets at `5,000` chronological records (`500` rows in browser `records_preview`). Every persisted JSON file in `reports/cases/` passes recursive `_sanitize_json()` validation (`allow_nan=False`)."
    )

    add_h3("2) Evidence Engine (`evidence_engine.py`)")
    add_b(
        "Computes 4096-byte block SHA-256 digests (`calculate_file_hash`), maps variant column names via `COLUMN_ALIASES` (e.g., `TimeCreated`/`datetime` to `timestamp`, `source_name`/`channel` to `source`), parses mixed timestamps to UTC, enforces unique `evidence_id` values (assigning UUID4 when absent), and extracts text lines from compressed `/FlateDecode` PDF streams (`_extract_records_from_pdf`) so valid forensic PDFs never fail with zero records."
    )

    add_h3("3) Forensic Action Ontology (`forensic_ontology.py`)")
    add_b(
        "Resolves schema incompatibility between Windows Event Logs and NTFS records by mapping Windows Event IDs (Table II) and NTFS attributes (`is_allocated`, `file_executable`, `.lnk`, `$MFT`, `VSS1:`) into unified roles (such as `ACCOUNT_CREATION`, `PRIVILEGE_GROUP_CHANGE`, `CLOCK_MODIFICATION`, `EXECUTABLE_ARTIFACT`, `SHADOW_VOLUME_ARTIFACT`, and `DELETED_OR_UNALLOCATED_ARTIFACT`) with MITRE ATT&CK tactic hints and investigative salience weights (`0.22`–`0.92`). `detect_anti_forensic_indicators()` scans explicitly for Event `4616` clock changes, unallocated NTFS entries, and `VSS1:` shadow-copy divergences."
    )
    add_tcap("TABLE II.  Extended Windows Event Ontology and Reconstruction Roles")
    body.append(_clone_table(
        p_tbl_3,
        ["Event ID", "Normalized / Ontology Role", "Incident Reconstruction & Tactic Scope"],
        [
            ["4616", "System Time Changed (`CLOCK_MODIFICATION`)", "Defense Evasion / Anti-Forensic indicator (`TA0005`); salience `0.85`"],
            ["4624", "Successful Login (`SESSION_AUTHENTICATION`)", "Target of authentication (`4625->4624`) and explicit-credential (`4648->4624`) chains"],
            ["4625", "Failed Login (`CREDENTIAL_FAILURE`)", "Trigger of authentication sequence (`4625->4624`) and brute-force burst chains"],
            ["4648", "Explicit Credential Logon (`EXPLICIT_CREDENTIAL_USE`)", "Trigger of explicit-credential sequence (`4648->4624`) and privilege escalation"],
            ["4672", "Special Privilege Assignment (`PRIVILEGE_ASSIGNMENT`)", "Multi-hop post-logon escalation chain (`4625/4648->4624->4672`)"],
            ["4720 / 4722 / 4724", "Account Created / Enabled / Reset", "Multi-hop persistence chain (`4720->4722->4724->4728->4732->4738`)"],
            ["4728 / 4732 / 4738", "Security Group / Account Modified", "Account lifecycle completion (`4720->4728` and 6-to-8-hop privilege chains)"],
            ["7036", "Service State Change (`SERVICE_STATE_CHANGE`)", "Routine system background telemetry (`salience 0.24`); suppressed in anomaly triage"],
        ],
        [1500, 3200, 4386],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h3("4) Windows & NTFS Batch Normalizers (`windows_event_normalizer.py`, `ntfs_normalizer.py`)")
    add_b(
        "`prepare_event_dataset.py` normalizes raw Windows Event Log CSVs in `50,000`-row chunks while retaining `original_event_id`, `user_sid`, `execution_process_id`, and `computer_name` under `WIN-<id>` identifiers. "
        "`ntfs_normalizer.py` streams raw NTFS CSVs in `100,000`-row chunks, maps `epochtime == 1` to `\"Suspected Placeholder\"` (`timestamp_usable_for_correlation = False`), retains up to 14 NTFS metadata attributes, and assigns neutral `\"NTFS File-System Record\"` labels under `NTFS-<id>` identifiers."
    )

    add_h3("5) Bounded-Memory Evidence Integrator (`evidence_integrator.py`)")
    add_b(
        "Computes the union schema across normalized Windows and NTFS files (placing seven core columns first), inserts valid chunks into an indexed temporary SQLite table with integer UTC `_sort_key` and autoincrement `_sequence`, filters placeholder NTFS entries from correlation eligibility, exports sorted rows in `100,000`-row batches, flushes with `os.fsync`, and publishes atomically via `os.replace`."
    )

    add_h3("6) Hawkes & Streaming Correlation Engines (`correlation_engine.py`, `dataset_correlation.py`)")
    add_b(
        "For interactive analysis, `correlate_events()` groups records by source, indexes target timestamps via NumPy `searchsorted` within `±time_window_minutes`, and ranks cross-source candidates using a Hawkes exponential-decay [21] Semantic Bridge score (`tau = max(1.5, W / 2.5)`) incorporating cross-role ontology affinity, mean salience, `exp(-diff_min / tau)`, and a `+0.25` shared-entity boost across five entity columns (`computer_name`, `user_sid`, `file_path`, `filename`, `execution_process_id`). "
        "Pairs classify into `Entity-Supported Context`, `Shadow-Volume Anchor`, `Semantic-Causal Bridge` (`>= 0.40`), or `Temporal Proximity`. "
        "For full-scale batch scans, `dataset_correlation.py` streams `100,000`-row chunks using a bounded rolling NTFS buffer, verifying monotonic order and returning up to `50,000` matches (`±5` min default)."
    )

    add_h3("7) Incident Reconstruction & Provenance Graph (`incident_reconstruction.py`, `provenance_graph.py`)")
    add_b(
        "`incident_reconstruction.py` extracts three one-to-one 2-event patterns (`4625->4624`, `4720->4728`, `4648->4624`) plus multi-hop cascades (`reconstruct_multi_hop_chains`, up to 8 hops across `4720->4722->4724->4728->4732->4738`, `4625/4648->4624->4672`, and `4616` tampering). Note that both numeric `original_event_id` and normalized labels (including `4728` mappings) are matched cleanly. "
        "`provenance_graph.py` then constructs a directed heterogeneous Provenance Graph with four typed edges (`CAUSAL_SEQUENCE`, `SEMANTIC_CROSS_BRIDGE`, `SHADOW_DIVERGENCE`, `ENTITY_COHERENCE`), executes 25-iteration Weighted PageRank centrality, merges connected components into ranked **Incident Storylines** (`25.5x` pair compression on NIST data), and generates Dual Hypotheses (`investigative_hypothesis` + `benign_counter_hypothesis`) with verification checklists."
    )

    add_h3("8) Contextual Anomaly Detection & AI Copilot (`anomaly_detection.py`, `ai_forensic_copilot.py`)")
    add_b(
        "`CXAI-3.0` (`anomaly_detection.py`) requires `n >= 20` records and constructs 13 `RobustScaler`-normalized features: 4 cyclic encodings (`hour_sin`/`cos`, `weekday_sin`/`cos`, Eq. 1), source/event log frequencies and self-information bits (`-log2 P(e)`, Eq. 2), description length log, 30-second local burst density, inter-arrival log, rolling neighborhood Shannon entropy (11-event window), nearest cross-source temporal coupling `exp(-min_dt / 60)`, and `forensic_role_risk`. "
        "It fuses three complementary unsupervised detectors—200-tree Isolation Forest (`0.40`), Local Outlier Factor (`0.25`, `k = min(20, max(5, n-1))`), and Weighted Robust MAD (`0.25`)—with `0.10` ontology salience and attenuates mundane high-frequency telemetry (`P(e) > 0.15` and salience `< 0.30`, Eq. 3). "
        "Each flagged record outputs top Z-score feature attributions and counterfactual hints. `ai_forensic_copilot.py` adds a Laplace-smoothed (`alpha=0.5`) Markov role transition surprisal matrix, `TfidfVectorizer` + `TruncatedSVD` + `KMeans` behavioral clustering, an auxiliary `32x16` self-trained `MLPClassifier`, and case-grounded Q&A."
    )
    body.append(_clone_para_rich(p_eq1, "\thour_sin = sin(2πt / 24),   hour_cos = cos(2πt / 24)\t(1)", code_rPr))
    body.append(_clone_para_rich(p_eq2, "\tfreq_log(x) = ln(1 + n(x)),   self_info(x) = −log2 P(x)\t(2)", code_rPr))
    body.append(_clone_para_rich(p_eq3, "\tensemble(x) = g_routine(x) · (0.40·s_IF + 0.25·s_LOF + 0.25·s_MAD + 0.10·sal(x))\t(3)", code_rPr))
    add_b("where `g_routine(x) = 0.62` when `P(x) > 0.15` and `sal(x) < 0.30` (else `1.0`), ensuring high-volume routine logs do not drown rare security alerts.")

    add_h3("9) Routed Report Generator (`report_generator.py`)")
    add_b(
        "Integrated directly into `app.py` via `/export/report/<case_id>` (download) and `/export/report/<case_id>/view` (inline browser preview with `X-Content-Type-Options: nosniff`), `report_generator.py` builds multi-section ReportLab [20] A4 PDFs summarizing case metadata, SHA-256 checksums, Hawkes correlations, multi-hop incidents, Contextual XAI rationales, anti-forensic indicators, and Dual-Hypothesis storyline tables."
    )

    add_h2("B. Normalized Schema, I/O Contract and Analytical Parameters")
    add_b("All integrated records adhere to a 34-column normalized schema merging core timeline columns with Windows and NTFS metadata (Table III) governed by the analytical parameters in Table IV.")
    add_tcap("TABLE III.  Normalized Evidence Schema")
    body.append(_clone_table(
        p_tbl_3,
        ["Field(s)", "Origin", "Forensic Purpose"],
        [
            ["`timestamp`, `source`, `event_type`, `description`", "Both", "Core normalized timeline attributes across CSV, JSON, and PDF inputs"],
            ["`evidence_id`", "Both", "Unique identifier (`WIN-…`, `NTFS-…`, or `PDF-…`; UUID-suffixed on merge)"],
            ["`timestamp_quality`, `timestamp_usable_for_correlation`", "NTFS / Batch", "Flags `epoch=1` placeholders (`Suspected Placeholder`) and correlation eligibility"],
            ["`original_timestamp`, `original_datetime`, `original_epoch`", "NTFS", "Unmodified source timestamps preserved for audit verification"],
            ["`original_event_id`", "Windows", "Raw Windows Event ID for ontology and multi-hop chain matching"],
            ["`computer_name`, `user_sid`, `execution_process_id`, `channel`", "Windows", "Host, actor SID, and process identifiers enabling identity checks"],
            ["`filename`, `file_path`, `inode`, `sha_256`, `is_allocated`", "NTFS", "File-system metadata and deleted/VSS artifact detection"],
            ["`source_file_hash`", "Upload Path", "SHA-256 digest of uploaded evidence file stored on every record"],
        ],
        [3300, 1200, 4586],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_tcap("TABLE IV.  Verified Analytical Configuration Parameters")
    body.append(_clone_table(
        p_tbl_3,
        ["Component", "Parameter", "Configured Value"],
        [
            ["Web upload (`app.py`)", "Limit; accepted formats; interactive cap", "100 MB; CSV, JSON, PDF (+append); 5,000 rows"],
            ["`correlate_events`", "Window; Hawkes tau; max/event; result cap", "±10 min; `max(1.5, W/2.5)`; 3; 500"],
            ["`analyze_dataset_correlations`", "Window; max/event; result cap; chunk size", "±5 min; 3; 50,000; 100,000 rows"],
            ["Incident & Multi-Hop", "Pairing window; patterns; max hop depth", "0–10 min; 3 pairwise + multi-hop up to 8 hops"],
            ["`detect_anomalies` (`CXAI-3.0`)", "IF trees; LOF k; features; contamination; min n", "200; `min(20, max(5, n-1))`; 13; 0.10; 20"],
            ["Offline normalizers", "Windows chunk size; NTFS chunk size", "50,000 rows; 100,000 rows"],
        ],
        [2400, 3100, 3586],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    # ------------------------------------------------------------
    # V. IMPLEMENTATION AND DASHBOARD INTERFACE
    # ------------------------------------------------------------
    add_h1("V. IMPLEMENTATION")
    add_b(
        "The interactive frontend replaces the static server-rendered template with a dark-mode (`#070b14`) five-view Cyber SPA (`templates/dashboard.html`, `static/js/dashboard.js`) engineered to reduce visual clutter while keeping forensic evidence inspectable. "
        "Fig. 3 illustrates the multi-format ingestion modal (`CSV`, `JSON`, and text-stream `PDF` up to 100 MB), featuring an explicit `Append & merge records into active case` toggle, client-side `<input type=\"file\">` reset prior to upload (fixing repeat-upload drops), and one-click triggers for the 32-row Teacher Demo and 914-row NIST sample. "
        "Fig. 4 presents the Overview KPI workspace on the 914-record NIST sample, displaying synchronized counters (`914` processed records, `92` anomalies flagged, `11` anti-forensic signals, `8` storylines at `25.5x` pair compression), throughput sparkline, and live activity feed."
    )
    body.append(_clone_figure(p_fig_3, fig_bytes["rId9"], 5.4, "Fig. 3", "NexusTrace dark-mode Ingest modal supporting CSV/JSON/PDF uploads and repeat-upload case appending."))
    add_fcap("Fig. 3.  NexusTrace dark-mode ingestion modal supporting CSV, JSON, and PDF uploads (100 MB limit), case append toggle, and built-in datasets.")
    body.append(_clone_figure(p_fig_4, fig_bytes["rId10"], 5.4, "Fig. 4", "Security Telemetry Overview KPI cards, throughput pulse, and activity feed on the 914-record NIST sample."))
    add_fcap("Fig. 4.  Overview dashboard for the 914-row NIST demonstration sample showing KPI summary cards, throughput pulse, and live activity feed.")

    add_b(
        "Navigating the persistent left sidebar switches views without page reloads: Incident Storyline (Fig. 5) renders PageRank-ordered storylines (`NT-STORY-001`, score `1.00`, `T+0.0s` transitions) paired side-by-side with `INVESTIGATIVE HYPOTHESIS` and `BENIGN ALTERNATIVE (ANTI-BIAS CHECK)` cards; "
        "Analytics & Graphs (Fig. 6) plots Chart.js multi-series Event Volume, Entropy Index, and Anomaly Risk curves alongside Source Distribution and Forensic Category histograms with `1H`/`24H`/`7D` toggles; and "
        "AI Anomaly Detection (Fig. 7) provides an interactive confidence threshold slider (`0.15`–`0.90`), color-coded risk meters, ontology role tags, and `Isolate`/`Acknowledge` analyst triage controls backed by slide-over inspection drawers."
    )
    body.append(_clone_figure(p_fig_5, fig_bytes["rId11"], 5.4, "Fig. 5", "Timestamp-Matched Incident Storyline view showing NT-STORY-001 and Dual Hypotheses."))
    add_fcap("Fig. 5.  Incident Storyline view showing `NT-STORY-001` chronological progression, shared PID badges, and Dual-Hypothesis anti-bias cards.")
    body.append(_clone_figure(p_fig_6, fig_bytes["rId12"], 5.4, "Fig. 6", "Analytics & Telemetry Graphs view showing multi-series Event/Entropy/Risk timeline, source doughnut, and category volume."))
    add_fcap("Fig. 6.  Analytics & Telemetry Graphs view featuring Chart.js timeline, source distribution doughnut, and forensic category breakdown.")
    body.append(_clone_figure(p_fig_7, fig_bytes["rId13"], 5.4, "Fig. 7", "AI Anomaly Detection view with live confidence threshold slider, risk meters, and Isolate/Acknowledge triage controls."))
    add_fcap("Fig. 7.  AI Anomaly Detection view (`CXAI-3.0`) with live threshold slider (`0.45`), confidence meters, and `Isolate`/`Acknowledge` triage actions.")

    # ------------------------------------------------------------
    # VI. TESTING
    # ------------------------------------------------------------
    add_h1("VI. TESTING")
    add_h2("A. Testing Objectives and Scope")
    add_b(
        "Automated testing verifies four invariants: (1) normalizers retain metadata, enforce unique prefixed IDs, and isolate invalid or placeholder (`epoch=1`) timestamps; "
        "(2) correlation and reconstruction strictly respect time windows, usability flags, and conservative identity rules (`identity_verified = False` unless SIDs match); "
        "(3) `CXAI-3.0` and Provenance Graph storylines suppress mundane Event `7036` noise and generate Dual Hypotheses; and "
        "(4) Flask SPA routes, repeat PDF/CSV uploads with `append_case_id`, AI Copilot queries, and ReportLab PDF exports return strict RFC-8259 JSON and valid `%PDF` binaries."
    )

    add_h2("B. Automated Test Execution Results")
    add_b(
        "Unlike the earlier verification snapshot where raw NIST files were absent, all test suites—including full-scale chunked normalization over the `1,907,945`-row raw NIST NTFS dataset—executed cleanly in the active environment (Table V), yielding **30 passing checks across 6 test modules** (`26` unit/integration checks plus `4` real-dataset checks)."
    )
    add_tcap("TABLE V.  Automated Test Cases and Verified Results")
    body.append(_clone_table(
        p_tbl_4,
        ["ID", "Test Module & Description", "Expected Outcome", "Status"],
        [
            ["TC01", "`test_correlation_engine.py` (5 unit checks): cross-source matching, unusable timestamps, out-of-window exclusion, result cap, shared entities", "Cross-source matches only; `identity_verified=False`", "Pass (5/5)"],
            ["TC02", "`test_incident_reconstruction.py` (2 unit checks): `4625->4624` inside 10 min; 30-min out-of-window rejection", "1 incident inside window; 0 outside", "Pass (2/2)"],
            ["TC03", "`test_ntfs_normalizer.py` (6 unit checks): invalid timestamps, normalization, `epoch=1` placeholder, metadata, `NTFS-` IDs, missing columns", "Placeholders flagged; originals intact; error raised", "Pass (6/6)"],
            ["TC04", "`test_windows_event_normalizer.py` (8 unit checks): Event ID map, `original_event_id` retention, unknown IDs, UUIDs, invalid timestamps", "All valid rows normalized without silent drops", "Pass (8/8)"],
            ["TC05", "`test_nexustrace_x.py` (5 integration suites): ontology, Hawkes + multi-hop chains, `CXAI-3.0`, storylines, SPA HTML, repeat PDF/CSV append, PDF/JSON export", "HTTP 200; repeat append clean; valid `%PDF` header", "Pass (5/5)"],
            ["TC06", "`test_nist_ntfs_normalization.py` (4 full-dataset checks): chunked scan over raw `1,907,945`-row NIST NTFS CSV (`20` chunks)", "`1,907,945` unique IDs; `64` placeholders flagged", "Pass (4/4)"],
        ],
        [750, 4150, 2786, 1400],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h2("C. Input Validation and Error Handling")
    add_b(
        "The backend rejects missing files, unsupported extensions (non-CSV/JSON/PDF), uploads exceeding `100` MB (`HTTP 413`), malformed JSON/CSV headers, and zero-valid-timestamp inputs with structured JSON error payloads (`HTTP 400`/`404`). "
        "On the client, `dashboard.js` verifies `res.ok` and `typeof data.total_records === \"number\"` before hydrating KPI cards, preventing stale or `undefined` dashboard states, and skips anomaly scoring cleanly with an explanatory status note when `< 20` valid records are uploaded."
    )

    # ------------------------------------------------------------
    # VII. RESULTS AND DISCUSSION
    # ------------------------------------------------------------
    add_h1("VII. RESULTS AND DISCUSSION")
    add_h2("A. Experimental Setup and Datasets")
    add_b(
        "All experiments ran on the Windows 11 (`10.0.26300-SP0`), Intel Core i5-13420H, 15.65 GB RAM workstation described in Section III-D. "
        "Evaluation used three complementary inputs: (1) the full **NIST CFReDS Data Leakage Case** (`NIST_Data_Leakage_Case_evt.csv` at `2.63` MB and `NIST_Data_Leakage_Case_file.csv` at `746.4` MB raw CSV, yielding `1.92M` normalized rows); "
        "(2) the curated 914-row NIST window (`NexusTrace_NIST_demo_sample.csv`, 14:33:53–14:56:44 UTC on 22 March 2015); and "
        "(3) a 5-seed controlled synthetic DFIR ground-truth suite (`experiments/evaluate_nexustrace.py`, `N=559` events/trial across seeds `42, 101, 202, 303, 404`) used strictly to quantify labeled anomaly ranking and ablation gains where public NIST CSVs lack per-row anomaly labels."
    )

    add_h2("B. Full-Dataset Preparation Results")
    add_b("Running the batch preparation modules directly against the full NIST raw corpus resolved all previously unavailable preparation measurements (Table VI).")
    add_tcap("TABLE VI.  Full-Dataset Preparation Metrics (NIST Data Leakage Case)")
    body.append(_clone_table(
        p_tbl_3,
        ["Metric", "Produced by", "Verified Value"],
        [
            ["Windows event records: input / normalized / excluded", "`prepare_event_dataset.py`", f"{wn['input_records']:,} / {wn['normalized_records']:,} / {wn['excluded_records']:,} (`{wn['output_size_mb']}` MB)"],
            ["NTFS records: input / normalized / excluded", "`ntfs_normalizer.py`", f"{nn['input_records']:,} / {nn['normalized_records']:,} / {nn['excluded_records']:,}"],
            ["Suspected placeholder NTFS timestamps (`epoch=1`)", "`ntfs_normalizer.py`", f"{nn['suspected_placeholder_timestamps']} flagged (`timestamp_usable_for_correlation=False`)"],
            ["Integrated timeline: per source, total, exclusions", "`evidence_integrator.py`", f"{itg['total_integrated_records']:,} total ({itg['windows_records']:,} Win, {itg['ntfs_records']:,} NTFS; {itg['ntfs_records_excluded']} NTFS excluded; {itg['preserved_metadata_columns']} cols)"],
            ["Timestamp range & chronological order", "`inspect_dataset.py`", f"`{tl['earliest_timestamp']}` to `{tl['latest_timestamp']}` (`SORTED`)"],
            ["Target Event ID counts (`4624, 4625, 4648, 4720, 4728`)", "`check_incident_events.py`", f"4624: {tl['event_id_counts']['4624']}; 4625: {tl['event_id_counts']['4625']}; 4648: {tl['event_id_counts']['4648']}; 4720: {tl['event_id_counts']['4720']}; 4728: {tl['event_id_counts']['4728']}"],
        ],
        [3100, 2200, 3786],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h2("C. Demonstration-Sample Results (Baseline vs. NexusTrace-X)")
    add_b(
        "Table VII summarizes interactive pipeline outputs on the curated `914`-row NIST demonstration sample. "
        "Across all `204` cross-source correlation candidates, `0` share an explicit entity key because all `846` Windows rows carry `computer_name` (`informant-PC`) and sparse `user_sid` (`34/846`) while the `68` NTFS rows carry `filename` (`68/68`) without host or SID keys. "
        "Instead of failing silently at `0` matches, the Forensic Ontology and Hawkes scoring bridge `168` (`82.35%`) pairs at semantic score `>= 0.40` (and `199` ontology-linked cross bridges overall at threshold `>= 0.28`), while Provenance Graph aggregation compresses `204` flat pairs into `8` prioritized storylines (`25.5x` reduction) and uncovers `35` patterns (`28` multi-hop up to 8 hops) alongside `11` anti-forensic indicators (`Event 4616`, unallocated `is_allocated=0`, `VSS1:`)."
    )
    add_tcap("TABLE VII.  Demonstration-Sample Results (N=914 NIST Window)")
    body.append(_clone_table(
        p_tbl_2,
        ["Measure", "Verified Observed Value"],
        [
            ["Records processed", "`914` (`846` Windows Event Log, `68` NTFS File System)"],
            ["Time span of records", "`2015-03-22T14:33:53Z` to `2015-03-22T14:56:44Z`"],
            ["Cross-source correlations & entity coverage", "`204` pairs (`0` shared-entity matches = `0.0%`); `168` Hawkes bridges `>=0.40` (`93` Shadow-Volume Anchors)"],
            ["Provenance Storylines & compression", "`8` ranked storylines (`25.5x` alert reduction vs. 204 flat pairs); Dual Hypotheses generated"],
            ["Reconstructed patterns & anti-forensic signals", "`35` patterns (`28` multi-hop up to 8 hops + `7` pairwise; `0` SID-verified); `11` anti-forensic indicators"],
            ["Contextual XAI anomalies (`CXAI-3.0`, `0.10`)", "`92` of `914` flagged (`10.07%`); `0.0%` mundane Event `7036`/`1130` alerts (down from `6.52%` in baseline v1)"],
        ],
        [3300, 5786],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h2("D. Runtime and Peak Memory Measurements")
    add_b(
        "Table VIII reports wall-clock runtimes (`time.perf_counter()`) and OS Peak Working Set Memory (`GetProcessMemoryInfo` in isolated fresh Python processes) across every batch and interactive pipeline stage."
    )
    add_tcap("TABLE VIII.  Measured Pipeline Runtime and Peak Memory Usage")
    body.append(_clone_table(
        p_tbl_3,
        ["Pipeline Stage (Dataset Scale)", "Measured Runtime", "Peak Process RSS"],
        [
            ["Windows event normalization (`10,306` raw rows -> `2.45` MB CSV)", f"`{wn['runtime_sec']:.3f} s`", f"`{wn['peak_rss_mb']:.2f} MB`"],
            ["NTFS normalization (`1,907,945` raw rows, `746.4` MB CSV, `100k` chunks)", f"`{nn['runtime_sec']:.3f} s`", f"`{nn['peak_rss_mb']:.2f} MB`"],
            ["SQLite evidence integration (`1,918,187` rows -> `954.7` MB sorted CSV)", f"`{itg['runtime_sec']:.3f} s`", f"`{itg['peak_rss_mb']:.2f} MB`"],
            [f"Streaming dataset correlation (`1,918,187` rows -> `{dsc['result_count']:,}` pairs, ±5 min)", f"`{dsc['runtime_sec']:.3f} s`", f"`{dsc['peak_rss_mb']:.2f} MB`"],
            ["Interactive web pipeline (`914` NIST rows, full Ontology+Graph+CXAI+AI)", f"`{wb['runtime_sec']:.3f} s`", f"`{wb['peak_rss_mb']:.2f} MB`"],
        ],
        [4500, 2293, 2293],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h2("E. Quantitative Evaluation & Sensitivity Analysis")
    add_b(
        "Table IX consolidates four quantitative experiments executed directly on the codebase: "
        "(1) **score distribution & contamination sensitivity** across `0.05`, `0.10`, and `0.15` on NIST (`N=914`), confirming `0.0%` routine `7036`/`1130` intrusion at every cutoff (`mean=0.2196`, `median=0.1602`, `std=0.1415`, `max=0.5907`); "
        "(2) **5-seed ground-truth ablation** (`N=559`/trial) showing contextual features double Isolation Forest PR-AUC (`0.374` to `0.744`) while tri-model fusion reaches `0.937 ± 0.021` PR-AUC (`F1=0.923`, `ROC-AUC=0.985`); "
        "(3) **correlation window sensitivity** across `±1`, `±5`, and `±10` min on NIST `N=914` (`±1` min tightens Hawkes decay to `144` semantic bridges `>=0.40`, whereas `±5` and `±10` converge at `168` bridges because all in-window NIST NTFS records fall within `< 5` min); and "
        "(4) **Flask route & repeat-upload latency**, verifying clean doubling (`20 -> 40` records) during repeat PDF appending and sub-second ReportLab PDF generation (`0.212 s`, `24,787` bytes)."
    )
    add_tcap("TABLE IX.  Quantitative Evaluation, Sensitivity, and Throughput Metrics")
    body.append(_clone_table(
        p_tbl_3,
        ["Experiment / Parameter Sweep", "Configuration / Slice", "Measured Quantitative Result"],
        [
            ["Anomaly score distribution (NIST `N=914`)", "`CXAI-3.0` (`13` features)", f"Mean `{cs['0.1']['score_mean']}`, Median `{cs['0.1']['score_median']}`, Std `{cs['0.1']['score_std']}`, Max `{cs['0.1']['score_max']}`"],
            ["Contamination sensitivity (NIST `N=914`)", "`0.05` / `0.10` / `0.15`", f"`{cs['0.05']['flagged_count']}` (`5.03%`) / `{cs['0.1']['flagged_count']}` (`10.07%`) / `{cs['0.15']['flagged_count']}` (`15.10%`) flagged; `0.0%` `7036`/`1130` noise; `{cs['0.05']['high_salience_ge_070']}` / `{cs['0.1']['high_salience_ge_070']}` / `{cs['0.15']['high_salience_ge_070']}` high-salience (`>=0.70`)"],
            ["Labeled ablation (5 seeds, `N=559`/trial)", "Baseline IF (v1)", "Precision `0.305`, Recall `0.305`, F1 `0.305`, ROC-AUC `0.927`, PR-AUC `0.374 ± 0.097`"],
            ["Labeled ablation (5 seeds, `N=559`/trial)", "Contextual IF (13 feats)", "Precision `0.653`, Recall `0.653`, F1 `0.653`, ROC-AUC `0.965`, PR-AUC `0.744 ± 0.137`"],
            ["Labeled ablation (5 seeds, `N=559`/trial)", "`CXAI-3.0` Ensemble", "Precision `0.900`, Recall `0.947`, F1 `0.923`, ROC-AUC `0.985`, PR-AUC `0.937 ± 0.021`"],
            ["Window sensitivity (NIST `N=914`)", "`±1` / `±5` / `±10` min", f"`204` pairs each; `0.0%` entity cov.; `144` / `168` / `168` Hawkes bridges (`>=0.40`); `8` storylines (`{ws['5']['runtime_sec']}s` / `{ws['10']['runtime_sec']}s`)"],
            ["Interactive route & repeat-upload latency", "Demo32 / NIST914 / PDF / PDF+Append / Export", f"`{rb['teacher_demo_32_sec']}s` / `{rb['nist_sample_914_sec']}s` / `{rb['pdf_upload_sec']}s` (`{rb['pdf_upload_records']}` rows) / `{rb['pdf_repeat_append_sec']}s` (`{rb['pdf_repeat_append_records']}` rows) / `{rb['reportlab_pdf_export_sec']}s` (`{rb['reportlab_pdf_bytes']:,}` B)"],
        ],
        [2700, 2200, 4186],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h2("F. Capability and Verification Summary")
    add_b("Table X summarizes the verified operational status of every module in the current repository.")
    add_tcap("TABLE X.  Capability and Verification Summary")
    body.append(_clone_table(
        p_tbl_3,
        ["Capability", "Active Implementation", "Verified Status"],
        [
            ["Windows & NTFS normalization", "`windows_event_normalizer.py`, `ntfs_normalizer.py`", "Unit-tested (`14` checks) + full `1.91M`-row NIST pass (`TC06`)"],
            ["SQLite timeline integration", "`evidence_integrator.py`", "Executed on `1,918,187` rows (`211.1 s`, `405.16 MB` RSS)"],
            ["Streaming dataset correlation", "`dataset_correlation.py`", "Unit-tested + full `1.92M`-row scan (`30,918` matches, `113.7 s`)"],
            ["Multi-format ingestion & repeat append", "`app.py`, `evidence_engine.py`", "Integration-tested (`CSV`, `JSON`, `PDF`, `append_case_id`)"],
            ["Ontology, Hawkes corr. & multi-hop", "`forensic_ontology.py`, `correlation_engine.py`, `incident_reconstruction.py`", "Unit & integration tested (`26` total unit/integration assertions)"],
            ["Provenance Graph & Dual Hypotheses", "`provenance_graph.py`", "Integration-tested (`8` storylines, `25.5x` compression on NIST)"],
            ["Contextual Anomaly & AI Copilot", "`anomaly_detection.py`, `ai_forensic_copilot.py`", "5-seed ablation + NIST contamination sweep verified"],
            ["Routed ReportLab PDF & Cyber SPA", "`report_generator.py`, `dashboard.html`, `dashboard.js`", "Integration-tested (`%PDF` stream) & headless Edge verified"],
        ],
        [2500, 3100, 3486],
        code_rPr=code_rPr,
    ))
    body.append(deepcopy(p_spacer))

    add_h2("G. Limitations and Threats to Validity")
    add_bul("**Public NIST ground truth absence.** Public NIST CFReDS CSV extracts lack per-row anomaly labels; consequently, precision/recall/PR-AUC (`0.937`) are measured on our controlled 5-seed synthetic DFIR generator while NIST evaluation relies on noise suppression (`7036`/`1130` drop) and storyline compression.")
    add_bul("**Ontology anchoring and auxiliary MLP convergence.** `CXAI-3.0` incorporates `forensic_role_risk` alongside 12 statistical/contextual features, and `ai_forensic_copilot.py` trains its auxiliary `32x16` MLP on heuristic salience anchors (`>=0.72` vs. `<=0.36`, emitting a scikit-learn `ConvergenceWarning` at `max_iter=250` on tiny 32-row datasets). Contextual-only Isolation Forest ablation (`0.744` PR-AUC) confirms gains do not stem solely from rule weights.")
    add_bul("**Interactive row cap and PDF text scope.** Live web analysis bounds pairwise graphs at `5,000` chronological records for responsiveness, and pure-Python PDF ingestion parses compressed text streams without OCR for image-only scans.")
    add_bul("**Single-host timezone and deployment scope.** Offline normalizers preserve source timestamps while interactive upload converts inputs to UTC; the local Flask development server runs without multi-user authentication, and no formal investigator user study has been conducted.")

    add_h2("H. Discussion")
    add_b(
        "Empirical results confirm that combining deterministic metadata preservation, bounded-memory SQLite sorting, domain ontology abstraction, Hawkes temporal coupling, and contextual tri-model ensembling turns otherwise disjoint Windows and NTFS artefacts into compact, explainable investigative leads. "
        "Equally important, keeping `identity_verified = False` when actor SIDs are absent across sources and presenting Dual-Hypothesis counter-explanations prevents automated scoring from overclaiming attribution beyond what the underlying telemetry proves."
    )

    # ------------------------------------------------------------
    # VIII. CONCLUSION AND FUTURE WORK
    # ------------------------------------------------------------
    add_h1("VIII. CONCLUSION AND FUTURE WORK")
    add_b(
        "This paper presented NexusTrace, a dual-mode digital forensic timeline platform integrating chunked offline preparation (`1,918,187` sorted NIST records at `405.16` MB peak RSS) with an interactive dark-mode Flask SPA (`100` MB CSV/JSON/PDF uploads, stateful repeat-upload appending, and routed ReportLab PDF export). "
        "By introducing a cross-source Forensic Action Ontology, Hawkes temporal-decay scoring, Weighted PageRank Storyline synthesis with Dual Hypotheses, and the 13-feature `CXAI-3.0` contextual ensemble, NexusTrace resolves zero-match schema fragmentation (`0 -> 199` bridges on `N=914` NIST rows), achieves `25.5x` pair-to-storyline compression, eliminates mundane Event `7036`/`1130` false positives (`6.52% -> 0.0%`), and reaches `0.937 ± 0.021` PR-AUC on controlled DFIR benchmarks while passing `30` automated checks."
    )
    add_b(
        "Future work will focus on (1) validating `CXAI-3.0` on additional public labeled host-intrusion corpora, (2) integrating Tesseract OCR and native binary `.evtx`/`$MFT` parsers, "
        "(3) bundling Tailwind CSS and Chart.js locally for air-gapped forensic laboratories, (4) offloading `>5,000`-row provenance graph synthesis to asynchronous workers, and (5) conducting task-based usability evaluations with practising forensic examiners."
    )

    # ------------------------------------------------------------
    # REFERENCES [1]-[22] (PRESERVING EXACT TEMPLATE STYLE)
    # ------------------------------------------------------------
    add_h1("REFERENCES")
    refs = [
        "[1] International Organization for Standardization, ISO/IEC 27037:2012—Information Technology—Security Techniques—Guidelines for Identification, Collection, Acquisition and Preservation of Digital Evidence, Geneva, Switzerland, 2012.",
        "[2] B. Carrier, File System Forensic Analysis. Boston, MA, USA: Addison-Wesley Professional, 2005.",
        "[3] E. Casey, Digital Evidence and Computer Crime: Forensic Science, Computers and the Internet, 3rd ed. Burlington, MA, USA: Academic Press, 2011.",
        "[4] B. Hargreaves and J. Patterson, “An automated timeline reconstruction approach for digital forensic investigations,” Digital Investigation, vol. 9, suppl., pp. S69–S79, 2012, doi: 10.1016/j.diin.2012.05.006.",
        "[5] Y. Chabot, A. Bertaux, C. Nicolle, and T. Kechadi, “A complete formalized knowledge representation model for advanced digital forensics timeline analysis,” Digital Investigation, vol. 11, suppl. 2, pp. S95–S105, 2014, doi: 10.1016/j.diin.2014.05.009.",
        "[6] S. L. Garfinkel, “Digital forensics research: The next 10 years,” Digital Investigation, vol. 7, suppl., pp. S64–S73, 2010, doi: 10.1016/j.diin.2010.05.009.",
        "[7] F. Casino et al., “Research trends, challenges, and emerging topics in digital forensics: A review of reviews,” IEEE Access, vol. 10, pp. 25464–25493, 2022, doi: 10.1109/ACCESS.2022.3154059.",
        "[8] Plaso (log2timeline) Project, “Plaso documentation.” [Online]. Available: https://plaso.readthedocs.io",
        "[9] National Institute of Standards and Technology, “Computer Forensic Reference Data Sets (CFReDS).” [Online]. Available: https://cfreds.nist.gov",
        "[10] National Institute of Standards and Technology, “The CFReDS Data Leakage Case,” Computer Forensic Reference Data Sets (CFReDS), Gaithersburg, MD, USA. [Online]. Available: https://cfreds.nist.gov/all/NIST/DataLeakageCase",
        "[11] Microsoft, “Event 4624(S): An account was successfully logged on,” Microsoft Learn. [Online]. Available: https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624",
        "[12] V. Chandola, A. Banerjee, and V. Kumar, “Anomaly detection: A survey,” ACM Computing Surveys, vol. 41, no. 3, pp. 15:1–15:58, 2009, doi: 10.1145/1541880.1541882.",
        "[13] F. T. Liu, K. M. Ting, and Z.-H. Zhou, “Isolation forest,” in Proc. 8th IEEE Int. Conf. Data Mining (ICDM), Pisa, Italy, 2008, pp. 413–422, doi: 10.1109/ICDM.2008.17.",
        "[14] F. Pedregosa et al., “Scikit-learn: Machine learning in Python,” Journal of Machine Learning Research, vol. 12, pp. 2825–2830, 2011.",
        "[15] Pallets Projects, “Flask documentation.” [Online]. Available: https://flask.palletsprojects.com",
        "[16] W. McKinney, “Data structures for statistical computing in Python,” in Proc. 9th Python in Science Conf. (SciPy), Austin, TX, USA, 2010, pp. 56–61.",
        "[17] C. R. Harris et al., “Array programming with NumPy,” Nature, vol. 585, pp. 357–362, 2020, doi: 10.1038/s41586-020-2649-2.",
        "[18] D. R. Hipp, “SQLite.” [Online]. Available: https://www.sqlite.org",
        "[19] National Institute of Standards and Technology, Secure Hash Standard (SHS), FIPS PUB 180-4, Gaithersburg, MD, USA, 2015, doi: 10.6028/NIST.FIPS.180-4.",
        "[20] ReportLab Inc., “ReportLab PDF toolkit.” [Online]. Available: https://www.reportlab.com",
        "[21] A. G. Hawkes, “Spectra of some self-exciting and mutually exciting point processes,” Biometrika, vol. 58, no. 1, pp. 83–90, Apr. 1971.",
        "[22] M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, “LOF: Identifying density-based local outliers,” in Proc. ACM SIGMOD Int. Conf. Management of Data, Dallas, TX, USA, 2000, pp. 93–104.",
    ]
    for r_txt in refs:
        body.append(_clone_heading(p_ref, r_txt))

    # Re-append exact original sectPr (margins, page size, docGrid)
    body.append(sect_pr)

    # Serialize word/document.xml cleanly preserving exact root xmlns attributes
    raw_out = ET.tostring(root, encoding="utf-8").decode("utf-8")
    emitted_open = re.search(r"<w:document[^>]+>", raw_out).group(0)
    orig_attrs = dict(re.findall(r'([a-zA-Z0-9_:]+)="([^"]*)"', doc_open_tag))
    emit_attrs = dict(re.findall(r'([a-zA-Z0-9_:]+)="([^"]*)"', emitted_open))
    merged_attrs = dict(orig_attrs)
    for k, v in emit_attrs.items():
        if k not in merged_attrs:
            merged_attrs[k] = v
    merged_open = "<w:document " + " ".join(f'{k}="{v}"' for k, v in merged_attrs.items()) + ">"
    inner_body = re.search(r"<w:body[\s\S]*</w:body>", raw_out).group(0)
    new_doc_bytes = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
        + merged_open
        + inner_body
        + "</w:document>"
    ).encode("utf-8")

    with zipfile.ZipFile(OUT_PAPER, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for name, data in other_entries.items():
            zout.writestr(name, data)
        zout.writestr("word/document.xml", new_doc_bytes)
        for media_path, img_bytes in rel_targets.items():
            zout.writestr(media_path, img_bytes)

    print(f"Updated paper written: {OUT_PAPER} ({OUT_PAPER.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
