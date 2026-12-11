"""
Generate NexusTrace Project Report & Technical Documentation Set:
  1. docs/project_report.md
  2. docs/NexusTrace_Project_Report.docx (OpenXML Word document with tables,
     embedded evaluation figures, and active source code appendix)

Reads active workspace files directly from disk without modifying application code.
"""

from pathlib import Path
from xml.sax.saxutils import escape
import zipfile


ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT / "docs"

ACTIVE_SOURCE_FILES = [
    ("requirements.txt", "text", "Python Dependency Manifest"),
    ("app.py", "python", "Flask Backend API & SPA Entry Point"),
    ("modules/evidence_engine.py", "python", "Evidence Ingestion (CSV, JSON, PDF) & Hashing"),
    ("modules/forensic_ontology.py", "python", "Cross-Source Forensic Action Ontology & Anti-Forensic Signals"),
    ("modules/correlation_engine.py", "python", "Hawkes-Inspired Cross-Source Temporal-Semantic Correlation"),
    ("modules/incident_reconstruction.py", "python", "Pairwise & Multi-Hop Incident Sequence Reconstruction"),
    ("modules/provenance_graph.py", "python", "Heterogeneous Provenance Graph & Storyline Synthesis"),
    ("modules/anomaly_detection.py", "python", "Contextual Tri-Model Anomaly Ensemble & Counterfactual XAI"),
    ("modules/ai_forensic_copilot.py", "python", "Markov Transitions, LSA Clustering, MLP & AI Copilot"),
    ("modules/report_generator.py", "python", "ReportLab Forensic PDF Investigation Report Generator"),
    ("modules/windows_event_normalizer.py", "python", "Windows Event Log Normalizer"),
    ("modules/ntfs_normalizer.py", "python", "NTFS File-System Chunk Normalizer"),
    ("templates/dashboard.html", "html", "Dark-Mode Cyber SPA Frontend Template (Tailwind + Chart.js)"),
    ("static/js/dashboard.js", "javascript", "Vanilla JavaScript Interactive Dashboard Controller"),
]


SECTIONS = {
    "title": "NexusTrace: AI-Driven Cross-Source Digital Forensic Correlation & Incident Reconstruction Platform",
    "metadata": [
        ["Project Name", "NexusTrace (NexusTrace-X Research Edition)"],
        ["Version / Health Tag", "4.0-cyber-spa (CXAI-3.0 Anomaly Engine)"],
        ["Backend Stack", "Python 3, Flask (threaded), pandas, NumPy, scikit-learn, ReportLab, Matplotlib"],
        ["Frontend Stack", "HTML5, Tailwind CSS, Vanilla JavaScript, Chart.js 4.4.3"],
        ["Repository", "https://github.com/sowmyar8-byte/incident-reconstruction-and-correlation-"],
        ["Status", "Active Research Prototype — Verified via 5 Automated Test Suites"],
    ],
    "overview_summary": (
        "NexusTrace is a digital forensic intelligence web application and research prototype designed to "
        "ingest heterogeneous forensic event logs (Windows Event Logs, NTFS file-system records, JSON exports, "
        "and PDF forensic documents), map disjoint artifact schemas into a unified forensic ontology, discover "
        "cross-source temporal-semantic bridges, reconstruct timestamp-matched multi-hop incident storylines "
        "with dual-hypothesis reasoning, and detect contextual anomalies using an explainable unsupervised ML ensemble."
    ),
    "sec1_intro": [
        ("1.1 Background", (
            "Modern digital forensic investigations require examiners to correlate evidence across isolated system "
            "artifacts, notably Windows Security/System Event Logs (EVTX exports) and NTFS file-system metadata "
            "($MFT, $UsnJrnl, Volume Shadow Copies). In real forensic datasets such as the NIST Data Leakage Case, "
            "Windows records carry attributes like user_sid, computer_name, and execution_process_id, whereas NTFS "
            "records carry filename, inode, file_executable, and is_allocated—creating a cross-schema gap with "
            "zero shared exact-equality join keys."
        )),
        ("1.2 Problem Statement", (
            "Baseline correlation tools rely either on rigid exact-entity joins (yielding zero matches across disjoint "
            "schemas) or naive +/- time-window pairing (flooding analysts with hundreds of unranked pairs). Similarly, "
            "standard pointwise anomaly detectors (e.g., Isolation Forest on basic row counts) frequently flag high-volume "
            "routine telemetry such as Windows Event 7036 without contextual rationale or multi-event narrative."
        )),
        ("1.3 Motivation & Objectives", (
            "NexusTrace bridges these gaps while adhering to strict forensic soundness: statistical leads and ML scores "
            "never claim proof of human identity (identity_verified remains False unless explicitly corroborated). "
            "Key objectives are: (1) unified multi-source ingestion (CSV, JSON, PDF) with SHA-256 verification; "
            "(2) cross-schema ontology & Hawkes temporal-semantic bridging; (3) timestamp-matched multi-hop storyline "
            "synthesis with benign counter-hypotheses; (4) explainable contextual anomaly detection with interactive "
            "threshold triage; and (5) responsive dark-mode visualization and PDF/JSON reporting."
        )),
    ],
    "sec2_arch_text": (
        "NexusTrace follows a modular client-server architecture. A Flask backend (app.py) exposes both HTML rendering "
        "(GET /) and JSON REST endpoints (/api/analyze, /api/analyze-sample, /api/analyze-teacher-demo, "
        "/api/ai-copilot, /export/report/<case_id>, /export/json/<case_id>). Uploaded evidence passes sequentially "
        "through ingestion, ontology enrichment, correlation, incident reconstruction, anomaly detection, provenance "
        "graph synthesis, and AI Copilot indexing before being sanitized to strict RFC-8259 JSON and persisted under "
        "reports/cases/<case_id>.json."
    ),
    "data_flow": [
        "1. Input / Ingestion: User uploads .csv, .json, or .pdf via the top-bar modal (or triggers built-in 914-event NIST / 32-event Teacher Demo scans). evidence_engine.py computes SHA-256, extracts records, maps column aliases, and normalizes UTC timestamps.",
        "2. Ontology & Anti-Forensic Scan: forensic_ontology.py assigns each record a unified forensic_role, MITRE ATT&CK tactic hint, and salience score, while scanning for Event 4616 clock changes, unallocated NTFS entries (is_allocated=0), and live-vs-VSS1 shadow-copy pairs.",
        "3. Correlation & Multi-Hop Reconstruction: correlation_engine.py ranks cross-source pairs using a Hawkes exponential temporal decay kernel modulated by cross-role affinity. incident_reconstruction.py extracts both 2-event pairs and 3-to-8-hop causal chains.",
        "4. Contextual Anomaly & AI Layer: anomaly_detection.py runs an Isolation Forest + LOF + Robust MAD ensemble over 13 contextual features and computes feature attributions and counterfactual hints. ai_forensic_copilot.py computes Markov transition surprises, LSA behavioral clusters, and a weakly self-trained Neural MLP score.",
        "5. Provenance Graph & SPA Visualization: provenance_graph.py merges links via weighted PageRank into ranked Incident Storylines with Dual Hypotheses. templates/dashboard.html and static/js/dashboard.js render Overview KPIs, Storyline Timelines, Record Processing tables, Chart.js Analytics, and Threshold Anomaly Triage without page reloads.",
    ],
    "dir_table": [
        ["app.py", "Flask server, REST/SPA API routes, JSON sanitizer, pipeline orchestration, PDF/JSON exports"],
        ["requirements.txt", "Core Python dependencies (Flask, pandas, numpy, scikit-learn, matplotlib, joblib)"],
        ["modules/evidence_engine.py", "CSV/JSON/PDF parsing, column alias normalization, SHA-256 calculation, UUID assignment"],
        ["modules/forensic_ontology.py", "Windows/NTFS Forensic Action Taxonomy, cross-role affinity matrix, anti-forensic detector"],
        ["modules/correlation_engine.py", "Cross-source temporal windowing with Hawkes exponential semantic bridge scoring"],
        ["modules/incident_reconstruction.py", "Pairwise incident rules (4625->4624, 4720->4728, 4648->4624) + multi-hop chain discovery"],
        ["modules/provenance_graph.py", "Directed weighted provenance graph, PageRank centrality, Storyline & Dual-Hypothesis synthesis"],
        ["modules/anomaly_detection.py", "13-feature Tri-Model Ensemble (IF + LOF + MAD), Shannon entropy profile, XAI drivers & counterfactuals"],
        ["modules/ai_forensic_copilot.py", "Markov role transition surprisal, TF-IDF+SVD+KMeans clustering, 32x16 MLP risk scorer, Q&A"],
        ["modules/report_generator.py", "ReportLab multi-section PDF investigation report generator"],
        ["modules/windows_event_normalizer.py", "Standalone Windows EVTX CSV normalizer (preserves IDs and mixed timestamps)"],
        ["modules/ntfs_normalizer.py", "Chunked NTFS MFT CSV normalizer with placeholder epoch=1 detection"],
        ["modules/dataset_correlation.py", "Streaming chunked Windows-NTFS correlation for multi-million-row offline timelines"],
        ["modules/evidence_integrator.py", "SQLite disk-backed chronological merger for large Windows + NTFS CSVs"],
        ["modules/prepare_event_dataset.py", "Helper pipeline script for preparing normalized Windows event datasets"],
        ["templates/dashboard.html", "Dark-mode Tailwind CSS SPA shell with 5 functional sections, slide-over drawer & upload modal"],
        ["static/js/dashboard.js", "Vanilla JS state manager, Chart.js graphs, threshold slider, triage & repeat-upload handling"],
        ["data/raw/uploads/", "Curated demo datasets: NexusTrace_NIST_demo_sample.csv (914 rows), NexusTrace_Teacher_Demo_Case.csv (32 rows)"],
        ["experiments/evaluate_nexustrace.py", "Automated ablation benchmark comparing Baseline v1 vs. NexusTrace-X v2 + 300-DPI figures"],
        ["reports/evaluation/", "Generated benchmark_summary.md, benchmark_metrics.csv, fig1_anomaly_roc_pr.png, fig2_nist_comparison.png"],
        ["tests/", "5 automated test suites verifying normalizers, correlation, reconstruction, PDF/CSV uploads & routes"],
        ["scripts/", "Offline dataset inspection and NIST demo extraction utilities"],
    ],
    "sec3_modules": [
        ("3.1 Overview Dashboard (view-overview)", [
            "4 clickable KPI summary cards: Total Records Processed, Normalized Events, Anomalies Flagged, and Active Pipeline Status (storyline count & compression ratio).",
            "Quick-action triggers: Teacher Demo (32 Events), NIST Scan (914 Events), and Ask AI Copilot.",
            "Animated Chart.js Throughput & Anomaly Pulse sparkline plus a live System Activity Feed logging ingestion, storyline counts, anti-forensic hits, and analyst triage actions.",
        ]),
        ("3.2 Timestamp-Matched Incident Storyline (view-storyline)", [
            "Storyline selector pills (NT-STORY-001, etc.) displaying span in minutes, storyline score, and Dual-Hypothesis cards (Investigative Hypothesis vs. Benign Alternative).",
            "Chronological step-by-step timeline ordered by UTC timestamp with exact T+0.0s / +delta_seconds badges, source tags (WINDOWS / NTFS), anomaly flags, and match reasons.",
            "Timestamp-Matched Cross-Source Bridges table summarizing Windows-to-NTFS pairs, causal direction, bridge type, and Hawkes score.",
        ]),
        ("3.3 Record Processing & Multi-Source Ingestion (view-records)", [
            "Real-time text search across evidence_id, source, event_type, forensic_role, filename, and description.",
            "Severity filter pills (All, Normal, Suspicious, Critical) and a Hide Routine 7036 toggle switch.",
            "Clickable table rows opening a Slide-Over Inspection Drawer showing full metadata, MITRE tactic, XAI feature attribution bars, and counterfactual hints without cluttering the table.",
        ]),
        ("3.4 Analytics & Graphs (view-analytics)", [
            "Interactive Chart.js Multi-Series Event & Entropy Timeline with 1H, 24H, and 7D window toggles (Event Volume, Entropy Index x10, Anomaly Risk x40).",
            "Chart.js Source Distribution doughnut chart (Windows Event Log vs. NTFS File System vs. PDF Document).",
            "Chart.js Volume by Forensic Category bar chart highlighting top ontology roles.",
        ]),
        ("3.5 Anomaly Detection & Triage (view-anomalies)", [
            "Interactive Confidence Threshold Slider (0.15 to 0.90) dynamically filtering flagged records and updating active alert counters in real time.",
            "Visual confidence score meters per flagged record and one-click Isolate / Acknowledge action buttons that update row status and push live events to the System Activity Feed.",
        ]),
        ("3.6 Supporting AI, Provenance & Reporting Modules", [
            "AI Forensic Copilot Drawer (/api/ai-copilot): Answers case-grounded questions on storylines, Event 4616/VSS indicators, Markov transition surprises, LSA clusters, and XAI scores.",
            "PDF & JSON Exports: Generates multi-section ReportLab PDFs (/export/report/<case_id> and inline /view) and downloadable provenance JSON bundles (/export/json/<case_id>).",
        ]),
    ],
    "sec4_impl": [
        ("4.1 Multi-Format Evidence Parsing & Merging", (
            "evidence_engine.py supports .csv (via pandas), .json (list or dict record arrays), and .pdf (pure-Python "
            "FlateDecode stream decompression via zlib plus Tj/TJ text literal extraction and regex timestamp/Event-ID "
            "detection). Column aliases map datetime/TimeCreated/date to timestamp, source_name/channel/provider to source, "
            "event_id/EventID/action to event_type, and message/filename/file_path to description. Mixed timestamp strings "
            "are parsed with pd.to_datetime(..., format='mixed', errors='coerce', utc=True). When 'Append & merge records "
            "into active case' is checked, app.py merges prior case records with new uploads and suffixes colliding evidence_ids."
        )),
        ("4.2 Hawkes Correlation & Storyline Graph Construction", (
            "correlate_events() groups records by source, locates candidate matches within +/- time_window_minutes using "
            "binary search (searchsorted), and ranks matches via (0.55 * role_affinity + 0.45 * salience_mean) * exp(-dt / tau) "
            "+ entity_boost. build_forensic_provenance_graph() connects CAUSAL_SEQUENCE, SEMANTIC_CROSS_BRIDGE, SHADOW_DIVERGENCE "
            "(live NTFS vs. VSS1), and ENTITY_COHERENCE edges, computes weighted PageRank, extracts connected episodes via BFS, "
            "and computes per-step delta_seconds."
        )),
        ("4.3 Contextual Tri-Model Anomaly & XAI Attribution", (
            "detect_anomalies() requires at least 20 records and extracts 13 features: cyclical hour/weekday (4), log source/event "
            "counts (2), event self-information -log2(P) (1), log description length (1), +/-30s burst density (1), "
            "inter-arrival gap (1), +/-10-event Shannon entropy (1), nearest cross-source proximity exp(-dt/60) (1), and "
            "ontology role_salience (1). Scores combine Isolation Forest (0.40), Local Outlier Factor (0.25), Robust MAD "
            "deviation (0.25), and role salience (0.10), with routine high-frequency low-salience telemetry attenuated by 0.62x."
        )),
        ("4.4 Strict JSON Sanitization & Frontend State Sync", (
            "Pandas DataFrames frequently contain float('nan') or pd.NA in sparse columns (e.g., user_sid on NTFS rows). "
            "app.py runs _sanitize_json() recursively before jsonify() and serializes case caches with allow_nan=False. "
            "On the frontend, dashboard.js validates res.ok && typeof data.total_records === 'number' before calling hydrateCase(), "
            "updates all 4 views and Chart.js instances from a single currentCase object, and resets fileInput.value = '' on submit."
        )),
    ],
    "sec5_nist_table": [
        ["Investigative Units (Pairs vs. Storylines)", "204 flat pairs", "8 storylines (25.5x compression)"],
        ["Entity-Linked / Semantic Cross-Source Bridges", "0", "199"],
        ["Reconstructed Patterns / Multi-Hop Chains", "7 (max 2 hops)", "35 (28 multi-hop, max 8 hops)"],
        ["Anti-Forensic / Shadow-Copy Indicators", "0", "11"],
        ["Mundane Telemetry (7036/1130) in Alerts", "6.52%", "0.0%"],
        ["Pipeline Runtime (seconds)", "2.215s", "3.091s"],
    ],
    "sec5_synth_table": [
        ["Baseline IF (v1)", "0.305 +/- 0.146", "0.305 +/- 0.146", "0.305 +/- 0.146", "0.927 +/- 0.008", "0.374 +/- 0.097"],
        ["Ablation: Contextual IF", "0.653 +/- 0.156", "0.653 +/- 0.156", "0.653 +/- 0.156", "0.965 +/- 0.008", "0.744 +/- 0.137"],
        ["NexusTrace-X Ensemble", "0.900 +/- 0.000", "0.947 +/- 0.000", "0.923 +/- 0.000", "0.985 +/- 0.006", "0.937 +/- 0.021"],
    ],
    "sec5_testing_bugs_limits": [
        ("5.1 Automated Verification & Benchmark Evaluation", (
            "Five test suites verify system behavior: test_incident_reconstruction.py (2 tests), test_correlation_engine.py "
            "(5 tests), test_windows_event_normalizer.py (8 tests), test_ntfs_normalizer.py (6 tests), and test_nexustrace_x.py "
            "(5 integration tests covering ontology, Hawkes correlation, multi-hop chains, XAI ensemble, provenance storylines, "
            "strict RFC-8259 JSON, CSV upload, repeat PDF upload + append, Teacher Demo, AI Copilot, and PDF/JSON exports). "
            "Empirical evaluation results from experiments/evaluate_nexustrace.py are summarized in the tables above."
        )),
        ("5.2 Critical Bug Fixes Resolved", (
            "1) Fixed 'Processed undefined records from undefined' & initial 0-record display: eliminated NaN literals in Flask JSON "
            "via _sanitize_json() and guarded executeScan() against non-JSON or error payloads. "
            "2) Fixed repeat PDF upload & file input lock: added pure-Python PDF extraction in evidence_engine.py, reset "
            "fileInput.value = '' after submission, cleared stale alerts/buffers, and fixed mixed timestamp coercion during "
            "append/merge (format='mixed'). "
            "3) Fixed PDF report rendering: switched to absolute BASE_DIR paths, io.BytesIO streaming, Paragraph cell wrapping, "
            "and added an inline browser viewer (/export/report/<case_id>/view)."
        )),
        ("5.3 Current Limitations", (
            "1) Interactive SPA analysis caps deep pairwise/graph processing at the first 5,000 chronological records per upload "
            "(large multi-million-row offline timelines use modules/dataset_correlation.py and modules/evidence_integrator.py). "
            "2) Records previewed/merged in the browser UI are bounded to 500 enriched rows in case_payload. "
            "3) Pure-Python PDF extraction relies on embedded text streams and FlateDecode content; scanned image-only PDFs "
            "without OCR yield a metadata placeholder record rather than full OCR text. "
            "4) The self-trained Neural MLP (32x16, max_iter=250) can emit a scikit-learn ConvergenceWarning on small datasets "
            "(e.g., 32 rows) and uses ontology salience anchors rather than supervised attack ground truth. "
            "5) Frontend styling/charts load Tailwind CSS and Chart.js from public CDNs and require internet access in the browser."
        )),
    ],
    "sec6_conclusion": [
        ("6.1 Conclusion", (
            "NexusTrace successfully unifies heterogeneous Windows Event Log and NTFS file-system forensics into a cohesive "
            "investigative platform. By combining a cross-source Forensic Action Ontology, Hawkes temporal-semantic bridging, "
            "multi-hop Provenance Graph storylines with dual-hypothesis reasoning, and a Contextual Tri-Model XAI Ensemble, "
            "the platform compresses 204 flat NIST correlation pairs into 8 ranked storylines (25.5x compression), reduces "
            "mundane telemetry alerts from 6.52% to 0.0%, and improves ground-truth DFIR anomaly PR-AUC from 0.374 to 0.937."
        )),
        ("6.2 Future Scope", [
            "Add OCR fallback (e.g., Tesseract) for scanned image-only forensic PDFs and direct binary EVTX/$MFT parsers.",
            "Replace CDN-hosted Tailwind/Chart.js with locally vendored static assets for air-gapped forensic lab deployments.",
            "Expose streaming background job queues so >5,000-row datasets run full-scale provenance synthesis asynchronously.",
            "Integrate optional LLM/RAG backends for richer natural-language Copilot reasoning while retaining strict evidence citations.",
        ]),
    ],
}


def build_markdown_report():
    lines = [
        f"# {SECTIONS['title']}\n",
        "## Project Metadata\n",
        "| Attribute | Details |",
        "| --- | --- |",
    ]
    for k, v in SECTIONS["metadata"]:
        lines.append(f"| **{k}** | {v} |")
    lines.append(f"\n**Overview Summary:** {SECTIONS['overview_summary']}\n")

    lines.append("---\n\n## 1. Introduction\n")
    for sub, body in SECTIONS["sec1_intro"]:
        lines.append(f"### {sub}\n{body}\n")

    lines.append("---\n\n## 2. System Architecture & Workflow\n")
    lines.append(SECTIONS["sec2_arch_text"] + "\n")
    lines.append("### 2.1 End-to-End Data Flow\n")
    for step in SECTIONS["data_flow"]:
        lines.append(f"- {step}")
    lines.append("\n### 2.2 Directory & File Overview\n")
    lines.append("| Path | Responsibility |")
    lines.append("| --- | --- |")
    for p, desc in SECTIONS["dir_table"]:
        lines.append(f"| `{p}` | {desc} |")

    lines.append("\n---\n\n## 3. Core Modules & Features\n")
    for sub, bullets in SECTIONS["sec3_modules"]:
        lines.append(f"### {sub}\n")
        for b in bullets:
            lines.append(f"- {b}")
        lines.append("")

    lines.append("---\n\n## 4. Implementation Details\n")
    for sub, body in SECTIONS["sec4_impl"]:
        lines.append(f"### {sub}\n{body}\n")

    lines.append("---\n\n## 5. Testing, Bug Fixes & Limitations\n")
    lines.append("### 5.1.1 Empirical Evaluation on Real NIST Sample (N=914)\n")
    lines.append("| Metric | Baseline (v1) | NexusTrace-X (v2) |")
    lines.append("| --- | ---: | ---: |")
    for m, b, n in SECTIONS["sec5_nist_table"]:
        lines.append(f"| {m} | {b} | {n} |")

    lines.append("\n### 5.1.2 Ground-Truth DFIR Anomaly Benchmark (5-Seed Mean +/- Std)\n")
    lines.append("| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for row in SECTIONS["sec5_synth_table"]:
        lines.append(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} | {row[4]} | {row[5]} |")
    lines.append("")

    for sub, body in SECTIONS["sec5_testing_bugs_limits"]:
        lines.append(f"### {sub}\n{body}\n")

    lines.append("---\n\n## 6. Conclusion & Future Scope\n")
    lines.append(f"### 6.1 Conclusion\n{SECTIONS['sec6_conclusion'][0][1]}\n")
    lines.append("### 6.2 Future Scope\n")
    for item in SECTIONS["sec6_conclusion"][1][1]:
        lines.append(f"- {item}")

    lines.append("\n---\n\n## 7. Appendix: Active Relevant Source Code\n")
    lines.append("The following active workspace source files constitute the running NexusTrace application (excluding virtual environments, caches, and large raw datasets):\n")
    for rel_path, lang, title in ACTIVE_SOURCE_FILES:
        file_path = ROOT / rel_path
        if not file_path.is_file():
            continue
        code = file_path.read_text(encoding="utf-8", errors="replace")
        lines.append(f"### `{rel_path}` — {title}\n")
        lines.append(f"```{lang}\n{code.rstrip()}\n```\n")

    out_md = DOCS_DIR / "project_report.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    return out_md


# ------------------------------------------------------------------
# PURE-PYTHON WORD (.DOCX) OPENXML BUILDER
# ------------------------------------------------------------------

def _w_p(text, style=None, bold=False, color=None, size_half_pt=None, space_after="120", space_before="0"):
    ppr = []
    if style:
        ppr.append(f'<w:pStyle w:val="{style}"/>')
    ppr.append(f'<w:spacing w:before="{space_before}" w:after="{space_after}"/>')
    rpr = []
    if bold:
        rpr.append("<w:b/>")
    if color:
        rpr.append(f'<w:color w:val="{color}"/>')
    if size_half_pt:
        rpr.append(f'<w:sz w:val="{size_half_pt}"/><w:szCs w:val="{size_half_pt}"/>')
    rpr_xml = f"<w:rPr>{''.join(rpr)}</w:rPr>" if rpr else ""
    safe = escape(text)
    return (
        f"<w:p><w:pPr>{''.join(ppr)}</w:pPr>"
        f'<w:r>{rpr_xml}<w:t xml:space="preserve">{safe}</w:t></w:r></w:p>'
    )


def _w_bullet(text):
    safe = escape(text)
    return (
        '<w:p><w:pPr><w:pStyle w:val="ListParagraph"/>'
        '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>'
        '<w:spacing w:before="40" w:after="60"/></w:pPr>'
        f'<w:r><w:t xml:space="preserve">{safe}</w:t></w:r></w:p>'
    )


def _w_table(headers, rows, col_widths_dxa):
    tbl_borders = (
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="CBD5E1"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '</w:tblBorders>'
    )
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths_dxa)

    def make_row(cells, is_header=False):
        tds = []
        for idx, cell in enumerate(cells):
            w = col_widths_dxa[idx] if idx < len(col_widths_dxa) else 2500
            shd = '<w:shd w:val="clear" w:color="auto" w:fill="0F172A"/>' if is_header else '<w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/>'
            color = "FFFFFF" if is_header else "1E293B"
            rpr = f'<w:rPr>{"<w:b/>" if is_header else ""}<w:color w:val="{color}"/><w:sz w:val="19"/></w:rPr>'
            tds.append(
                f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shd}'
                '<w:tcMar><w:top w:w="90" w:type="dxa"/><w:bottom w:w="90" w:type="dxa"/>'
                '<w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar></w:tcPr>'
                f'<w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>'
                f'<w:r>{rpr}<w:t xml:space="preserve">{escape(str(cell))}</w:t></w:r></w:p></w:tc>'
            )
        return f"<w:tr>{''.join(tds)}</w:tr>"

    trs = [make_row(headers, is_header=True)] + [make_row(r, is_header=False) for r in rows]
    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/>{tbl_borders}</w:tblPr>'
        f'<w:tblGrid>{grid}</w:tblGrid>{"".join(trs)}</w:tbl>'
        '<w:p><w:pPr><w:spacing w:before="0" w:after="100"/></w:pPr></w:p>'
    )


def _w_code_block(code_text):
    # Render clean shaded code block paragraphs using Consolas/Courier New 8.5pt
    paras = []
    for line in code_text.rstrip().splitlines():
        safe = escape(line)
        paras.append(
            '<w:p><w:pPr>'
            '<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>'
            '<w:pBdr><w:left w:val="single" w:sz="12" w:space="6" w:color="06B6D4"/></w:pBdr>'
            '<w:spacing w:before="0" w:after="20" w:line="220" w:lineRule="auto"/>'
            '</w:pPr>'
            '<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>'
            '<w:sz w:val="16"/><w:szCs w:val="16"/><w:color w:val="0F172A"/></w:rPr>'
            f'<w:t xml:space="preserve">{safe}</w:t></w:r></w:p>'
        )
    return "\n".join(paras)


def _w_image(r_id, doc_pr_id, name, width_emu=5600000, height_emu=2400000):
    return (
        f'<w:p><w:pPr><w:jc w:val="center"/><w:spacing w:before="100" w:after="140"/></w:pPr>'
        f'<w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0" '
        f'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing">'
        f'<wp:extent cx="{width_emu}" cy="{height_emu}"/>'
        f'<wp:effectExtent l="0" t="0" r="0" b="0"/>'
        f'<wp:docPr id="{doc_pr_id}" name="{escape(name)}"/>'
        f'<wp:cNvGraphicFramePr><a:graphicFrameLocks xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" noChangeAspect="1"/></wp:cNvGraphicFramePr>'
        f'<a:graphic xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main">'
        f'<a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:pic xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        f'<pic:nvPicPr><pic:cNvPr id="{doc_pr_id}" name="{escape(name)}"/><pic:cNvPicPr/></pic:nvPicPr>'
        f'<pic:blipFill><a:blip r:embed="{r_id}" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"/>'
        f'<a:stretch><a:fillRect/></a:stretch></pic:blipFill>'
        f'<pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{width_emu}" cy="{height_emu}"/></a:xfrm>'
        f'<a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr>'
        f'</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>'
    )


def build_docx_report():
    body = []

    # Cover / Title
    body.append(_w_p("PROJECT REPORT & TECHNICAL DOCUMENTATION", bold=True, color="0891B2", size_half_pt="20", space_after="60"))
    body.append(_w_p(SECTIONS["title"], style="Title", space_after="160"))
    body.append(_w_p(SECTIONS["overview_summary"], space_after="180"))
    body.append(_w_table(["Project Metadata", "Details"], SECTIONS["metadata"], [2800, 6560]))

    # Section 1
    body.append(_w_p("1. Introduction", style="Heading1", space_before="220"))
    for sub, text in SECTIONS["sec1_intro"]:
        body.append(_w_p(sub, style="Heading2", space_before="140"))
        body.append(_w_p(text))

    # Section 2
    body.append(_w_p("2. System Architecture & Workflow", style="Heading1", space_before="220"))
    body.append(_w_p(SECTIONS["sec2_arch_text"]))
    body.append(_w_p("2.1 End-to-End Data Flow", style="Heading2", space_before="140"))
    for step in SECTIONS["data_flow"]:
        body.append(_w_bullet(step))
    body.append(_w_p("2.2 Workspace Directory & Active File Overview", style="Heading2", space_before="140"))
    body.append(_w_table(["File / Directory", "Role in NexusTrace"], SECTIONS["dir_table"], [3400, 5960]))

    # Section 3
    body.append(_w_p("3. Core Modules & Features", style="Heading1", space_before="220"))
    for sub, bullets in SECTIONS["sec3_modules"]:
        body.append(_w_p(sub, style="Heading2", space_before="140"))
        for b in bullets:
            body.append(_w_bullet(b))

    # Section 4
    body.append(_w_p("4. Implementation Details", style="Heading1", space_before="220"))
    for sub, text in SECTIONS["sec4_impl"]:
        body.append(_w_p(sub, style="Heading2", space_before="140"))
        body.append(_w_p(text))

    # Section 5
    body.append(_w_p("5. Testing, Bug Fixes & Limitations", style="Heading1", space_before="220"))
    body.append(_w_p("5.1.1 Empirical Evaluation on Real NIST Sample (N=914)", style="Heading2", space_before="120"))
    body.append(_w_table(["Metric", "Baseline (v1)", "NexusTrace-X (v2)"], SECTIONS["sec5_nist_table"], [4200, 2200, 2960]))
    body.append(_w_p("5.1.2 Ground-Truth DFIR Anomaly Benchmark (5-Seed Mean +/- Std)", style="Heading2", space_before="120"))
    body.append(_w_table(["Method", "Precision", "Recall", "F1-Score", "ROC-AUC", "PR-AUC"], SECTIONS["sec5_synth_table"], [2400, 1392, 1392, 1392, 1392, 1392]))

    # Embed evaluation charts if present
    fig1 = ROOT / "reports" / "evaluation" / "fig1_anomaly_roc_pr.png"
    fig2 = ROOT / "reports" / "evaluation" / "fig2_nist_comparison.png"
    rels_media = []
    media_files = []
    if fig1.is_file():
        rels_media.append('<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/fig1.png"/>')
        media_files.append(("word/media/fig1.png", fig1.read_bytes()))
        body.append(_w_image("rId4", 101, "ROC_PR_Benchmark", 5700000, 2330000))
    if fig2.is_file():
        rels_media.append('<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/fig2.png"/>')
        media_files.append(("word/media/fig2.png", fig2.read_bytes()))
        body.append(_w_image("rId5", 102, "NIST_Comparison", 5500000, 2750000))

    for sub, text in SECTIONS["sec5_testing_bugs_limits"]:
        body.append(_w_p(sub, style="Heading2", space_before="140"))
        body.append(_w_p(text))

    # Section 6
    body.append(_w_p("6. Conclusion & Future Scope", style="Heading1", space_before="220"))
    body.append(_w_p("6.1 Conclusion", style="Heading2", space_before="120"))
    body.append(_w_p(SECTIONS["sec6_conclusion"][0][1]))
    body.append(_w_p("6.2 Future Scope", style="Heading2", space_before="120"))
    for item in SECTIONS["sec6_conclusion"][1][1]:
        body.append(_w_bullet(item))

    # Section 7: Appendix Active Source Code
    body.append('<w:p><w:r><w:br w:type="page"/></w:r></w:p>')
    body.append(_w_p("7. Appendix: Active Relevant Source Code", style="Heading1", space_before="120"))
    body.append(_w_p(
        "Complete active source files included from the NexusTrace workspace (excluding caches, "
        "virtual environments, temporary uploads, and raw public datasets)."
    ))

    for rel_path, _lang, title in ACTIVE_SOURCE_FILES:
        file_path = ROOT / rel_path
        if not file_path.is_file():
            continue
        code = file_path.read_text(encoding="utf-8", errors="replace")
        body.append(_w_p(f"{rel_path} — {title}", style="Heading2", space_before="180"))
        body.append(_w_code_block(code))

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<w:body>{"".join(body)}'
        '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
        '<w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080"/></w:sectPr>'
        '</w:body></w:document>'
    )

    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:docDefaults><w:rPrDefault><w:rPr>'
        '<w:rFonts w:ascii="Calibri" w:hAnsi="Calibri" w:cs="Calibri"/>'
        '<w:sz w:val="21"/><w:szCs w:val="21"/><w:color w:val="1E293B"/>'
        '</w:rPr></w:rPrDefault></w:docDefaults>'
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
        '<w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/>'
        '<w:rPr><w:b/><w:sz w:val="40"/><w:color w:val="0F172A"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>'
        '<w:pPr><w:pBdr><w:bottom w:val="single" w:sz="6" w:space="4" w:color="06B6D4"/></w:pBdr></w:pPr>'
        '<w:rPr><w:b/><w:sz w:val="30"/><w:color w:val="0F172A"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/>'
        '<w:rPr><w:b/><w:sz w:val="24"/><w:color w:val="0369A1"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="ListParagraph"><w:name w:val="List Paragraph"/>'
        '<w:pPr><w:ind w:left="420" w:hanging="240"/></w:pPr></w:style>'
        '</w:styles>'
    )

    numbering_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:abstractNum w:abstractNumId="0">'
        '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/>'
        '<w:lvlText w:val="•"/><w:lvlJc w:val="left"/>'
        '<w:pPr><w:ind w:left="420" w:hanging="240"/></w:pPr></w:lvl>'
        '</w:abstractNum>'
        '<w:num w:numId="1"><w:abstractNumId w:abstractNumId="0"/></w:num>'
        '</w:numbering>'
    )

    content_types_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Default Extension="png" ContentType="image/png"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
        '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>'
        '</Types>'
    )

    root_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '</Relationships>'
    )

    doc_rels_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>'
        + "".join(rels_media)
        + '</Relationships>'
    )

    out_docx = DOCS_DIR / "NexusTrace_Project_Report.docx"
    with zipfile.ZipFile(out_docx, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types_xml)
        zf.writestr("_rels/.rels", root_rels_xml)
        zf.writestr("word/document.xml", document_xml)
        zf.writestr("word/styles.xml", styles_xml)
        zf.writestr("word/numbering.xml", numbering_xml)
        zf.writestr("word/_rels/document.xml.rels", doc_rels_xml)
        for m_name, m_bytes in media_files:
            zf.writestr(m_name, m_bytes)

    return out_docx


def main():
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    md_path = build_markdown_report()
    docx_path = build_docx_report()
    print(f"Generated Markdown report: {md_path} ({md_path.stat().st_size} bytes)")
    print(f"Generated Word document:  {docx_path} ({docx_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
