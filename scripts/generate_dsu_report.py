"""
Generate the formal Dayananda Sagar University MCA Project Report for:
  SOWMYA R (SCA25MCA137) — Under the guidance of MS. PADMAGEETHA BG

Outputs:
  - docs/NexusTrace_Project_Report_Sowmya_R.md
  - docs/NexusTrace_Project_Report_Sowmya_R.docx

Strictly grounded in the active NexusTrace codebase and verified benchmark outputs.
"""

from pathlib import Path
from xml.sax.saxutils import escape
import zipfile


ROOT = Path(__file__).resolve().parents[1]
DOCS_DIR = ROOT / "docs"

PROJECT_TITLE = "NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM"


def _read_lines(rel_path, start_line, end_line):
    lines = (ROOT / rel_path).read_text(encoding="utf-8", errors="replace").splitlines()
    slice_lines = lines[max(0, start_line - 1):min(len(lines), end_line)]
    return "\n".join(slice_lines)


def build_report_data():
    """Assemble exact chapters, tables, and real code snippets from workspace files."""
    snip_app = _read_lines("app.py", 137, 194)
    snip_ingest = _read_lines("modules/evidence_engine.py", 120, 173)
    snip_corr = _read_lines("modules/correlation_engine.py", 124, 198)
    snip_pg = _read_lines("modules/provenance_graph.py", 248, 274)
    snip_anom = _read_lines("modules/anomaly_detection.py", 317, 378)
    snip_ai = _read_lines("modules/ai_forensic_copilot.py", 40, 100)
    snip_pdf = _read_lines("modules/report_generator.py", 102, 147)
    snip_js = _read_lines("static/js/dashboard.js", 722, 810)

    return {
        "snippets": {
            "app": snip_app,
            "ingest": snip_ingest,
            "corr": snip_corr,
            "pg": snip_pg,
            "anom": snip_anom,
            "ai": snip_ai,
            "pdf": snip_pdf,
            "js": snip_js,
        }
    }


def _build_sections(snips):
    """Return structured chapters following the exact 8-chapter DSU template."""
    return {
        "toc": [
            ["FRONT MATTER", "Title Page, Bonafide Certificate, Declaration, Acknowledgement", "i–iv"],
            ["CHAPTER 1", "INTRODUCTION (Overview, Problem, Description, Objectives, Scope, Requirements, Domain Profile)", "1"],
            ["CHAPTER 2", "LITERATURE SURVEY (Forensics Background, Existing Tools, Review, Limitations, Proposed System, Comparison, Tech)", "7"],
            ["CHAPTER 3", "SYSTEM ANALYSIS AND METHODOLOGY (Existing vs. Proposed, Architecture, Modules, Feasibility, SDLC)", "13"],
            ["CHAPTER 4", "SYSTEM DESIGN AND DEVELOPMENT (Architecture, NexusTrace Modules, Data/Input/Output/UI Design)", "18"],
            ["CHAPTER 5", "SYSTEM IMPLEMENTATION (Environment, Core Backend & Frontend Implementation with Code Snippets, Integration)", "24"],
            ["CHAPTER 6", "SYSTEM TESTING (Objectives, Unit/Integration/System/UAT, Test Cases, Performance, Error Handling, Results)", "33"],
            ["CHAPTER 7", "RESULTS AND DISCUSSION (Experimental Setup, NIST & Synthetic Benchmarks, Dashboard & PDF Results, Limitations)", "39"],
            ["CHAPTER 8", "CONCLUSION AND FUTURE ENHANCEMENTS (Conclusion, Achievements, Limitations, Future Scope, Remarks)", "45"],
            ["REFERENCES", "IEEE Numbered References [1]–[15]", "48"],
        ],
        "sw_table": [
            ["Operating System", "Windows 10 / Windows 11 (64-bit); cross-platform Python compatible"],
            ["Backend Language", "Python 3 (.venv virtual environment)"],
            ["Web Framework", "Flask (threaded server, REST/JSON & HTML template rendering)"],
            ["Data & ML Libraries", "pandas, NumPy, scikit-learn (IsolationForest, LOF, TF-IDF, SVD, KMeans, MLPClassifier), joblib"],
            ["Visualization & PDF", "Chart.js 4.4.3 (frontend), Matplotlib (evaluation benchmarks), ReportLab (PDF reports)"],
            ["Frontend Technologies", "HTML5, Tailwind CSS, Vanilla JavaScript (zero-reload SPA)"],
            ["Persistence & Disk Sort", "JSON case artifacts (reports/cases/<case_id>.json) and SQLite3 (modules/evidence_integrator.py)"],
            ["Development Tools", "Visual Studio Code, Git / GitHub, Browser DevTools"],
        ],
        "hw_table": [
            ["Processor", "Intel Core i5 / AMD Ryzen 5 or higher"],
            ["Clock Speed", "2.4 GHz or higher"],
            ["RAM", "8 GB minimum (16 GB recommended for multi-million-row offline integration)"],
            ["Storage", "SSD with minimum 1 GB free space (additional space for optional raw NIST datasets)"],
            ["Display", "1280 x 720 resolution or higher (1920 x 1080 recommended for dashboard views)"],
        ],
        "comparison_table": [
            ["Software Cost", "High commercial license (EnCase / FTK)", "Free / Open-Source Python & Web Stack"],
            ["Cross-Schema Bridging", "Relies on exact matching keys (0 matches across disjoint logs)", "Forensic Action Ontology + Hawkes Semantic Bridging"],
            ["Alert Granularity", "Hundreds of unranked raw events or flat pairs", "Synthesized Incident Storylines (25.5x pair compression)"],
            ["Anomaly Detection", "Pointwise / rule-only without rationale", "13-feature Contextual Tri-Model Ensemble + XAI drivers"],
            ["Bias Guarding", "Single accusatory alert labels", "Dual-Hypothesis Reasoning + identity_verified: false guard"],
            ["Multi-Format Ingestion", "Separate utilities for logs vs. documents", "Unified .csv, .json, and .pdf ingestion + SHA-256"],
            ["User Interface", "Desktop-heavy or command-line tools", "Sleek dark-mode Cyber SPA + interactive threshold triage"],
        ],
        "tech_table": [
            ["Python 3", "Core backend engine for ingestion, ontology mapping, ML/AI pipelines, and PDF export"],
            ["Flask", "Lightweight threaded HTTP server exposing SPA pages, JSON APIs, and binary PDF/JSON streams"],
            ["pandas & NumPy", "Vectorized timestamp parsing, rolling-window entropy/burst computation, and CSV normalization"],
            ["scikit-learn", "IsolationForest, LocalOutlierFactor, RobustScaler, TfidfVectorizer, TruncatedSVD, KMeans, MLPClassifier"],
            ["ReportLab", "Programmatic generation of multi-section forensic investigation PDF reports"],
            ["Matplotlib", "300-DPI ROC/PR and baseline-comparison evaluation plots (experiments/evaluate_nexustrace.py)"],
            ["HTML5 / Tailwind CSS", "Dark-mode (#070b14) glassmorphic cybersecurity dashboard layout with responsive drawers"],
            ["Vanilla JS / Chart.js", "Zero-reload view switching, live threshold slider, triage actions, and animated charts"],
        ],
        "modules_table": [
            ["app.py", "Main Flask controller, SPA/REST endpoints, _sanitize_json(), pipeline orchestration, PDF/JSON exports"],
            ["modules/evidence_engine.py", "CSV/JSON/PDF ingestion, column alias mapping, mixed UTC timestamps, SHA-256 hashing"],
            ["modules/forensic_ontology.py", "Windows & NTFS Forensic Action Taxonomy, CROSS_ROLE_AFFINITY, anti-forensic detector"],
            ["modules/correlation_engine.py", "Cross-source temporal window search with Hawkes exponential-decay bridge scoring"],
            ["modules/incident_reconstruction.py", "Configured 2-event rules + multi-hop causal chain reconstruction (reconstruct_multi_hop_chains)"],
            ["modules/provenance_graph.py", "Directed weighted Provenance Graph, PageRank centrality, Storyline & Dual-Hypothesis builder"],
            ["modules/anomaly_detection.py", "13-feature Tri-Model Ensemble (IF + LOF + Robust MAD), XAI feature drivers & counterfactuals"],
            ["modules/ai_forensic_copilot.py", "Markov role transition surprisal, TF-IDF+SVD+KMeans clustering, 32x16 MLP scorer, Q&A Copilot"],
            ["modules/report_generator.py", "ReportLab PDF forensic investigation report generator with storyline and XAI tables"],
            ["modules/windows_event_normalizer.py", "Standalone normalizer for raw Windows Event Log CSV exports"],
            ["modules/ntfs_normalizer.py", "Chunked NTFS MFT CSV normalizer flagging epoch=1 placeholder timestamps"],
            ["modules/dataset_correlation.py", "Streaming chunked Windows-NTFS temporal correlation for 1.9M-row offline timelines"],
            ["modules/evidence_integrator.py", "SQLite disk-backed chronological merger for large Windows and NTFS CSVs"],
            ["templates/dashboard.html & static/js/dashboard.js", "Dark-mode SPA UI (5 views), Chart.js charts, slide-over drawer, threshold slider & triage"],
        ],
        "env_table": [
            ["Python Runtime", "Python 3 (.venv) with Flask, pandas, numpy, scikit-learn, matplotlib, joblib, reportlab"],
            ["Frontend Runtime", "HTML5, Tailwind CSS (CDN), Chart.js 4.4.3 (CDN), Vanilla ES6 JavaScript"],
            ["API Protocol", "HTTP/1.1 JSON REST + multipart/form-data file upload (max 100 MB)"],
            ["Test Datasets", "NexusTrace_NIST_demo_sample.csv (914 rows) & NexusTrace_Teacher_Demo_Case.csv (32 rows)"],
        ],
        "test_cases": [
            ["TC01", "Initial Dashboard Load (GET /)", "Bootstrap 914-row NIST case cleanly; 0 undefined/NaN fields", "HTTP 200; 914 records hydrated; no literal NaN", "Pass"],
            ["TC02", "Teacher Demo Scan (POST /api/analyze-teacher-demo)", "Process 32 records, 1+ storyline, 3 anti-forensic indicators", "32 records; NT-STORY-001 (1.00); 3 indicators", "Pass"],
            ["TC03", "Multipart CSV Upload (POST /api/analyze)", "Process uploaded NIST CSV & update all KPI cards/charts", "HTTP 200; 914 records; RFC-8259 JSON valid", "Pass"],
            ["TC04", "First PDF Upload (POST /api/analyze)", "Extract text/events from PDF without returning 0 records", "HTTP 200; >5 records parsed cleanly", "Pass"],
            ["TC05", "Repeat PDF Upload + Append (append_case_id)", "Reset input, append records without ID collision or NaN error", "HTTP 200; total_records doubled cleanly", "Pass"],
            ["TC06", "Cross-Source Correlation Unit Tests", "Match Windows-NTFS in window; exclude unusable timestamps", "5/5 tests passed (test_correlation_engine.py)", "Pass"],
            ["TC07", "Incident Reconstruction Unit Tests", "Detect 4625->4624 inside window; reject outside window", "2/2 tests passed (test_incident_reconstruction.py)", "Pass"],
            ["TC08", "Windows & NTFS Normalizer Unit Tests", "Normalize schemas, flag epoch=1 placeholders, validate cols", "14/14 tests passed across both normalizers", "Pass"],
            ["TC09", "AI Copilot & PDF/JSON Export Routes", "Return grounded Q&A, %PDF binary (view/download), valid JSON", "HTTP 200; %PDF header & JSON verified", "Pass"],
            ["TC10", "Anomaly Threshold Slider & Triage UI", "Filter flagged alerts dynamically; Isolate/Acknowledge log", "Real-time table & feed update verified", "Pass"],
        ],
        "nist_results": [
            ["Investigative Units (Pairs vs. Storylines)", "204 flat pairs", "8 storylines (25.5x compression)"],
            ["Entity-Linked / Semantic Cross-Source Bridges", "0", "199"],
            ["Reconstructed Patterns / Multi-Hop Chains", "7 (max 2 hops)", "35 (28 multi-hop, max 8 hops)"],
            ["Anti-Forensic / Shadow-Copy Indicators", "0", "11"],
            ["Mundane Telemetry (7036/1130) in Anomaly Alerts", "6.52%", "0.0%"],
            ["Pipeline Runtime (seconds)", "2.215s", "3.091s"],
        ],
        "synth_results": [
            ["Baseline IF (v1)", "0.305 ± 0.146", "0.305 ± 0.146", "0.305 ± 0.146", "0.927 ± 0.008", "0.374 ± 0.097"],
            ["Ablation: Contextual IF", "0.653 ± 0.156", "0.653 ± 0.156", "0.653 ± 0.156", "0.965 ± 0.008", "0.744 ± 0.137"],
            ["NexusTrace-X Ensemble", "0.900 ± 0.000", "0.947 ± 0.000", "0.923 ± 0.000", "0.985 ± 0.006", "0.937 ± 0.021"],
        ],
        "references": [
            "[1] J. R. Lyle, B. Guttman, J. Butler, K. Sauerwein, C. Reed, and C. Lloyd, Digital Investigation Techniques: A NIST Scientific Foundation Review, NISTIR 8354, Gaithersburg, MD, USA, Nov. 2022.",
            "[2] International Organization for Standardization, ISO/IEC 27037:2012 – Information Technology – Security Techniques – Guidelines for Identification, Collection, Acquisition and Preservation of Digital Evidence, Geneva, Switzerland, 2012.",
            "[3] B. Carrier, File System Forensic Analysis, Boston, MA, USA: Addison-Wesley Professional, 2005.",
            "[4] E. Casey, Digital Evidence and Computer Crime: Forensic Science, Computers and the Internet, 3rd ed., Burlington, MA, USA: Academic Press, 2011.",
            "[5] F. T. Liu, K. M. Ting, and Z.-H. Zhou, \"Isolation Forest,\" in Proc. IEEE International Conference on Data Mining (ICDM), Pisa, Italy, pp. 413–422, 2008.",
            "[6] M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, \"LOF: Identifying Density-Based Local Outliers,\" in Proc. ACM SIGMOD, Dallas, TX, USA, pp. 93–104, 2000.",
            "[7] A. G. Hawkes, \"Spectra of Some Self-Exciting and Mutually Exciting Point Processes,\" Biometrika, vol. 58, no. 1, pp. 83–90, Apr. 1971.",
            "[8] National Institute of Standards and Technology, Computer Forensic Reference Data Sets (CFReDS) – Data Leakage Case, Gaithersburg, MD, USA.",
            "[9] MITRE Corporation, MITRE ATT&CK Enterprise Matrix: Windows Security & Persistence Techniques, McLean, VA, USA.",
            "[10] F. Pedregosa et al., \"Scikit-learn: Machine Learning in Python,\" Journal of Machine Learning Research, vol. 12, pp. 2825–2830, 2011.",
            "[11] W. McKinney, \"Data Structures for Statistical Computing in Python,\" in Proc. 9th Python in Science Conference (SciPy), pp. 56–61, 2010.",
            "[12] F. Casino et al., \"A Systematic Literature Review of Digital Forensics Investigation Frameworks,\" IEEE Access, vol. 9, pp. 121310–121342, 2021.",
            "[13] S. Garfinkel, \"Digital Forensics Research: The Next Ten Years,\" Digital Investigation, vol. 7, pp. S64–S73, 2010.",
            "[14] M. Grinberg, Flask Web Development: Developing Web Applications with Python, 2nd ed., O'Reilly Media, 2018.",
            "[15] B. Nelson, A. Phillips, and C. Steuart, Guide to Computer Forensics and Investigations, 6th ed., Cengage Learning, 2018.",
        ],
        "snips": snips,
    }


def generate_markdown(sec):
    s = sec["snips"]
    md = f"""# DAYANANDA SAGAR UNIVERSITY
**Kudlu Gate, Hosur Road, Bengaluru – 560068**  
**SCHOOL OF COMPUTER APPLICATIONS**

---

## A PROJECT REPORT ON
# {PROJECT_TITLE}

*Submitted in Partial fulfilment of the requirements for the award of the Degree of*  
**MASTER OF COMPUTER APPLICATIONS**

**Submitted by:**  
**SOWMYA R – SCA25MCA137**

**Under the guidance of:**  
**MS. PADMAGEETHA BG**

**DECEMBER 2026**

---

## BONAFIDE CERTIFICATE

This is to certify that the project titled **“{PROJECT_TITLE}”** is a bonafide record of the work undertaken by **SOWMYA R (SCA25MCA137)** in partial fulfillment of the requirements for the award of the Master of Computer Applications degree at the School of Computer Applications, Dayananda Sagar University, Bengaluru, during the academic year 2025-2026.

| GUIDE | DEAN |
| --- | --- |
| **Ms. Padmageetha BG**<br>Assistant Professor<br>School of Computer Applications<br>Dayananda Sagar University, Bengaluru | **Dr. S. Senthil**<br>Professor and Dean<br>School of Computer Applications<br>Dayananda Sagar University, Bengaluru |

Project Viva-voce held on ______________________.

**Internal Examiner** ______________________ &nbsp;&nbsp;&nbsp;&nbsp; **External Examiner** ______________________

---

## DECLARATION

I, **SOWMYA R (SCA25MCA137)**, a student of the Master of Computer Applications program at the School of Computer Applications, Dayananda Sagar University, hereby declare that this project, titled **“{PROJECT_TITLE}”**, is the result of my independent work carried out under the supervision of **MS. PADMAGEETHA BG**.

I am submitting this project work in partial fulfillment of the requirements for the award of the Master of Computer Applications degree by Dayananda Sagar University, Bengaluru, for the Academic Year 2025-2026.

I further affirm that this project report, in whole or in part, has not been submitted for the award of any other degree or diploma at this or any other university/institution.

Signed by me on: _______________  
**Signature of the Candidate**

This is to certify that the project work submitted by **SOWMYA R (SCA25MCA137)** has been carried out under my guidance, and the declaration made by the candidate is true to the best of my knowledge.

**Signature of the Guide** &nbsp;&nbsp;&nbsp;&nbsp; Date: _______________

---

## ACKNOWLEDGEMENT

I express my heartfelt gratitude and salutations to my beloved and highly esteemed institute, **Dayananda Sagar University**, for providing me with an excellent platform to learn and grow. I am deeply thankful for the unwavering support and encouragement extended throughout my academic journey.

I extend my sincere gratitude to **Dr. D. Hemachandra Sagar**, Chancellor, and **Dr. Premachandra Sagar**, Pro Chancellor, Dayananda Sagar University, for their visionary leadership and continuous support in fostering an environment of academic excellence and innovation.

I am profoundly grateful to **Dr. B.S. Satyanarayana**, Vice Chancellor, and **Dr. Puttamadappa C**, Registrar, Dayananda Sagar University, for their invaluable guidance and commitment to ensuring a world-class education at the university. Their dedication has been a source of inspiration.

I extend my heartfelt thanks to **Dr. S. Senthil**, Professor and Dean, School of Computer Applications, Dayananda Sagar University, for his valuable suggestions, expert advice, and constant support throughout my project. His insights and encouragement have been instrumental in the successful completion of this work.

I am deeply indebted to my guide, **Ms. Padmageetha BG**, Assistant Professor, School of Computer Applications, Dayananda Sagar University, for her continuous support, necessary advice, and invaluable guidance, which played a significant role in shaping the outcome of my project. Her mentorship has been a guiding light throughout this journey.

I would also like to extend my appreciation to all the teaching and non-teaching staff members of the School of Computer Applications, Dayananda Sagar University, for their support and assistance during my academic tenure. Their efforts have contributed immensely to my learning experience.

Lastly, I am forever grateful to my parents and friends, whose unwavering support, motivation, and encouragement have been my strength throughout this journey. Their belief in me has been a driving force in achieving my goals.

I perceive this opportunity as a significant milestone in my career development. I will strive to utilize the knowledge and skills gained in the best possible way and will continue to work towards self-improvement to achieve my career aspirations. I look forward to continued collaboration and learning in the future.

**SOWMYA R**  
**SCA25MCA137**

---

## TABLE OF CONTENTS

| Section | Title | Page |
| --- | --- | ---: |
"""
    for s_no, s_title, s_pg in sec["toc"]:
        md += f"| {s_no} | {s_title} | {s_pg} |\n"

    md += """
---

# CHAPTER 1: INTRODUCTION

## 1.1 PROJECT OVERVIEW
Digital forensics and incident response (DFIR) rely on accurately reconstructing event timelines across disparate system artifacts while preserving evidentiary integrity. **NexusTrace** (`NexusTrace-X v4.0-cyber-spa`) is a full-stack digital forensic intelligence and telemetry platform engineered in Python (Flask, pandas, scikit-learn, ReportLab) paired with an interactive dark-mode Single-Page Application (HTML5, Tailwind CSS, vanilla JavaScript, and Chart.js).

Unlike legacy tools that isolate Windows Event Logs from NTFS file-system records or overwhelm analysts with flat timestamp-window pairs, NexusTrace unifies heterogeneous telemetry (`.csv`, `.json`, and `.pdf`), verifies input provenance via SHA-256 cryptographic hashing, bridges disjoint schemas through a Forensic Action Ontology and Hawkes temporal-semantic scoring, synthesizes timestamp-matched multi-hop **Incident Storylines**, and flags contextual anomalies using an explainable unsupervised machine learning ensemble (`CXAI-3.0`).

### 1.1.1 STATEMENT OF THE PROBLEM
1. **Disjoint Artifact Schemas:** Windows Event Logs carry `user_sid`, `computer_name`, and `execution_process_id`, whereas NTFS `$MFT`/`$UsnJrnl` records carry `filename`, `inode`, `file_executable`, and `is_allocated`. Exact-equality entity joins yield **0 cross-source matches** on real NIST datasets.
2. **Flat Correlation Noise:** Naive ±W-minute cross-source pairing produces hundreds of unranked two-event pairs (204 pairs in 914 NIST events) without causal narrative.
3. **Pointwise Anomaly False Alarms:** Standard row-level Isolation Forest models lack temporal neighborhood context and flag frequent mundane telemetry (such as Windows Event `7036`, appearing 190 times) without explanation.
4. **Confirmation Bias & Identity Overclaiming:** Automated alerts often imply attacker attribution even when actor identity (`user_sid`) is uncorroborated across sources.

### 1.1.2 BRIEF DESCRIPTION OF THE PROJECT
NexusTrace processes uploaded forensic datasets (`.csv`, `.json`, or `.pdf`) and built-in benchmark cases (the 914-record NIST Windows + NTFS sample and the 32-record Teacher Demo Case). Records are normalized to UTC timestamps, enriched with unified forensic roles and MITRE ATT&CK tactic hints, scanned for anti-forensic signals (`Event 4616` clock changes, unallocated `is_allocated=0` NTFS entries, and `VSS1:` shadow-copy pairings), correlated via Hawkes exponential temporal decay, assembled into a weighted Provenance Graph with weighted PageRank centrality, scored by a Tri-Model Anomaly Ensemble + Markov & Neural MLP models, and presented in a responsive 5-view cyber dashboard with PDF and JSON export.

### 1.1.3 OBJECTIVES OF THE PROJECT
- Ingest heterogeneous `.csv`, `.json`, and `.pdf` forensic artifacts with SHA-256 integrity hashing and optional multi-file case merging (`append_case_id`).
- Bridge disjoint Windows Event Log and NTFS schemas via a unified Forensic Action Ontology (`modules/forensic_ontology.py`) and Hawkes semantic correlation (`modules/correlation_engine.py`).
- Reconstruct multi-hop causal chains (`modules/incident_reconstruction.py`) and timestamp-matched Incident Storylines (`modules/provenance_graph.py`) with Dual-Hypothesis reasoning.
- Detect contextual anomalies using a 13-feature Tri-Model Ensemble (`IsolationForest` + `LocalOutlierFactor` + Robust `MAD`) with exact feature attributions and counterfactual hints (`modules/anomaly_detection.py`).
- Provide Markov sequence surprisal, TF-IDF/LSA clustering, a self-trained Neural MLP scorer, and a case-grounded AI Copilot (`modules/ai_forensic_copilot.py`).
- Deliver a clean, dark-mode interactive dashboard (`templates/dashboard.html`, `static/js/dashboard.js`) and ReportLab PDF investigation reports (`modules/report_generator.py`).

### 1.1.4 SCOPE OF THE PROJECT
NexusTrace targets forensic timeline correlation, storyline reconstruction, contextual anomaly detection, and academic/investigative reporting for host-based telemetry (Windows Security/System logs and NTFS metadata) plus text-extractable PDF forensic exports. Real-time kernel packet capture, live volatile memory dumping, and OCR over image-only scanned PDFs lie outside the current scope.

## 1.2 SOFTWARE AND HARDWARE REQUIREMENTS
### 1.2.1 SOFTWARE SPECIFICATIONS
| Component | Specification |
| --- | --- |
""" + "\n".join(f"| {k} | {v} |" for k, v in sec["sw_table"]) + """

### 1.2.2 HARDWARE SPECIFICATIONS
| Component | Requirement |
| --- | --- |
""" + "\n".join(f"| {k} | {v} |" for k, v in sec["hw_table"]) + """

## 1.3 FUNCTIONAL AND NON-FUNCTIONAL REQUIREMENTS
### 1.3.1 FUNCTIONAL REQUIREMENTS
- **FR-1 Multi-Format Ingestion & Merging:** Accept `.csv`, `.json`, and `.pdf` uploads up to 100 MB, map column aliases, compute SHA-256 hashes, and support repeat uploads / appending onto active cases.
- **FR-2 Ontology & Anti-Forensic Scanning:** Map events to unified forensic roles and flag `Event 4616` clock shifts, unallocated NTFS records, and `VSS1` shadow-copy pairings.
- **FR-3 Cross-Source Correlation & Multi-Hop Chains:** Score Windows–NTFS bridges via Hawkes decay and detect 2-to-8-hop security chains.
- **FR-4 Provenance Storyline Synthesis:** Group linked events into ranked storylines with per-step `delta_seconds` and Dual Hypotheses.
- **FR-5 Contextual Anomaly Detection & Triage:** Score events via IF + LOF + Robust MAD, expose an interactive threshold slider (`0.15`–`0.90`), and support `Isolate` / `Acknowledge` actions.
- **FR-6 AI Copilot & PDF/JSON Export:** Provide case-grounded Q&A (`/api/ai-copilot`), inline/downloadable ReportLab PDFs, and JSON provenance bundles.

### 1.3.2 NON-FUNCTIONAL REQUIREMENTS
- **NFR-1 Forensic Soundness:** Keep `identity_verified: false` unless actor identity is independently corroborated; never alter original input files.
- **NFR-2 Strict JSON Integrity:** Sanitize all `NaN`, `Inf`, and `pd.NA` values before API serialization (`allow_nan=False`).
- **NFR-3 Responsiveness:** Zero-reload SPA navigation across all 5 views; deep graph/correlation analysis capped smoothly at 5,000 rows for interactive responsiveness while offline modules handle 1.9M-row timelines.
- **NFR-4 Repeatability & Auditability:** Deterministic random seeds (`random_state=42`) and comprehensive unit/integration tests.

## 1.4 DOMAIN PROFILE
Digital Forensics and Incident Response (DFIR) adheres to standards such as ISO/IEC 27037 and NISTIR 8354, emphasizing evidence preservation, cryptographic chain-of-custody verification, non-accusatory statistical reporting, and multi-artifact timeline correlation. NexusTrace brings research-grade provenance synthesis and explainable AI into this domain using an accessible open-source stack.

## 1.5 CHAPTER SUMMARY
Chapter 1 introduced NexusTrace, framed the cross-schema and pointwise anomaly problems, and established the functional, non-functional, software, and hardware requirements. Chapter 2 surveys existing DFIR tools and foundational literature.

---

# CHAPTER 2: LITERATURE SURVEY

## 2.1 INTRODUCTION
As enterprise attacks span credential brute-forcing, privilege escalation, lateral movement, and anti-forensic cleanup, investigators must synthesize events from multiple host logs rather than inspecting artifacts in isolation.

## 2.2 DIGITAL FORENSICS & TELEMETRY BACKGROUND
Host investigations commonly inspect Windows Security/System Event Logs (`4624`, `4625`, `4648`, `4672`, `4720`, `4722`, `4728`, `4616`, `7036`) alongside NTFS Master File Table (`$MFT`), `$UsnJrnl`, `.lnk` shell items, and Volume Shadow Copy (`VSS1`) snapshots. Aligning these timelines reveals cause-and-effect sequences even when attacker binaries are deleted (`is_allocated=0`).

## 2.3 EXISTING FORENSIC TOOLS
- **EnCase & FTK:** Industry-standard commercial suites offering acquisition, carving, and indexing, but requiring costly licenses and manual multi-step correlation.
- **Autopsy / The Sleuth Kit:** Open-source disk analysis platform with timeline views, though lacking Hawkes cross-schema scoring, counterfactual XAI, and Dual-Hypothesis storyline synthesis.
- **Timesketch / ELK / Splunk:** Powerful log aggregators for enterprise SOCs, requiring heavy infrastructure rather than a self-contained single-investigator toolkit.
- **Standalone Isolation Forest Scripts:** Unsupervised row-level detectors that struggle with high-frequency mundane telemetry and provide no feature attribution.

## 2.4 LITERATURE REVIEW
Prior DFIR research (Lyle et al. [1], Carrier [3], Casey [4], Garfinkel [13]) underscores reproducible timeline normalization and non-destructive analysis. Point-process temporal excitation models (Hawkes [7]) motivate modeling how security actions excite subsequent file-system changes within decaying time windows. Unsupervised outlier ensembles combining Isolation Forest (Liu et al. [5]) and Local Outlier Factor (Breunig et al. [6]) reduce single-model blind spots on imbalanced logs.

## 2.5 LIMITATIONS OF EXISTING SYSTEMS
1. Exact-entity join failure across disjoint log schemas (`0` shared keys between Windows and NTFS).
2. High false-positive rates on routine OS background events (`7036`, `1130`).
3. Lack of transparent feature attribution and counterfactual explanations for ML alerts.
4. High cost or heavy deployment overhead unsuitable for academic research and rapid triage.

## 2.6 PROPOSED NEXUSTRACE SYSTEM
NexusTrace addresses these limitations by integrating a cross-source Forensic Action Ontology, Hawkes semantic bridge scoring, multi-hop sequence reconstruction, PageRank Provenance Storylines with benign counter-hypotheses, a 13-feature Contextual Tri-Model Anomaly Ensemble, Markov/LSA/MLP AI Copilot analytics, and interactive Chart.js/PDF reporting.

## 2.7 ADVANTAGES OF THE PROPOSED SYSTEM
- Bridges disjoint Windows and NTFS schemas without requiring shared `user_sid` or `inode` keys.
- Compresses 204 flat pairs into 8 ranked storylines on the NIST dataset (25.5x reduction).
- Suppresses mundane `7036`/`1130` telemetry noise in anomaly alerts from 6.52% to 0.0%.
- Guards against confirmation bias via Dual-Hypothesis cards and `identity_verified: false`.

## 2.8 COMPARISON TABLE
| Dimension | Existing Tools / Baseline v1 | Proposed NexusTrace-X |
| --- | --- | --- |
""" + "\n".join(f"| {a} | {b} | {c} |" for a, b, c in sec["comparison_table"]) + """

## 2.9 TECHNOLOGIES USED
| Technology | Role in NexusTrace |
| --- | --- |
""" + "\n".join(f"| {k} | {v} |" for k, v in sec["tech_table"]) + """

## 2.10 CHAPTER SUMMARY
Chapter 2 reviewed DFIR fundamentals, existing tools, and research foundations, justifying NexusTrace's ontology-driven, Hawkes-coupled, and explainable ML architecture. Chapter 3 covers system analysis and methodology.

---

# CHAPTER 3: SYSTEM ANALYSIS AND METHODOLOGY

## 3.1 INTRODUCTION
System analysis translates forensic workflow gaps into layered architectural requirements ensuring accuracy, strict JSON safety, repeat-upload reliability, and clear visualization.

## 3.2 EXISTING SYSTEM
The baseline prototype (`v1`) performed basic CSV loading, exact-key correlation, three hardcoded 2-event incident rules (`4625->4624`, `4720->4728`, `4648->4624`), and a 7-feature Isolation Forest without explainability or provenance graph synthesis.

## 3.3 LIMITATIONS OF THE EXISTING SYSTEM
- Zero entity matches across Windows and NTFS records in the NIST sample (`0/204`).
- Multi-step account tampering chains (`4720->4722->4724->4728->4732->4738`) were fragmented or missed.
- Raw `NaN` values from pandas DataFrames caused client `JSON.parse()` failures (`Processed undefined records`).
- Repeat file uploads failed to reset `<input type="file">` state cleanly.

## 3.4 PROPOSED SYSTEM
The upgraded NexusTrace (`v4.0-cyber-spa`) introduces modular analytical engines (`forensic_ontology.py`, `provenance_graph.py`, `ai_forensic_copilot.py`), enhanced `evidence_engine.py` (`.csv`/`.json`/`.pdf` + column aliases), strict RFC-8259 `_sanitize_json()`, case append/merge, and a 5-view dark-mode SPA.

## 3.5 SYSTEM ARCHITECTURE
1. **Presentation Layer:** `templates/dashboard.html` and `static/js/dashboard.js` (dark-mode Tailwind UI, 5 SPA views, Chart.js graphs, slide-over inspection drawer, threshold slider, and PDF/JSON export controls).
2. **Application Layer:** `app.py` and `modules/*` executing ingestion, ontology tagging, correlation, reconstruction, anomaly detection, Markov/LSA/MLP AI Copilot, and ReportLab PDF generation.
3. **Data Layer:** Curated CSV inputs (`data/raw/uploads/`), sanitized case JSON persistence (`reports/cases/<case_id>.json`), evaluation outputs (`reports/evaluation/`), and offline SQLite disk-sorting (`modules/evidence_integrator.py`).

## 3.6 MODULE DESCRIPTION
Every uploaded file flows through `process_evidence` -> `correlate_events` -> `reconstruct_incidents` + `reconstruct_multi_hop_chains` -> `detect_anomalies` -> `build_forensic_provenance_graph` -> `compute_sequence_transition_surprises` + `compute_semantic_clusters` -> `generate_ai_investigation_brief`.

## 3.7 FEASIBILITY STUDY
- **Technical Feasibility:** Built entirely on verified open-source Python packages and standard browser APIs.
- **Economic Feasibility:** Zero licensing costs; runs locally on standard student/research laptops.
- **Operational Feasibility:** Single-command launch (`.venv\\Scripts\\python.exe app.py`), built-in 32-event Teacher Demo and 914-event NIST Demo buttons, and intuitive drawers.
- **Legal/Forensic Feasibility:** Read-only processing, SHA-256 digests, non-accusatory language, and Dual-Hypothesis counter-explanations.

## 3.8 DEVELOPMENT METHODOLOGY
An iterative incremental methodology was followed: (1) empirical baseline profiling on NIST data; (2) modular design of ontology, graph, and XAI engines; (3) controlled ablation benchmarking; (4) SPA UI/UX redesign; and (5) automated unit, integration, and repeat-upload regression testing.

## 3.9 CHAPTER SUMMARY
Chapter 3 analyzed baseline limitations and established the three-tier architecture and feasibility of NexusTrace. Chapter 4 details the system design.

---

# CHAPTER 4: SYSTEM DESIGN AND DEVELOPMENT

## 4.1 INTRODUCTION
NexusTrace is designed around decoupled single-responsibility Python modules feeding a unified JSON case schema consumed by a reactive client-side controller.

## 4.2 SYSTEM ARCHITECTURE
Incoming HTTP requests hit Flask routes in `app.py`, which invoke `_run_full_pipeline()` and return sanitized JSON payloads or render `templates/dashboard.html` hydrated with `window.__INITIAL_CASE__`.

## 4.3 SYSTEM MODULES
| Module / File | Responsibility |
| --- | --- |
""" + "\n".join(f"| `{m}` | {d} |" for m, d in sec["modules_table"]) + """

## 4.4 DATABASE / DATA DESIGN
- **Active Case Persistence:** Each analyzed investigation is stored as strict RFC-8259 JSON in `reports/cases/<16-hex-case_id>.json`, containing `total_records`, `file_hash`, `source_counts`, `role_counts`, `correlations`, `incidents`, `anomalies`, `storylines`, `graph_nodes`, `graph_edges`, `anti_forensic_indicators`, `timeline_profile`, `markov_analysis`, `semantic_analysis`, `ai_brief`, and `records_preview` (up to 500 enriched rows).
- **Large Offline Timeline Storage:** `modules/evidence_integrator.py` utilizes an embedded SQLite3 temporary database (`records` table indexed by `_sort_key` and `_sequence`) to disk-sort multi-million-row Windows + NTFS CSVs without exhausting RAM.

## 4.5 INPUT DESIGN
- Accepts `.csv`, `.json`, and `.pdf` files up to `100 MB` (`MAX_CONTENT_LENGTH`).
- `COLUMN_ALIASES` automatically maps variants (`datetime`/`TimeCreated` -> `timestamp`, `source_name`/`channel` -> `source`, `event_id`/`EventID` -> `event_type`, `message`/`filename` -> `description`).
- Supports optional `append_case_id` to merge subsequent uploads into the active case while deduplicating colliding `evidence_id`s.

## 4.6 OUTPUT DESIGN
- **Interactive SPA Views:** Overview KPIs & Sparkline, Timestamp-Matched Incident Storyline, Record Processing Table, Chart.js Analytics, and Threshold Anomaly Triage.
- **PDF Investigation Report:** Multi-section ReportLab A4 document streamed inline (`/export/report/<case_id>/view`) or as an attachment (`/export/report/<case_id>`).
- **Provenance JSON Bundle:** Complete structured export (`/export/json/<case_id>`).

## 4.7 USER INTERFACE DESIGN
The UI employs a deep obsidian (`#070b14`) dark-mode palette with translucent glassmorphism cards (`#0f172a`), cyan (`#06b6d4`), violet (`#8b5cf6`), emerald, and rose status accents, monospace telemetry identifiers, a persistent left sidebar switching 5 views without reloads, a slide-over inspection drawer (`detail-drawer`) hiding heavy metadata, and an upload modal with live multi-stage progress bar.

## 4.8 CHAPTER SUMMARY
Chapter 4 documented the modular architecture, JSON/SQLite data design, multi-format input/output design, and dark-mode SPA layout. Chapter 5 presents concrete implementation details and verified source snippets.

---

# CHAPTER 5: SYSTEM IMPLEMENTATION

## 5.1 INTRODUCTION
All backend modules and frontend controllers are implemented in Python and ES6 JavaScript inside `C:\\Users\\Sowmya\\Desktop\\NexusTrace`.

## 5.2 SOFTWARE IMPLEMENTATION ENVIRONMENT
| Layer / Tool | Implementation Details |
| --- | --- |
""" + "\n".join(f"| {k} | {v} |" for k, v in sec["env_table"]) + """

## 5.3 IMPLEMENTATION OF MAIN FLASK CONTROLLER (`app.py`)
`app.py` configures absolute paths (`BASE_DIR`, `UPLOAD_FOLDER`, `CASES_FOLDER`), enforces strict JSON sanitization (`_sanitize_json`), orchestrates `_run_full_pipeline()`, and cleans temporary upload files in a `finally:` block.

```python
""" + s["app"] + """
```

## 5.4 IMPLEMENTATION OF EVIDENCE INGESTION & PDF PARSING (`modules/evidence_engine.py`)
`process_evidence()` computes SHA-256 digests (`calculate_file_hash`), dispatches `.pdf`, `.json`, or `.csv` inputs, applies `COLUMN_ALIASES`, and normalizes mixed timestamps to UTC. Below is the core PDF stream extraction routine:

```python
""" + s["ingest"] + """
```

## 5.5 IMPLEMENTATION OF ONTOLOGY & HAWKES CORRELATION (`modules/forensic_ontology.py`, `modules/correlation_engine.py`)
`forensic_ontology.py` maps Windows IDs and NTFS attributes (`is_allocated`, `file_executable`, `VSS1:`) into unified roles. `correlate_events()` uses `searchsorted` windowing and Hawkes temporal decay:

```python
""" + s["corr"] + """
```

## 5.6 IMPLEMENTATION OF PROVENANCE GRAPH & STORYLINES (`modules/provenance_graph.py`, `modules/incident_reconstruction.py`)
`reconstruct_multi_hop_chains()` detects multi-stage chains (`4720->4722->4724->4728->4732->4738`, `4625/4648->4624->4672`, `4616`), while `build_forensic_provenance_graph()` constructs typed edges (`CAUSAL_SEQUENCE`, `SEMANTIC_CROSS_BRIDGE`, `SHADOW_DIVERGENCE`, `ENTITY_COHERENCE`):

```python
""" + s["pg"] + """
```

## 5.7 IMPLEMENTATION OF CONTEXTUAL ANOMALY ENSEMBLE & AI COPILOT (`modules/anomaly_detection.py`, `modules/ai_forensic_copilot.py`)
`detect_anomalies()` fuses Isolation Forest, LOF, and Robust MAD across 13 contextual features and computes top feature drivers and counterfactual hints. `ai_forensic_copilot.py` computes Laplace-smoothed Markov transition surprisal:

```python
""" + s["anom"] + """
```

```python
""" + s["ai"] + """
```

## 5.8 IMPLEMENTATION OF REPORT GENERATOR & FRONTEND SPA (`modules/report_generator.py`, `static/js/dashboard.js`)
`generate_investigation_report()` builds multi-section ReportLab PDFs with Storyline Dual-Hypothesis tables, while `dashboard.js` manages zero-reload navigation, Chart.js rendering, threshold filtering, and clean repeat uploads:

```python
""" + s["pdf"] + """
```

```javascript
""" + s["js"] + """
```

## 5.9 INTEGRATION OF MODULES
`app.py` executes modules sequentially inside `_run_full_pipeline()`, passing DataFrames and enriched outputs forward while ensuring all values pass `_sanitize_json()` (`allow_nan=False`) before reaching `dashboard.js`.

## 5.10 ADVANTAGES OF IMPLEMENTATION
- Clean separation of concerns across 13 specialized modules.
- Strict RFC-8259 JSON compliance prevents silent client parse crashes.
- Pure-Python PDF extraction removes heavy external binary dependencies.

## 5.11 CHAPTER SUMMARY
Chapter 5 detailed the backend and frontend implementation using actual code snippets from the NexusTrace codebase. Chapter 6 covers system testing and bug resolution.

---

# CHAPTER 6: SYSTEM TESTING

## 6.1 INTRODUCTION
Testing verified both functional forensic accuracy across the 5 automated Python test suites and end-to-end SPA behavior including PDF/CSV uploads, repeat uploads, threshold filtering, and PDF/JSON exports.

## 6.2 OBJECTIVES OF TESTING
- Confirm all 5 test suites pass after final edits.
- Verify strict RFC-8259 JSON output (`allow_nan=False`) across every API route.
- Verify repeat PDF/CSV upload and append/merge behavior without `undefined` or `0` regressions.
- Validate PDF binary generation (`%PDF` header) and XML/OpenXML document structure.

## 6.3 TYPES OF TESTING PERFORMED
### 6.3.1 Unit Testing
- `tests/test_incident_reconstruction.py`: 2 tests (4625->4624 pairing and out-of-window exclusion).
- `tests/test_correlation_engine.py`: 5 tests (cross-source matching, unusable timestamp filtering, window bounds, `max_results`, shared entity context).
- `tests/test_windows_event_normalizer.py`: 8 tests (event ID mapping, UUID uniqueness, invalid timestamp exclusion, missing columns).
- `tests/test_ntfs_normalizer.py`: 6 tests (placeholder epoch=1 flagging, metadata retention, prefixing).

### 6.3.2 Integration Testing
`tests/test_nexustrace_x.py` tests ontology & anti-forensic detection, Hawkes correlation + multi-hop chains, Contextual XAI ensemble, Provenance Graph storylines, Flask SPA HTML views, `/api/analyze-sample`, `/api/analyze-teacher-demo`, multipart CSV/PDF uploads (including repeat upload append), `/api/ai-copilot`, `/export/report/<id>`, `/export/report/<id>/view`, and `/export/json/<id>`.

### 6.3.3 System Testing
End-to-end validation of the running Flask server, Chart.js rendering, slide-over drawers, and live progress bar.

### 6.3.4 User Acceptance Testing
Evaluated using the 32-event Teacher Demo (`NexusTrace_Teacher_Demo_Case.csv`) and 914-event NIST Demo (`NexusTrace_NIST_demo_sample.csv`) for presentation clarity.

## 6.4 TEST CASES
| ID | Test Case Description | Expected Result | Actual Result | Status |
| --- | --- | --- | --- | --- |
""" + "\n".join(f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in sec["test_cases"]) + """

## 6.5 OUTPUT VERIFICATION
Verified `GET /` returns HTTP `200` with 914 hydrated records and zero literal `NaN` tokens; verified `/export/report/<case_id>` and `/view` return `%PDF` headers with `application/pdf` mimetype and `X-Content-Type-Options: nosniff`.

## 6.6 PERFORMANCE TESTING
Measured on `NexusTrace_NIST_demo_sample.csv` (N=914) in `experiments/evaluate_nexustrace.py`: Baseline v1 completed in **2.215s**, while the full NexusTrace-X v2 pipeline (ontology + Hawkes correlation + multi-hop + Tri-Model XAI + Provenance Graph) completed in **3.091s**.

## 6.7 ERROR HANDLING
`app.py` returns structured HTTP `400`/`404`/`413` JSON errors; `dashboard.js` inspects `res.ok` and `typeof data.total_records === "number"` before hydrating state and displays exact server errors in `#global-alert-banner`.

## 6.8 TEST RESULTS
All 5 test suites passed (26/26 total assertions across `test_incident_reconstruction.py`, `test_correlation_engine.py`, `test_windows_event_normalizer.py`, `test_ntfs_normalizer.py`, and `test_nexustrace_x.py`).

## 6.9 CHAPTER SUMMARY
Chapter 6 documented unit, integration, system, and acceptance test outcomes. Chapter 7 analyzes the empirical results.

---

# CHAPTER 7: RESULTS AND DISCUSSION

## 7.1 INTRODUCTION
NexusTrace was evaluated on both the real NIST Windows + NTFS sample (`N=914`) and a 5-seed controlled synthetic DFIR benchmark (`N=559` events/trial) via `experiments/evaluate_nexustrace.py`.

## 7.2 EXPERIMENTAL SETUP
Evaluated in `.venv` Python 3 on Windows using `NexusTrace_NIST_demo_sample.csv` (846 Windows Event Log + 68 NTFS File System records) and 5 seeded ground-truth DFIR timelines (seeds 42, 101, 202, 303, 404) containing injected brute-force, account persistence, and clock-tampering scenarios.

## 7.3–7.5 EMPIRICAL PIPELINE & BENCHMARK RESULTS
### Real NIST Dataset (`NexusTrace_NIST_demo_sample.csv`, N=914)
| Metric | Baseline NexusTrace (v1) | Proposed NexusTrace-X (v2) |
| --- | ---: | ---: |
""" + "\n".join(f"| {a} | {b} | {c} |" for a, b, c in sec["nist_results"]) + """

### 5-Seed Ground-Truth DFIR Anomaly Benchmark (Mean +/- Std)
| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
""" + "\n".join(f"| {a} | {b} | {c} | {d} | {e} | {f} |" for a, b, c, d, e, f in sec["synth_results"]) + """

![ROC and Precision-Recall Curves](../reports/evaluation/fig1_anomaly_roc_pr.png)
![NIST Dataset Comparison](../reports/evaluation/fig2_nist_comparison.png)

## 7.6 VISUALIZATION & DASHBOARD RESULTS
- **Overview Dashboard:** Displays 4 clickable KPIs, Throughput & Anomaly Pulse sparkline, and live System Activity Feed.
- **Incident Storyline:** Displays chronological `T+0.0s` / `+delta_seconds` cross-source steps and Dual-Hypothesis cards (on the 32-record Teacher Demo, synthesizes `NT-STORY-001` at score `1.00` with all 3 anti-forensic indicators).
- **Record Processing & Anomaly Detection:** Supports instant search, severity pills, live threshold slider (`0.15`–`0.90`), confidence meters, and `Isolate`/`Acknowledge` triage.

## 7.7 REPORT GENERATION RESULTS
Generates multi-section A4 PDFs summarizing metadata, SHA-256 checksums, correlations, multi-hop incidents, XAI anomaly rationales, and provenance storylines.

## 7.8 SYSTEM PERFORMANCE ANALYSIS
Contextual feature engineering doubled Isolation Forest PR-AUC (`0.374` -> `0.744`), and Tri-Model rank fusion further raised PR-AUC to `0.937` and F1-score to `0.923` while cutting mundane `7036`/`1130` alert noise to `0.0%`.

## 7.9 ADVANTAGES OF THE DEVELOPED SYSTEM
Provides 25.5x alert compression, cross-schema bridging (`0` -> `199` bridges), explainable attributions, Dual-Hypothesis anti-bias safeguards, and multi-format ingestion.

## 7.10 LIMITATIONS OF THE SYSTEM
- Interactive deep graph/correlation analysis caps uploads at 5,000 chronological records (with 500 rows in browser `records_preview`).
- Pure-Python PDF ingestion requires embedded text streams (no OCR for image-only PDFs).
- `MLPClassifier` (`max_iter=250`) can emit a convergence warning on tiny datasets (e.g., 32 rows).
- Tailwind CSS and Chart.js load via public CDNs.

## 7.11 DISCUSSION
Empirical results validate that domain ontology + Hawkes temporal coupling + contextual tri-model ensembling substantially outperform pointwise anomaly detection and naive time-window pairing on heterogeneous DFIR logs.

## 7.12 CHAPTER SUMMARY
Chapter 7 presented quantitative benchmarks, visualizations, and honest system trade-offs. Chapter 8 concludes the report.

---

# CHAPTER 8: CONCLUSION AND FUTURE ENHANCEMENTS

## 8.1 INTRODUCTION
This chapter summarizes the outcomes of NexusTrace and outlines future engineering and research directions.

## 8.2 CONCLUSION
NexusTrace (`NexusTrace-X v4.0-cyber-spa`) successfully resolves cross-schema correlation silos, pointwise anomaly noise, and flat alert overload in heterogeneous Windows + NTFS forensic investigations while enforcing forensic soundness (`identity_verified: false` until human corroboration).

## 8.3 PROJECT ACHIEVEMENTS
- Unified `.csv`, `.json`, and `.pdf` ingestion with SHA-256 hashing and repeat-upload append support.
- Built a cross-source Forensic Action Ontology and anti-forensic scanner (`4616`, `is_allocated=0`, `VSS1`).
- Implemented Hawkes semantic bridging, multi-hop chains (up to 8 hops), and PageRank Provenance Storylines with Dual Hypotheses.
- Delivered a Contextual Tri-Model XAI Ensemble (`0.937` PR-AUC, `0.923` F1), Markov/LSA/MLP AI Copilot, dark-mode Cyber SPA, and ReportLab PDF reporting.

## 8.4 LIMITATIONS
Current constraints include the 5,000-row interactive cap, text-stream-only PDF extraction, CDN reliance for frontend styling/charting, and weak ontology-anchor supervision for the auxiliary MLP.

## 8.5 FUTURE ENHANCEMENTS
1. Integrate OCR (Tesseract) for scanned PDFs and native binary EVTX / `$MFT` parsers.
2. Bundle Tailwind CSS and Chart.js locally under `static/` for fully air-gapped forensic environments.
3. Add asynchronous background task queues for full-dataset provenance graphs beyond 5,000 rows.
4. Expand multi-host lateral movement graph correlation across multiple endpoints.

## 8.6 FINAL REMARKS
NexusTrace provides an affordable, transparent, and research-validated digital forensic platform suitable for academic instruction, thesis research, and incident triage.

## 8.7 CHAPTER SUMMARY
Chapter 8 summarized project contributions, constraints, and future roadmap.

---

# REFERENCES

"""
    for ref in sec["references"]:
        md += f"{ref}\n\n"
    return md


# ------------------------------------------------------------------
# WORD (.DOCX) OPENXML HELPERS
# ------------------------------------------------------------------

def _p(text, style=None, align=None, bold=False, color=None, sz=None, before="0", after="120", page_break_before=False):
    ppr = []
    if style:
        ppr.append(f'<w:pStyle w:val="{style}"/>')
    if page_break_before:
        ppr.append('<w:pageBreakBefore/>')
    if align:
        ppr.append(f'<w:jc w:val="{align}"/>')
    ppr.append(f'<w:spacing w:before="{before}" w:after="{after}"/>')
    rpr = []
    if bold:
        rpr.append("<w:b/>")
    if color:
        rpr.append(f'<w:color w:val="{color}"/>')
    if sz:
        rpr.append(f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>')
    rpr_xml = f"<w:rPr>{''.join(rpr)}</w:rPr>" if rpr else ""
    return f'<w:p><w:pPr>{"".join(ppr)}</w:pPr><w:r>{rpr_xml}<w:t xml:space="preserve">{escape(text)}</w:t></w:r></w:p>'


def _p_rich(runs, align=None, before="0", after="120"):
    ppr = []
    if align:
        ppr.append(f'<w:jc w:val="{align}"/>')
    ppr.append(f'<w:spacing w:before="{before}" w:after="{after}"/>')
    run_xml = []
    for txt, bold, color, sz in runs:
        rpr = []
        if bold:
            rpr.append("<w:b/>")
        if color:
            rpr.append(f'<w:color w:val="{color}"/>')
        if sz:
            rpr.append(f'<w:sz w:val="{sz}"/><w:szCs w:val="{sz}"/>')
        rpr_s = f"<w:rPr>{''.join(rpr)}</w:rPr>" if rpr else ""
        run_xml.append(f'<w:r>{rpr_s}<w:t xml:space="preserve">{escape(txt)}</w:t></w:r>')
    return f'<w:p><w:pPr>{"".join(ppr)}</w:pPr>{"".join(run_xml)}</w:p>'


def _bullet(text):
    return (
        '<w:p><w:pPr><w:pStyle w:val="ListParagraph"/>'
        '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>'
        '<w:spacing w:before="40" w:after="60"/></w:pPr>'
        f'<w:r><w:t xml:space="preserve">{escape(text)}</w:t></w:r></w:p>'
    )


def _table(headers, rows, widths):
    borders = (
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="94A3B8"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="94A3B8"/>'
        '<w:left w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '<w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        '</w:tblBorders>'
    )
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in widths)

    def mk_row(cells, hdr=False):
        tcs = []
        for idx, c in enumerate(cells):
            w = widths[idx] if idx < len(widths) else 2500
            shd = '<w:shd w:val="clear" w:color="auto" w:fill="0F172A"/>' if hdr else '<w:shd w:val="clear" w:color="auto" w:fill="F8FAFC"/>'
            col = "FFFFFF" if hdr else "1E293B"
            rpr = f'<w:rPr>{"<w:b/>" if hdr else ""}<w:color w:val="{col}"/><w:sz w:val="19"/></w:rPr>'
            tcs.append(
                f'<w:tc><w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shd}'
                '<w:tcMar><w:top w:w="90" w:type="dxa"/><w:bottom w:w="90" w:type="dxa"/>'
                '<w:left w:w="120" w:type="dxa"/><w:right w:w="120" w:type="dxa"/></w:tcMar></w:tcPr>'
                f'<w:p><w:pPr><w:spacing w:before="20" w:after="20"/></w:pPr>'
                f'<w:r>{rpr}<w:t xml:space="preserve">{escape(str(c))}</w:t></w:r></w:p></w:tc>'
            )
        return f"<w:tr>{''.join(tcs)}</w:tr>"

    trs = [mk_row(headers, True)] + [mk_row(r, False) for r in rows]
    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/>{borders}</w:tblPr>'
        f'<w:tblGrid>{grid}</w:tblGrid>{"".join(trs)}</w:tbl>'
        '<w:p><w:pPr><w:spacing w:before="0" w:after="100"/></w:pPr></w:p>'
    )


def _sig_table(left_lines, right_lines):
    borders = (
        '<w:tblBorders>'
        '<w:top w:val="none"/><w:bottom w:val="none"/><w:left w:val="none"/>'
        '<w:right w:val="none"/><w:insideH w:val="none"/><w:insideV w:val="none"/>'
        '</w:tblBorders>'
    )

    def cell(lines_list, align="left"):
        ps = "".join(_p(txt, align=align, bold=(i == 0), sz="21", after="40") for i, txt in enumerate(lines_list))
        return f'<w:tc><w:tcPr><w:tcW w:w="4680" w:type="dxa"/></w:tcPr>{ps}</w:tc>'

    return (
        f'<w:tbl><w:tblPr><w:tblW w:w="9360" w:type="dxa"/>{borders}</w:tblPr>'
        '<w:tblGrid><w:gridCol w:w="4680"/><w:gridCol w:w="4680"/></w:tblGrid>'
        f'<w:tr>{cell(left_lines, "left")}{cell(right_lines, "right")}</w:tr></w:tbl>'
    )


def _code(text):
    out = []
    for line in text.rstrip().splitlines():
        out.append(
            '<w:p><w:pPr>'
            '<w:shd w:val="clear" w:color="auto" w:fill="F1F5F9"/>'
            '<w:pBdr><w:left w:val="single" w:sz="12" w:space="6" w:color="0284C7"/></w:pBdr>'
            '<w:spacing w:before="0" w:after="20" w:line="220" w:lineRule="auto"/>'
            '</w:pPr>'
            '<w:r><w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:cs="Consolas"/>'
            '<w:sz w:val="16"/><w:szCs w:val="16"/><w:color w:val="0F172A"/></w:rPr>'
            f'<w:t xml:space="preserve">{escape(line)}</w:t></w:r></w:p>'
        )
    return "\n".join(out)


def _image(r_id, doc_pr_id, name, width_emu=5600000, height_emu=2350000):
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


def _uni_header(b):
    b.append(_p_rich([("DAYANANDA SAGAR ", True, "0F172A", "34"), ("UNIVERSITY", True, "0284C7", "34")], align="center", after="40"))
    b.append(_p("Kudlu Gate, Hosur Road, Bengaluru – 560068", align="center", sz="20", color="475569", after="40"))
    b.append(_p("SCHOOL OF COMPUTER APPLICATIONS", align="center", bold=True, sz="24", color="0F172A", after="240"))


def generate_docx(sec):
    s = sec["snips"]
    b = []

    # ---- PAGE 1: TITLE PAGE ----
    _uni_header(b)
    b.append(_p("A PROJECT REPORT", align="center", bold=True, sz="26", before="240", after="80"))
    b.append(_p("ON", align="center", bold=True, sz="22", after="120"))
    b.append(_p(PROJECT_TITLE, align="center", bold=True, sz="32", color="0284C7", after="280"))
    b.append(_p("Submitted in Partial fulfilment of the requirements for the award of the Degree of", align="center", sz="22", after="80"))
    b.append(_p("MASTER OF COMPUTER APPLICATIONS", align="center", bold=True, sz="26", after="320"))
    b.append(_p("Submitted by", align="center", sz="22", after="80"))
    b.append(_p("SOWMYA R – SCA25MCA137", align="center", bold=True, sz="26", color="0F172A", after="320"))
    b.append(_p("Under the guidance of", align="center", sz="22", after="80"))
    b.append(_p("MS. PADMAGEETHA BG", align="center", bold=True, sz="24", after="360"))
    b.append(_p("DECEMBER 2026", align="center", bold=True, sz="24", after="120"))

    # ---- PAGE 2: BONAFIDE CERTIFICATE ----
    b.append(_p("DAYANANDA SAGAR UNIVERSITY", align="center", bold=True, sz="30", color="0F172A", page_break_before=True, after="40"))
    b.append(_p("Kudlu Gate, Hosur Road, Bengaluru – 560068", align="center", sz="20", color="475569", after="40"))
    b.append(_p("SCHOOL OF COMPUTER APPLICATIONS", align="center", bold=True, sz="24", after="180"))
    b.append(_p("BONAFIDE CERTIFICATE", align="center", bold=True, sz="28", color="0284C7", after="240"))
    b.append(_p(
        f'This is to certify that the project titled “{PROJECT_TITLE}” is a bonafide record of the work '
        'undertaken by SOWMYA R (SCA25MCA137) in partial fulfillment of the requirements for the award of '
        'the Master of Computer Applications degree at the School of Computer Applications, Dayananda Sagar '
        'University, Bengaluru, during the academic year 2025-2026.',
        sz="22", after="360",
    ))
    b.append(_sig_table(
        ["GUIDE", "Ms. Padmageetha BG", "Assistant Professor", "School of Computer Applications", "Dayananda Sagar University", "Bengaluru"],
        ["DEAN", "Dr. S. Senthil", "Professor and Dean", "School of Computer Applications", "Dayananda Sagar University", "Bengaluru"],
    ))
    b.append(_p("Project Viva-voce held on ______________________.", before="360", after="360", sz="22"))
    b.append(_sig_table(["Internal Examiner", "______________________"], ["External Examiner", "______________________"]))

    # ---- PAGE 3: DECLARATION ----
    b.append(_p("DAYANANDA SAGAR UNIVERSITY", align="center", bold=True, sz="30", color="0F172A", page_break_before=True, after="40"))
    b.append(_p("SCHOOL OF COMPUTER APPLICATIONS", align="center", bold=True, sz="24", after="180"))
    b.append(_p("DECLARATION", align="center", bold=True, sz="28", color="0284C7", after="220"))
    b.append(_p(
        f'I, SOWMYA R (SCA25MCA137), a student of the Master of Computer Applications program at the '
        f'School of Computer Applications, Dayananda Sagar University, hereby declare that this project, '
        f'titled “{PROJECT_TITLE}”, is the result of my independent work carried out under the supervision '
        f'of MS. PADMAGEETHA BG.',
        sz="22", after="140",
    ))
    b.append(_p(
        "I am submitting this project work in partial fulfillment of the requirements for the award of the "
        "Master of Computer Applications degree by Dayananda Sagar University, Bengaluru, for the Academic Year 2025-2026.",
        sz="22", after="140",
    ))
    b.append(_p(
        "I further affirm that this project report, in whole or in part, has not been submitted for the "
        "award of any other degree or diploma at this or any other university/institution.",
        sz="22", after="240",
    ))
    b.append(_p("Signed by me on: _______________", sz="22", after="160"))
    b.append(_p("Signature of the Candidate", bold=True, sz="22", after="260"))
    b.append(_p(
        "This is to certify that the project work submitted by SOWMYA R (SCA25MCA137) has been carried out "
        "under my guidance, and the declaration made by the candidate is true to the best of my knowledge.",
        sz="22", after="240",
    ))
    b.append(_sig_table(["Signature of the Guide", "______________________"], ["Date: _______________", ""]))

    # ---- PAGE 4: ACKNOWLEDGEMENT ----
    b.append(_p("ACKNOWLEDGEMENT", align="center", bold=True, sz="28", color="0284C7", page_break_before=True, after="200"))
    ack_paras = [
        "I express my heartfelt gratitude and salutations to my beloved and highly esteemed institute, Dayananda Sagar University, for providing me with an excellent platform to learn and grow. I am deeply thankful for the unwavering support and encouragement extended throughout my academic journey.",
        "I extend my sincere gratitude to Dr. D. Hemachandra Sagar, Chancellor, and Dr. Premachandra Sagar, Pro Chancellor, Dayananda Sagar University, for their visionary leadership and continuous support in fostering an environment of academic excellence and innovation.",
        "I am profoundly grateful to Dr. B.S. Satyanarayana, Vice Chancellor, and Dr. Puttamadappa C, Registrar, Dayananda Sagar University, for their invaluable guidance and commitment to ensuring a world-class education at the university. Their dedication has been a source of inspiration.",
        "I extend my heartfelt thanks to Dr. S. Senthil, Professor and Dean, School of Computer Applications, Dayananda Sagar University, for his valuable suggestions, expert advice, and constant support throughout my project. His insights and encouragement have been instrumental in the successful completion of this work.",
        "I am deeply indebted to my guide, Ms. Padmageetha BG, Assistant Professor, School of Computer Applications, Dayananda Sagar University, for her continuous support, necessary advice, and invaluable guidance, which played a significant role in shaping the outcome of my project. Her mentorship has been a guiding light throughout this journey.",
        "I would also like to extend my appreciation to all the teaching and non-teaching staff members of the School of Computer Applications, Dayananda Sagar University, for their support and assistance during my academic tenure. Their efforts have contributed immensely to my learning experience.",
        "Lastly, I am forever grateful to my parents and friends, whose unwavering support, motivation, and encouragement have been my strength throughout this journey. Their belief in me has been a driving force in achieving my goals.",
        "I perceive this opportunity as a significant milestone in my career development. I will strive to utilize the knowledge and skills gained in the best possible way and will continue to work towards self-improvement to achieve my career aspirations. I look forward to continued collaboration and learning in the future.",
    ]
    for ap in ack_paras:
        b.append(_p(ap, sz="21", after="100"))
    b.append(_p("SOWMYA R", align="right", bold=True, sz="22", before="180", after="40"))
    b.append(_p("SCA25MCA137", align="right", bold=True, sz="21", after="120"))

    # ---- PAGE 5: TABLE OF CONTENTS ----
    b.append(_p("TABLE OF CONTENTS", align="center", bold=True, sz="28", color="0284C7", page_break_before=True, after="180"))
    b.append(_table(["Section", "Chapter / Contents", "Page"], sec["toc"], [1700, 6460, 1200]))

    # ---- CHAPTER 1 ----
    b.append(_p("CHAPTER 1: INTRODUCTION", style="Heading1", page_break_before=True))
    b.append(_p("1.1 PROJECT OVERVIEW", style="Heading2"))
    b.append(_p(
        "Digital forensics and incident response (DFIR) rely on accurately reconstructing event timelines across "
        "disparate system artifacts while preserving evidentiary integrity. NexusTrace (NexusTrace-X v4.0-cyber-spa) "
        "is a digital forensic intelligence and telemetry platform engineered in Python (Flask, pandas, scikit-learn, "
        "ReportLab) paired with an interactive dark-mode Single-Page Application (HTML5, Tailwind CSS, vanilla "
        "JavaScript, and Chart.js)."
    ))
    b.append(_p("1.1.1 STATEMENT OF THE PROBLEM", style="Heading2"))
    for item in [
        "Disjoint Artifact Schemas: Windows Event Logs carry user_sid and computer_name, whereas NTFS records carry filename, inode, and is_allocated. Exact-equality joins yield 0 cross-source matches on real NIST data.",
        "Flat Correlation Noise: Naive time-window pairing produces hundreds of unranked pairs (204 pairs in 914 NIST records) without causal context.",
        "Pointwise Anomaly False Alarms: Standard row-level Isolation Forest models flag frequent routine telemetry (e.g., Windows Event 7036, 190 occurrences) without explanations.",
        "Confirmation Bias: Automated alerts often overclaim attacker identity when user_sid is uncorroborated across sources.",
    ]:
        b.append(_bullet(item))
    b.append(_p("1.1.2 BRIEF DESCRIPTION OF THE PROJECT", style="Heading2"))
    b.append(_p(
        "NexusTrace ingests .csv, .json, and .pdf forensic inputs as well as built-in NIST (914 records) and "
        "Teacher Demo (32 records) cases. It normalizes timestamps to UTC, computes SHA-256 digests, enriches "
        "records via a Forensic Action Ontology, detects anti-forensic signals (Event 4616, is_allocated=0, VSS1), "
        "scores cross-source links via Hawkes decay, synthesizes Provenance Storylines with Dual Hypotheses, "
        "runs a 13-feature Tri-Model Anomaly Ensemble + Markov/LSA/MLP Copilot, and exports ReportLab PDFs."
    ))
    b.append(_p("1.1.3 OBJECTIVES OF THE PROJECT", style="Heading2"))
    for obj in [
        "Ingest .csv, .json, and .pdf forensic artifacts with SHA-256 hashing and multi-file append support.",
        "Bridge disjoint Windows and NTFS schemas via a unified Forensic Action Ontology and Hawkes correlation.",
        "Reconstruct multi-hop causal chains and timestamp-matched Incident Storylines with benign alternatives.",
        "Detect contextual anomalies using IF + LOF + Robust MAD with feature attributions and counterfactual hints.",
        "Deliver a responsive dark-mode cyber SPA with Chart.js graphs, threshold slider triage, and PDF/JSON exports.",
    ]:
        b.append(_bullet(obj))
    b.append(_p("1.1.4 SCOPE OF THE PROJECT", style="Heading2"))
    b.append(_p(
        "The system covers host-based timeline correlation, incident storyline reconstruction, contextual anomaly "
        "detection, and PDF/JSON reporting for Windows Event Logs, NTFS metadata, JSON exports, and text-extractable "
        "PDFs. Live memory dumping and OCR on image-only PDFs are outside current scope."
    ))
    b.append(_p("1.2 SOFTWARE AND HARDWARE REQUIREMENTS", style="Heading2"))
    b.append(_p("1.2.1 Software Specifications", bold=True, after="60"))
    b.append(_table(["Component", "Specification"], sec["sw_table"], [2600, 6760]))
    b.append(_p("1.2.2 Hardware Specifications", bold=True, after="60"))
    b.append(_table(["Hardware Component", "Requirement"], sec["hw_table"], [2600, 6760]))
    b.append(_p("1.3 FUNCTIONAL AND NON-FUNCTIONAL REQUIREMENTS", style="Heading2"))
    for req in [
        "FR-1 Multi-Format Ingestion & Merging: Accept .csv, .json, and .pdf files up to 100 MB with SHA-256 hashing and append_case_id merging.",
        "FR-2 Ontology & Anti-Forensic Scan: Map events to unified roles and flag Event 4616 clock changes, is_allocated=0 entries, and VSS1 pairings.",
        "FR-3 Hawkes Correlation & Multi-Hop Chains: Score Windows-NTFS bridges and extract 2-to-8-hop causal chains.",
        "FR-4 Provenance Storylines: Synthesize ranked storylines with per-step delta_seconds and Dual Hypotheses.",
        "FR-5 Contextual Anomaly Triage: Score records via IF + LOF + Robust MAD, interactive threshold slider (0.15-0.90), and Isolate/Acknowledge actions.",
        "FR-6 AI Copilot & Reporting: Answer case-grounded queries (/api/ai-copilot) and export PDF/JSON reports.",
        "NFR-1 Forensic Soundness: Preserve identity_verified: false unless independently corroborated.",
        "NFR-2 Strict JSON Integrity: Eliminate NaN/Inf via _sanitize_json() (allow_nan=False).",
        "NFR-3 Responsiveness & Reproducibility: Zero-reload SPA navigation and deterministic random_state=42.",
    ]:
        b.append(_bullet(req))
    b.append(_p("1.4 DOMAIN PROFILE", style="Heading2"))
    b.append(_p(
        "NexusTrace operates within Digital Forensics and Incident Response (DFIR), aligned with ISO/IEC 27037 and "
        "NISTIR 8354 principles for evidence integrity, auditability, and transparent statistical reporting."
    ))
    b.append(_p("1.5 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("Chapter 1 defined the motivation, problem statement, objectives, scope, and requirements of NexusTrace."))

    # ---- CHAPTER 2 ----
    b.append(_p("CHAPTER 2: LITERATURE SURVEY", style="Heading1", page_break_before=True))
    b.append(_p("2.1 INTRODUCTION", style="Heading2"))
    b.append(_p("Modern cyber incidents span multiple host subsystems, demanding cross-artifact timeline synthesis rather than isolated log inspection."))
    b.append(_p("2.2 DIGITAL FORENSICS & TELEMETRY BACKGROUND", style="Heading2"))
    b.append(_p("Correlating Windows Security/System Event IDs (4624, 4625, 4648, 4672, 4720, 4722, 4728, 4616, 7036) with NTFS $MFT, $UsnJrnl, and VSS1 snapshots reveals execution and anti-forensic activity."))
    b.append(_p("2.3 EXISTING FORENSIC TOOLS", style="Heading2"))
    b.append(_p("Commercial platforms (EnCase, FTK) and open-source tools (Autopsy, Timesketch, standalone Isolation Forest scripts) either carry high licensing/infrastructure costs or lack cross-schema semantic bridging and explainable triage."))
    b.append(_p("2.4 LITERATURE REVIEW", style="Heading2"))
    b.append(_p("Foundational DFIR works [1]-[4] emphasize chain-of-custody and timeline integrity, Hawkes point processes [7] inspire temporal excitation decay scoring, and unsupervised outlier ensembles [5], [6] reduce false positives on imbalanced logs."))
    b.append(_p("2.5 LIMITATIONS OF EXISTING SYSTEMS", style="Heading2"))
    for lim in [
        "Zero exact-entity matches across disjoint Windows and NTFS schemas.",
        "High false-alarm rate on mundane routine telemetry (Event 7036/1130).",
        "Opaque ML anomaly scores lacking feature attributions or benign alternatives.",
    ]:
        b.append(_bullet(lim))
    b.append(_p("2.6 PROPOSED SYSTEM", style="Heading2"))
    b.append(_p("NexusTrace integrates a Forensic Action Ontology, Hawkes semantic bridging, multi-hop sequence reconstruction, PageRank Provenance Storylines, a 13-feature Tri-Model XAI Ensemble, and an AI Copilot in one web application."))
    b.append(_p("2.7 ADVANTAGES OF THE PROPOSED SYSTEM", style="Heading2"))
    b.append(_p("Delivers 25.5x pair compression into storylines, 199 semantic cross-source bridges, 0.0% mundane 7036/1130 alert noise, and counterfactual XAI transparency."))
    b.append(_p("2.8 COMPARISON BETWEEN EXISTING SYSTEM AND PROPOSED SYSTEM", style="Heading2"))
    b.append(_table(["Dimension", "Existing Tools / Baseline", "Proposed NexusTrace-X"], sec["comparison_table"], [2400, 3480, 3480]))
    b.append(_p("2.9 TECHNOLOGIES USED", style="Heading2"))
    b.append(_table(["Technology", "Role in NexusTrace"], sec["tech_table"], [2600, 6760]))
    b.append(_p("2.10 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("Chapter 2 reviewed DFIR tools, academic literature, and the technological foundation of NexusTrace."))

    # ---- CHAPTER 3 ----
    b.append(_p("CHAPTER 3: SYSTEM ANALYSIS AND METHODOLOGY", style="Heading1", page_break_before=True))
    b.append(_p("3.1 INTRODUCTION", style="Heading2"))
    b.append(_p("System analysis defines the transition from the baseline single-page prototype to a resilient multi-format, zero-reload forensic command platform."))
    b.append(_p("3.2 EXISTING SYSTEM & 3.3 LIMITATIONS", style="Heading2"))
    b.append(_p("The earlier baseline generated 204 unranked pairs with 0 entity links, lacked multi-hop sequence support, surfaced mundane 7036 events as top anomalies, and suffered from NaN JSON parse errors and non-resetting repeat uploads."))
    b.append(_p("3.4 PROPOSED SYSTEM & 3.5 SYSTEM ARCHITECTURE", style="Heading2"))
    for layer in [
        "Presentation Layer: templates/dashboard.html + static/js/dashboard.js (Tailwind dark-mode UI, Chart.js graphs, 5 SPA views, slide-over drawers, threshold slider).",
        "Application Layer: app.py + 13 Python modules handling ingestion, ontology, correlation, reconstruction, provenance graph, XAI, AI Copilot, and ReportLab PDF generation.",
        "Data Layer: Curated demo CSVs, sanitized case JSON files under reports/cases/, evaluation outputs, and SQLite disk-sorting (modules/evidence_integrator.py).",
    ]:
        b.append(_bullet(layer))
    b.append(_p("3.6 MODULE DESCRIPTION", style="Heading2"))
    b.append(_p("Evidence passes through process_evidence -> correlate_events -> reconstruct_incidents & reconstruct_multi_hop_chains -> detect_anomalies -> build_forensic_provenance_graph -> compute_sequence_transition_surprises & compute_semantic_clusters."))
    b.append(_p("3.7 FEASIBILITY STUDY", style="Heading2"))
    b.append(_p("Technically feasible via open-source Python/JS libraries; economically free of licensing fees; operationally intuitive with 1-click NIST and Teacher Demo modes; legally aligned with non-destructive SHA-256 verification."))
    b.append(_p("3.8 DEVELOPMENT METHODOLOGY", style="Heading2"))
    b.append(_p("Developed iteratively using empirical baseline profiling, modular implementation, controlled 5-seed ablation benchmarking, and automated regression testing."))
    b.append(_p("3.9 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("Chapter 3 covered system analysis, layered architecture, feasibility, and development methodology."))

    # ---- CHAPTER 4 ----
    b.append(_p("CHAPTER 4: SYSTEM DESIGN AND DEVELOPMENT", style="Heading1", page_break_before=True))
    b.append(_p("4.1 INTRODUCTION & 4.2 SYSTEM ARCHITECTURE", style="Heading2"))
    b.append(_p("app.py exposes REST endpoints (/api/analyze, /api/analyze-sample, /api/analyze-teacher-demo, /api/ai-copilot, /export/report/<id>, /export/json/<id>) and serves dashboard.html hydrated with window.__INITIAL_CASE__."))
    b.append(_p("4.3 SYSTEM MODULES", style="Heading2"))
    b.append(_table(["Module / File", "Responsibility"], sec["modules_table"], [3300, 6060]))
    b.append(_p("4.4 DATABASE / DATA DESIGN", style="Heading2"))
    b.append(_p("Active case state is saved as strict RFC-8259 JSON in reports/cases/<case_id>.json. For multi-million-row offline timelines, modules/evidence_integrator.py creates a temporary SQLite3 records table indexed by _sort_key and _sequence."))
    b.append(_p("4.5 INPUT DESIGN & 4.6 OUTPUT DESIGN", style="Heading2"))
    b.append(_p("Inputs accept .csv, .json, and .pdf files up to 100 MB with flexible column-alias mapping and optional append_case_id merging. Outputs include 5 interactive SPA views, Chart.js visualizations, ReportLab A4 PDFs, and JSON provenance bundles."))
    b.append(_p("4.7 USER INTERFACE DESIGN", style="Heading2"))
    b.append(_p("Designed with an obsidian (#070b14) dark-mode palette, translucent glass cards (#0f172a), cyan/violet/emerald/rose accents, monospace IDs, a persistent left sidebar, and slide-over inspection drawers to eliminate visual clutter."))
    b.append(_p("4.8 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("Chapter 4 detailed module decomposition, data persistence, input/output contracts, and UI design."))

    # ---- CHAPTER 5 ----
    b.append(_p("CHAPTER 5: SYSTEM IMPLEMENTATION", style="Heading1", page_break_before=True))
    b.append(_p("5.1 INTRODUCTION & 5.2 SOFTWARE IMPLEMENTATION ENVIRONMENT", style="Heading2"))
    b.append(_table(["Layer / Tool", "Implementation Details"], sec["env_table"], [2600, 6760]))

    b.append(_p("5.3 IMPLEMENTATION OF MAIN CONTROLLER (app.py)", style="Heading2"))
    b.append(_p("app.py orchestrates pipeline execution, handles append/merge deduplication, and sanitizes outputs:"))
    b.append(_code(s["app"]))

    b.append(_p("5.4 IMPLEMENTATION OF EVIDENCE INGESTION & PDF EXTRACTION (modules/evidence_engine.py)", style="Heading2"))
    b.append(_p("Extracts FlateDecode PDF streams and text literals without external PDF dependencies:"))
    b.append(_code(s["ingest"]))

    b.append(_p("5.5 IMPLEMENTATION OF HAWKES CORRELATION (modules/correlation_engine.py)", style="Heading2"))
    b.append(_code(s["corr"]))

    b.append(_p("5.6 IMPLEMENTATION OF PROVENANCE GRAPH (modules/provenance_graph.py)", style="Heading2"))
    b.append(_code(s["pg"]))

    b.append(_p("5.7 IMPLEMENTATION OF ANOMALY ENSEMBLE & AI COPILOT", style="Heading2"))
    b.append(_code(s["anom"]))
    b.append(_code(s["ai"]))

    b.append(_p("5.8 IMPLEMENTATION OF REPORT GENERATOR & FRONTEND SPA", style="Heading2"))
    b.append(_code(s["pdf"]))
    b.append(_code(s["js"]))

    b.append(_p("5.9 INTEGRATION, 5.10 ADVANTAGES & 5.11 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("All modules integrate seamlessly through _run_full_pipeline() and _sanitize_json(), guaranteeing strict JSON safety, clean repeat uploads, and responsive SPA rendering."))

    # ---- CHAPTER 6 ----
    b.append(_p("CHAPTER 6: SYSTEM TESTING", style="Heading1", page_break_before=True))
    b.append(_p("6.1 INTRODUCTION & 6.2 OBJECTIVES OF TESTING", style="Heading2"))
    b.append(_p("Testing verified correctness across individual normalizers, correlation logic, ML anomaly detection, multi-format uploads, repeat-upload state resets, and ReportLab PDF exports."))
    b.append(_p("6.3 TYPES OF TESTING PERFORMED", style="Heading2"))
    for t in [
        "6.3.1 Unit Testing: test_incident_reconstruction.py (2), test_correlation_engine.py (5), test_windows_event_normalizer.py (8), test_ntfs_normalizer.py (6).",
        "6.3.2 Integration Testing: test_nexustrace_x.py (5 test groups covering ontology, Hawkes correlation, XAI, storylines, strict JSON, CSV upload, repeat PDF upload + append, AI Copilot, PDF/JSON exports).",
        "6.3.3 System Testing: End-to-end verification of Flask endpoints, Chart.js rendering, and threshold filtering.",
        "6.3.4 User Acceptance Testing: Verified via 32-record Teacher Demo and 914-record NIST Demo walkthroughs.",
    ]:
        b.append(_bullet(t))
    b.append(_p("6.4 TEST CASES", style="Heading2"))
    b.append(_table(["ID", "Test Description", "Expected Result", "Actual Result", "Status"], sec["test_cases"], [760, 2600, 2600, 2500, 900]))
    b.append(_p("6.5 OUTPUT VERIFICATION, 6.6 PERFORMANCE & 6.7 ERROR HANDLING", style="Heading2"))
    b.append(_p(
        "GET / verified HTTP 200 with 914 records and zero NaN literals; PDF downloads returned valid %PDF binaries. "
        "NIST sample (N=914) completed in 3.091s. Error handling validates HTTP status codes and schema errors cleanly."
    ))
    b.append(_p("6.8 TEST RESULTS & 6.9 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("All 5 test suites passed (26/26 total assertions) after final code edits."))

    # ---- CHAPTER 7 ----
    b.append(_p("CHAPTER 7: RESULTS AND DISCUSSION", style="Heading1", page_break_before=True))
    b.append(_p("7.1 INTRODUCTION & 7.2 EXPERIMENTAL SETUP", style="Heading2"))
    b.append(_p("Evaluated via experiments/evaluate_nexustrace.py on NexusTrace_NIST_demo_sample.csv (N=914) and a 5-seed synthetic ground-truth DFIR benchmark (N=559 events/trial)."))
    b.append(_p("7.3–7.5 QUANTITATIVE & BENCHMARK RESULTS", style="Heading2"))
    b.append(_table(["Metric (NIST N=914)", "Baseline (v1)", "Proposed NexusTrace-X (v2)"], sec["nist_results"], [4200, 2200, 2960]))
    b.append(_table(["Method (5-Seed)", "Precision", "Recall", "F1-Score", "ROC-AUC", "PR-AUC"], sec["synth_results"], [2400, 1392, 1392, 1392, 1392, 1392]))

    fig1 = ROOT / "reports" / "evaluation" / "fig1_anomaly_roc_pr.png"
    fig2 = ROOT / "reports" / "evaluation" / "fig2_nist_comparison.png"
    rels_media = []
    media_files = []
    if fig1.is_file():
        rels_media.append('<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/fig1.png"/>')
        media_files.append(("word/media/fig1.png", fig1.read_bytes()))
        b.append(_image("rId4", 101, "Fig1_ROC_PR", 5600000, 2300000))
    if fig2.is_file():
        rels_media.append('<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/fig2.png"/>')
        media_files.append(("word/media/fig2.png", fig2.read_bytes()))
        b.append(_image("rId5", 102, "Fig2_NIST_Comparison", 5400000, 2700000))

    b.append(_p("7.6–7.12 DISCUSSION, ADVANTAGES & LIMITATIONS", style="Heading2"))
    b.append(_p(
        "NexusTrace-X achieves 25.5x storyline compression, eliminates mundane 7036/1130 alert noise (6.52% -> 0.0%), "
        "and raises DFIR anomaly PR-AUC from 0.374 to 0.937. Current limitations include the 5,000-row interactive "
        "cap (500 rows in browser preview), text-stream-only PDF extraction (no OCR), and CDN styling dependencies."
    ))

    # ---- CHAPTER 8 ----
    b.append(_p("CHAPTER 8: CONCLUSION AND FUTURE ENHANCEMENTS", style="Heading1", page_break_before=True))
    b.append(_p("8.1 INTRODUCTION & 8.2 CONCLUSION", style="Heading2"))
    b.append(_p(
        "NexusTrace successfully delivers a cohesive, explainable, and forensically sound platform for cross-source "
        "Windows and NTFS incident reconstruction, contextual anomaly detection, and interactive visualization."
    ))
    b.append(_p("8.3 PROJECT ACHIEVEMENTS", style="Heading2"))
    for ach in [
        "Multi-format ingestion (.csv, .json, .pdf) with SHA-256 hashing and repeat-upload append support.",
        "Cross-source Forensic Action Ontology and anti-forensic indicator detection (4616, is_allocated=0, VSS1).",
        "Hawkes temporal-semantic correlation, 8-hop causal chains, and Dual-Hypothesis Provenance Storylines.",
        "13-feature Tri-Model XAI Ensemble (0.937 PR-AUC, 0.923 F1), Markov/LSA/MLP Copilot, and PDF export.",
    ]:
        b.append(_bullet(ach))
    b.append(_p("8.4 LIMITATIONS & 8.5 FUTURE ENHANCEMENTS", style="Heading2"))
    for fut in [
        "Add Tesseract OCR for scanned image-only PDFs and native binary EVTX/$MFT parsers.",
        "Vendor Tailwind CSS and Chart.js locally under static/ for air-gapped forensic labs.",
        "Add asynchronous job workers for >5,000-row interactive provenance graphs.",
    ]:
        b.append(_bullet(fut))
    b.append(_p("8.6 FINAL REMARKS & 8.7 CHAPTER SUMMARY", style="Heading2"))
    b.append(_p("NexusTrace establishes an effective, reproducible foundation for digital forensic education and research."))

    # ---- REFERENCES ----
    b.append(_p("REFERENCES", style="Heading1", page_break_before=True))
    for ref in sec["references"]:
        b.append(_p(ref, sz="20", after="90"))

    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f'<w:body>{"".join(b)}'
        '<w:sectPr><w:pgSz w:w="12240" w:h="15840"/>'
        '<w:pgMar w:top="1080" w:right="1080" w:bottom="1080" w:left="1080"/></w:sectPr>'
        '</w:body></w:document>'
    )

    styles_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        '<w:docDefaults><w:rPrDefault><w:rPr>'
        '<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:cs="Times New Roman"/>'
        '<w:sz w:val="22"/><w:szCs w:val="22"/><w:color w:val="1E293B"/>'
        '</w:rPr></w:rPrDefault></w:docDefaults>'
        '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/>'
        '<w:pPr><w:pBdr><w:bottom w:val="single" w:sz="8" w:space="4" w:color="0284C7"/></w:pBdr>'
        '<w:spacing w:before="200" w:after="140"/></w:pPr>'
        '<w:rPr><w:b/><w:sz w:val="30"/><w:color w:val="0F172A"/></w:rPr></w:style>'
        '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/>'
        '<w:pPr><w:spacing w:before="140" w:after="80"/></w:pPr>'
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

    out_docx = DOCS_DIR / "NexusTrace_Project_Report_Sowmya_R.docx"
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
    data = build_report_data()
    sec = _build_sections(data["snippets"])

    md_path = DOCS_DIR / "NexusTrace_Project_Report_Sowmya_R.md"
    md_path.write_text(generate_markdown(sec), encoding="utf-8")
    docx_path = generate_docx(sec)

    print(f"Markdown: {md_path} ({md_path.stat().st_size} bytes)")
    print(f"Word Doc: {docx_path} ({docx_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
