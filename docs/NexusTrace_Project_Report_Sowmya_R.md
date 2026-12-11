# DAYANANDA SAGAR UNIVERSITY
**Kudlu Gate, Hosur Road, Bengaluru – 560068**  
**SCHOOL OF COMPUTER APPLICATIONS**

---

## A PROJECT REPORT ON
# NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM

*Submitted in Partial fulfilment of the requirements for the award of the Degree of*  
**MASTER OF COMPUTER APPLICATIONS**

**Submitted by:**  
**SOWMYA R – SCA25MCA137**

**Under the guidance of:**  
**MS. PADMAGEETHA BG**

**DECEMBER 2026**

---

## BONAFIDE CERTIFICATE

This is to certify that the project titled **“NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM”** is a bonafide record of the work undertaken by **SOWMYA R (SCA25MCA137)** in partial fulfillment of the requirements for the award of the Master of Computer Applications degree at the School of Computer Applications, Dayananda Sagar University, Bengaluru, during the academic year 2025-2026.

| GUIDE | DEAN |
| --- | --- |
| **Ms. Padmageetha BG**<br>Assistant Professor<br>School of Computer Applications<br>Dayananda Sagar University, Bengaluru | **Dr. S. Senthil**<br>Professor and Dean<br>School of Computer Applications<br>Dayananda Sagar University, Bengaluru |

Project Viva-voce held on ______________________.

**Internal Examiner** ______________________ &nbsp;&nbsp;&nbsp;&nbsp; **External Examiner** ______________________

---

## DECLARATION

I, **SOWMYA R (SCA25MCA137)**, a student of the Master of Computer Applications program at the School of Computer Applications, Dayananda Sagar University, hereby declare that this project, titled **“NEXUSTRACE: DIGITAL FORENSIC INTELLIGENCE & TELEMETRY PLATFORM”**, is the result of my independent work carried out under the supervision of **MS. PADMAGEETHA BG**.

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
| FRONT MATTER | Title Page, Bonafide Certificate, Declaration, Acknowledgement | i–iv |
| CHAPTER 1 | INTRODUCTION (Overview, Problem, Description, Objectives, Scope, Requirements, Domain Profile) | 1 |
| CHAPTER 2 | LITERATURE SURVEY (Forensics Background, Existing Tools, Review, Limitations, Proposed System, Comparison, Tech) | 7 |
| CHAPTER 3 | SYSTEM ANALYSIS AND METHODOLOGY (Existing vs. Proposed, Architecture, Modules, Feasibility, SDLC) | 13 |
| CHAPTER 4 | SYSTEM DESIGN AND DEVELOPMENT (Architecture, NexusTrace Modules, Data/Input/Output/UI Design) | 18 |
| CHAPTER 5 | SYSTEM IMPLEMENTATION (Environment, Core Backend & Frontend Implementation with Code Snippets, Integration) | 24 |
| CHAPTER 6 | SYSTEM TESTING (Objectives, Unit/Integration/System/UAT, Test Cases, Performance, Error Handling, Results) | 33 |
| CHAPTER 7 | RESULTS AND DISCUSSION (Experimental Setup, NIST & Synthetic Benchmarks, Dashboard & PDF Results, Limitations) | 39 |
| CHAPTER 8 | CONCLUSION AND FUTURE ENHANCEMENTS (Conclusion, Achievements, Limitations, Future Scope, Remarks) | 45 |
| REFERENCES | IEEE Numbered References [1]–[15] | 48 |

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
| Operating System | Windows 10 / Windows 11 (64-bit); cross-platform Python compatible |
| Backend Language | Python 3 (.venv virtual environment) |
| Web Framework | Flask (threaded server, REST/JSON & HTML template rendering) |
| Data & ML Libraries | pandas, NumPy, scikit-learn (IsolationForest, LOF, TF-IDF, SVD, KMeans, MLPClassifier), joblib |
| Visualization & PDF | Chart.js 4.4.3 (frontend), Matplotlib (evaluation benchmarks), ReportLab (PDF reports) |
| Frontend Technologies | HTML5, Tailwind CSS, Vanilla JavaScript (zero-reload SPA) |
| Persistence & Disk Sort | JSON case artifacts (reports/cases/<case_id>.json) and SQLite3 (modules/evidence_integrator.py) |
| Development Tools | Visual Studio Code, Git / GitHub, Browser DevTools |

### 1.2.2 HARDWARE SPECIFICATIONS
| Component | Requirement |
| --- | --- |
| Processor | Intel Core i5 / AMD Ryzen 5 or higher |
| Clock Speed | 2.4 GHz or higher |
| RAM | 8 GB minimum (16 GB recommended for multi-million-row offline integration) |
| Storage | SSD with minimum 1 GB free space (additional space for optional raw NIST datasets) |
| Display | 1280 x 720 resolution or higher (1920 x 1080 recommended for dashboard views) |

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
| Software Cost | High commercial license (EnCase / FTK) | Free / Open-Source Python & Web Stack |
| Cross-Schema Bridging | Relies on exact matching keys (0 matches across disjoint logs) | Forensic Action Ontology + Hawkes Semantic Bridging |
| Alert Granularity | Hundreds of unranked raw events or flat pairs | Synthesized Incident Storylines (25.5x pair compression) |
| Anomaly Detection | Pointwise / rule-only without rationale | 13-feature Contextual Tri-Model Ensemble + XAI drivers |
| Bias Guarding | Single accusatory alert labels | Dual-Hypothesis Reasoning + identity_verified: false guard |
| Multi-Format Ingestion | Separate utilities for logs vs. documents | Unified .csv, .json, and .pdf ingestion + SHA-256 |
| User Interface | Desktop-heavy or command-line tools | Sleek dark-mode Cyber SPA + interactive threshold triage |

## 2.9 TECHNOLOGIES USED
| Technology | Role in NexusTrace |
| --- | --- |
| Python 3 | Core backend engine for ingestion, ontology mapping, ML/AI pipelines, and PDF export |
| Flask | Lightweight threaded HTTP server exposing SPA pages, JSON APIs, and binary PDF/JSON streams |
| pandas & NumPy | Vectorized timestamp parsing, rolling-window entropy/burst computation, and CSV normalization |
| scikit-learn | IsolationForest, LocalOutlierFactor, RobustScaler, TfidfVectorizer, TruncatedSVD, KMeans, MLPClassifier |
| ReportLab | Programmatic generation of multi-section forensic investigation PDF reports |
| Matplotlib | 300-DPI ROC/PR and baseline-comparison evaluation plots (experiments/evaluate_nexustrace.py) |
| HTML5 / Tailwind CSS | Dark-mode (#070b14) glassmorphic cybersecurity dashboard layout with responsive drawers |
| Vanilla JS / Chart.js | Zero-reload view switching, live threshold slider, triage actions, and animated charts |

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
- **Operational Feasibility:** Single-command launch (`.venv\Scripts\python.exe app.py`), built-in 32-event Teacher Demo and 914-event NIST Demo buttons, and intuitive drawers.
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
| `app.py` | Main Flask controller, SPA/REST endpoints, _sanitize_json(), pipeline orchestration, PDF/JSON exports |
| `modules/evidence_engine.py` | CSV/JSON/PDF ingestion, column alias mapping, mixed UTC timestamps, SHA-256 hashing |
| `modules/forensic_ontology.py` | Windows & NTFS Forensic Action Taxonomy, CROSS_ROLE_AFFINITY, anti-forensic detector |
| `modules/correlation_engine.py` | Cross-source temporal window search with Hawkes exponential-decay bridge scoring |
| `modules/incident_reconstruction.py` | Configured 2-event rules + multi-hop causal chain reconstruction (reconstruct_multi_hop_chains) |
| `modules/provenance_graph.py` | Directed weighted Provenance Graph, PageRank centrality, Storyline & Dual-Hypothesis builder |
| `modules/anomaly_detection.py` | 13-feature Tri-Model Ensemble (IF + LOF + Robust MAD), XAI feature drivers & counterfactuals |
| `modules/ai_forensic_copilot.py` | Markov role transition surprisal, TF-IDF+SVD+KMeans clustering, 32x16 MLP scorer, Q&A Copilot |
| `modules/report_generator.py` | ReportLab PDF forensic investigation report generator with storyline and XAI tables |
| `modules/windows_event_normalizer.py` | Standalone normalizer for raw Windows Event Log CSV exports |
| `modules/ntfs_normalizer.py` | Chunked NTFS MFT CSV normalizer flagging epoch=1 placeholder timestamps |
| `modules/dataset_correlation.py` | Streaming chunked Windows-NTFS temporal correlation for 1.9M-row offline timelines |
| `modules/evidence_integrator.py` | SQLite disk-backed chronological merger for large Windows and NTFS CSVs |
| `templates/dashboard.html & static/js/dashboard.js` | Dark-mode SPA UI (5 views), Chart.js charts, slide-over drawer, threshold slider & triage |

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
All backend modules and frontend controllers are implemented in Python and ES6 JavaScript inside `C:\Users\Sowmya\Desktop\NexusTrace`.

## 5.2 SOFTWARE IMPLEMENTATION ENVIRONMENT
| Layer / Tool | Implementation Details |
| --- | --- |
| Python Runtime | Python 3 (.venv) with Flask, pandas, numpy, scikit-learn, matplotlib, joblib, reportlab |
| Frontend Runtime | HTML5, Tailwind CSS (CDN), Chart.js 4.4.3 (CDN), Vanilla ES6 JavaScript |
| API Protocol | HTTP/1.1 JSON REST + multipart/form-data file upload (max 100 MB) |
| Test Datasets | NexusTrace_NIST_demo_sample.csv (914 rows) & NexusTrace_Teacher_Demo_Case.csv (32 rows) |

## 5.3 IMPLEMENTATION OF MAIN FLASK CONTROLLER (`app.py`)
`app.py` configures absolute paths (`BASE_DIR`, `UPLOAD_FOLDER`, `CASES_FOLDER`), enforces strict JSON sanitization (`_sanitize_json`), orchestrates `_run_full_pipeline()`, and cleans temporary upload files in a `finally:` block.

```python
def _run_full_pipeline(file_path, dataset_name, append_case_data=None):
    """Execute the full NexusTrace-X analytical, AI & provenance pipeline on CSV/JSON/PDF."""
    full_df = process_evidence(str(file_path))

    if full_df.empty:
        return None

    # Merge with previous case records when appending subsequent uploads
    if append_case_data and append_case_data.get("records_preview"):
        prev_raw = pd.DataFrame(append_case_data["records_preview"])
        keep_cols = [
            c for c in [
                "timestamp", "source", "event_type", "description", "evidence_id",
                "filename", "user_sid", "execution_process_id", "original_event_id",
            ]
            if c in prev_raw.columns
        ]
        prev_df = prev_raw[keep_cols].copy()
        if not prev_df.empty and "timestamp" in prev_df.columns:
            prev_df["timestamp"] = pd.to_datetime(
                prev_df["timestamp"], format="mixed", errors="coerce", utc=True
            )
            prev_df = prev_df.dropna(subset=["timestamp"])
            # Prevent evidence_id collisions across appended datasets
            existing_ids = set(prev_df["evidence_id"].astype(str))
            new_ids = full_df["evidence_id"].astype(str)
            dup_mask = new_ids.isin(existing_ids)
            if dup_mask.any():
                full_df.loc[dup_mask, "evidence_id"] = [
                    f"{eid}-{uuid.uuid4().hex[:6]}"
                    for eid in new_ids[dup_mask]
                ]
            full_df = pd.concat([prev_df, full_df], ignore_index=True, sort=False)
            full_df["timestamp"] = pd.to_datetime(
                full_df["timestamp"], format="mixed", errors="coerce", utc=True
            )
            full_df = full_df.dropna(subset=["timestamp"]).copy()
            for txt_col in ("source", "event_type", "description", "evidence_id"):
                if txt_col in full_df.columns:
                    full_df[txt_col] = full_df[txt_col].fillna("").astype(str)
            prev_name = append_case_data.get("dataset_name", "Previous")
            if dataset_name not in prev_name:
                dataset_name = f"{prev_name} + {dataset_name}"

    total_records_count = len(full_df)
    file_hash = str(full_df["source_file_hash"].dropna().iloc[-1]) if "source_file_hash" in full_df.columns and full_df["source_file_hash"].notna().any() else "merged"

    # Cap deep pairwise/graph analysis at 5,000 chronological records for snappy interactive UI
    if len(full_df) > 5000:
        evidence_df = full_df.sort_values("timestamp", kind="stable").head(5000).reset_index(drop=True)
    else:
        evidence_df = full_df

    correlations = correlate_events(evidence_df)

    pairwise_incidents = reconstruct_incidents(evidence_df)
    multi_hop_incidents = reconstruct_multi_hop_chains(evidence_df)
    incidents = multi_hop_incidents + pairwise_incidents
```

## 5.4 IMPLEMENTATION OF EVIDENCE INGESTION & PDF PARSING (`modules/evidence_engine.py`)
`process_evidence()` computes SHA-256 digests (`calculate_file_hash`), dispatches `.pdf`, `.json`, or `.csv` inputs, applies `COLUMN_ALIASES`, and normalizes mixed timestamps to UTC. Below is the core PDF stream extraction routine:

```python
def _extract_records_from_pdf(file_path):
    """Convert extracted PDF text lines into structured forensic event records."""
    lines = _extract_pdf_lines(file_path)
    base_ts = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(seconds=len(lines) * 2)
    records = []

    for idx, line in enumerate(lines):
        ts_match = _TS_REGEX.search(line)
        ts_str = ts_match.group(1) if ts_match else (base_ts + timedelta(seconds=idx * 2)).isoformat()

        lower = line.lower()
        win_match = _WIN_ID_REGEX.search(line)
        if "ntfs" in lower or "vss" in lower or ".exe" in lower or "$mft" in lower:
            source = "NTFS File System"
            event_type = "NTFS File-System Record"
        elif win_match:
            eid = win_match.group(1)
            source = "Windows Event Log"
            id_names = {
                "4616": "Windows Event 4616",
                "4624": "Successful Login",
                "4625": "Failed Login",
                "4634": "Logoff",
                "4648": "Explicit Credential Logon",
                "4672": "Special Privilege Assignment",
                "4720": "User Account Created",
                "4722": "Windows Event 4722",
                "4724": "Windows Event 4724",
                "4728": "Group Membership Changed",
                "4732": "Windows Event 4732",
                "7036": "Windows Event 7036",
            }
            event_type = id_names.get(eid, f"Windows Event {eid}")
        elif "windows" in lower or "logon" in lower or "login" in lower or "security" in lower:
            source = "Windows Event Log"
            event_type = "Security Event Record"
        else:
            source = "PDF Forensic Document"
            event_type = "PDF Extracted Record"

        row = {
            "timestamp": ts_str,
            "source": source,
            "event_type": event_type,
            "description": line[:500],
            "evidence_id": f"PDF-{idx + 1:05d}",
        }
        if win_match:
            row["original_event_id"] = win_match.group(1)
        if source == "NTFS File System":
            row["filename"] = line[:120]
        records.append(row)

    return pd.DataFrame(records)
```

## 5.5 IMPLEMENTATION OF ONTOLOGY & HAWKES CORRELATION (`modules/forensic_ontology.py`, `modules/correlation_engine.py`)
`forensic_ontology.py` maps Windows IDs and NTFS attributes (`is_allocated`, `file_executable`, `VSS1:`) into unified roles. `correlate_events()` uses `searchsorted` windowing and Hawkes temporal decay:

```python
            tau = max(1.5, float(time_window_minutes) / 2.5)

            for idx_a, (_, event_a) in enumerate(group_a.iterrows()):
                role_a = roles_a[idx_a]
                lower = event_a["timestamp"] - window
                upper = event_a["timestamp"] + window

                start = timestamps_b.searchsorted(lower, side="left")
                end = timestamps_b.searchsorted(upper, side="right")

                candidates = group_b.iloc[start:end]

                if candidates.empty:
                    continue

                # Rank candidates in-window by Hawkes Semantic Bridge score, then proximity.
                scored_rows = []
                for pos_offset, (_, event_b) in enumerate(candidates.iterrows()):
                    role_b = roles_b[start + pos_offset]
                    diff_min = abs((event_b["timestamp"] - event_a["timestamp"]).total_seconds()) / 60.0
                    affinity = get_cross_role_affinity(
                        role_a["forensic_role"],
                        role_b["forensic_role"],
                    )
                    hawkes_decay = math.exp(-diff_min / tau)
                    salience_mean = 0.5 * (role_a["role_salience"] + role_b["role_salience"])
                    pre_score = (0.55 * affinity + 0.45 * salience_mean) * hawkes_decay
                    scored_rows.append((pre_score, diff_min, event_b, role_b, affinity, hawkes_decay, salience_mean))

                scored_rows.sort(key=lambda item: (-item[0], item[1]))

                for pre_score, difference, event_b, role_b, affinity, hawkes_decay, salience_mean in scored_rows[:max_matches_per_event]:

                    matched_entities = {}

                    for column in ENTITY_COLUMNS:
                        if column not in events.columns:
                            continue

                        value_a = event_a.get(column)
                        value_b = event_b.get(column)

                        if pd.isna(value_a) or pd.isna(value_b):
                            continue

                        value_a = str(value_a).strip()
                        value_b = str(value_b).strip()

                        if value_a and value_a == value_b:
                            matched_entities[column] = value_a

                    event_records = []

                    for event in [event_a, event_b]:
                        event_records.append({
                            "evidence_id": str(event["evidence_id"]),
                            "source": str(event["source"]),
                            "event_type": str(event["event_type"]),
                            "timestamp": event["timestamp"].isoformat()
                        })

                    entity_boost = 0.25 if matched_entities else 0.0
                    semantic_bridge_score = round(
                        min(1.0, pre_score + entity_boost),
                        4,
                    )

                    if matched_entities:
                        bridge_type = "Entity-Supported Context"
                    elif "VSS_SHADOW_COPY" in role_a["artifact_flags"] or "VSS_SHADOW_COPY" in role_b["artifact_flags"]:
                        bridge_type = "Shadow-Volume Anchor"
                    elif semantic_bridge_score >= 0.40:
                        bridge_type = "Semantic-Causal Bridge"
                    else:
                        bridge_type = "Temporal Proximity"
```

## 5.6 IMPLEMENTATION OF PROVENANCE GRAPH & STORYLINES (`modules/provenance_graph.py`, `modules/incident_reconstruction.py`)
`reconstruct_multi_hop_chains()` detects multi-stage chains (`4720->4722->4724->4728->4732->4738`, `4625/4648->4624->4672`, `4616`), while `build_forensic_provenance_graph()` constructs typed edges (`CAUSAL_SEQUENCE`, `SEMANTIC_CROSS_BRIDGE`, `SHADOW_DIVERGENCE`, `ENTITY_COHERENCE`):

```python
    def add_edge(src, dst, edge_type, weight, label):
        if src == dst or src not in nodes_by_id or dst not in nodes_by_id:
            return
        key = (src, dst, edge_type)
        if key in seen_edges:
            return
        seen_edges.add(key)
        edges.append({
            "source": src,
            "target": dst,
            "edge_type": edge_type,
            "weight": round(float(weight), 4),
            "label": label,
        })

    # 1. Edges from Incident Reconstruction (including multi-hop chains)
    for inc in incidents:
        eids = [e for e in (inc.get("evidence_ids") or []) if e in nodes_by_id]
        for k in range(len(eids) - 1):
            add_edge(
                eids[k],
                eids[k + 1],
                "CAUSAL_SEQUENCE",
                0.92,
                inc.get("incident_type", "Incident Sequence"),
            )

```

## 5.7 IMPLEMENTATION OF CONTEXTUAL ANOMALY ENSEMBLE & AI COPILOT (`modules/anomaly_detection.py`, `modules/ai_forensic_copilot.py`)
`detect_anomalies()` fuses Isolation Forest, LOF, and Robust MAD across 13 contextual features and computes top feature drivers and counterfactual hints. `ai_forensic_copilot.py` computes Laplace-smoothed Markov transition surprisal:

```python
    # 6. Train Tri-Model Unsupervised Ensemble
    # --------------------------------------------------

    # 6a. Isolation Forest
    if_model = IsolationForest(
        n_estimators=200,
        contamination=float(contamination),
        random_state=42,
    )
    if_model.fit(X_scaled)
    if_decision = if_model.decision_function(X_scaled)
    if_raw = -if_decision
    if_norm = _minmax(if_raw)

    # 6b. Local Outlier Factor (density-based contextual detector)
    n_neighbors = min(20, max(5, n - 1))
    lof_model = LocalOutlierFactor(
        n_neighbors=n_neighbors,
        contamination=float(contamination),
    )
    lof_model.fit_predict(X_scaled)
    lof_raw = -lof_model.negative_outlier_factor_
    lof_norm = _minmax(lof_raw)

    # 6c. Robust MAD Deviation on high-signal contextual & forensic features
    # Emphasize rarity, burst, entropy, cross-source coupling, and ontology salience
    feature_weights = np.array([
        0.5, 0.5, 0.4, 0.4,   # cyclical time
        0.9, 1.0, 1.35, 0.6,  # source/event rarity + self-info + desc len
        1.25, 0.9, 1.15,      # burst, inter-arrival, window entropy
        1.15, 1.60,           # cross-source proximity + forensic role salience
    ], dtype=float)

    medians = np.median(X_values, axis=0)
    mad = np.median(np.abs(X_values - medians), axis=0)
    stds = np.std(X_values, axis=0)
    scale = np.where(mad > 1e-6, 1.4826 * mad, np.where(stds > 1e-6, stds, 1.0))

    # Signed and unsigned directional deviation
    z_matrix = (X_values - medians) / scale
    # For rarity/salience/burst/entropy/cross-source, positive or extreme deviations matter
    weighted_dev = np.abs(z_matrix) * feature_weights
    mad_raw = np.sqrt(np.mean(np.square(np.clip(weighted_dev, 0.0, 12.0)), axis=1))
    mad_norm = _minmax(mad_raw)

    # 6d. Calibrated Ensemble Rank-Fusion Score (0.0 - 1.0)
    # Also reward domain salience directly when combined with contextual unusualness
    role_signal = result["forensic_role_risk"].to_numpy()
    ensemble_score = (
        0.40 * if_norm
        + 0.25 * lof_norm
        + 0.25 * mad_norm
        + 0.10 * role_signal
    )

    # Suppress mundane high-frequency routine telemetry unless strongly anomalous in context
    routine_mask = (event_probs.to_numpy() > 0.15) & (role_signal < 0.30)
    ensemble_score = np.where(routine_mask, ensemble_score * 0.62, ensemble_score)

    threshold_idx = max(1, int(math.ceil(float(contamination) * n)))
    sorted_idx = np.argsort(-ensemble_score, kind="stable")
    flagged_indices = set(sorted_idx[:threshold_idx].tolist())
```

```python
def compute_sequence_transition_surprises(df, alpha=0.5, top_k=12):
    """
    Learn a Laplace-smoothed Markov transition matrix P(role_t | role_{t-1})
    over chronological events and surface the highest-surprisal transitions.
    """
    if df is None or len(df) < 3:
        return {"transitions": [], "mean_surprisal": 0.0, "unique_transitions": 0}

    work = df if "forensic_role" in df.columns else enrich_dataframe_with_ontology(df)
    work = work.copy()
    work["_ts"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    work = work.dropna(subset=["_ts"]).sort_values("_ts", kind="stable").reset_index(drop=True)
    if len(work) < 3:
        return {"transitions": [], "mean_surprisal": 0.0, "unique_transitions": 0}

    roles = work["forensic_role"].astype(str).tolist()
    vocab = sorted(set(roles))
    V = max(1, len(vocab))

    trans_counts = defaultdict(Counter)
    from_counts = Counter()
    for i in range(len(roles) - 1):
        r_prev, r_next = roles[i], roles[i + 1]
        trans_counts[r_prev][r_next] += 1
        from_counts[r_prev] += 1

    records = []
    surprisals = []
    for i in range(len(roles) - 1):
        r_prev, r_next = roles[i], roles[i + 1]
        prob = (trans_counts[r_prev][r_next] + alpha) / (from_counts[r_prev] + alpha * V)
        surprisal = -math.log2(max(1e-9, prob))
        surprisals.append(surprisal)

        row_prev = work.iloc[i]
        row_next = work.iloc[i + 1]
        salience_boost = 0.5 * (
            float(row_prev.get("role_salience", 0.35))
            + float(row_next.get("role_salience", 0.35))
        )
        cross_source = _clean(row_prev.get("source")) != _clean(row_next.get("source"))
        dt_sec = max(0.0, (row_next["_ts"] - row_prev["_ts"]).total_seconds())
        # Priority combines Markov surprisal with forensic salience and cross-source shift
        priority = surprisal * (0.65 + 0.55 * salience_boost + (0.25 if cross_source else 0.0))

        records.append({
            "from_evidence_id": _clean(row_prev.get("evidence_id")),
            "to_evidence_id": _clean(row_next.get("evidence_id")),
            "from_role": r_prev,
            "to_role": r_next,
            "from_event": _clean(row_prev.get("event_type")),
            "to_event": _clean(row_next.get("event_type")),
            "from_source": _clean(row_prev.get("source")),
            "to_source": _clean(row_next.get("source")),
            "cross_source": cross_source,
            "delta_seconds": round(dt_sec, 2),
            "transition_prob": round(prob, 4),
            "surprisal_bits": round(surprisal, 3),
            "priority_score": round(priority, 3),
            "timestamp": row_next["_ts"].isoformat(),
        })
```

## 5.8 IMPLEMENTATION OF REPORT GENERATOR & FRONTEND SPA (`modules/report_generator.py`, `static/js/dashboard.js`)
`generate_investigation_report()` builds multi-section ReportLab PDFs with Storyline Dual-Hypothesis tables, while `dashboard.js` manages zero-reload navigation, Chart.js rendering, threshold filtering, and clean repeat uploads:

```python
def generate_investigation_report(
    output_path,
    records,
    correlations,
    incidents,
    anomalies,
    dataset_name="Uploaded Dataset",
    file_hash="Not supplied",
    model_info=None,
    storylines=None,
    anti_forensic_indicators=None,
    total_records=None
):
    """
    Generate a professional NexusTrace investigation PDF.

    Parameters:
        output_path: Destination PDF file path.
        records: Processed evidence records.
        correlations: Correlation candidate results.
        incidents: Reconstructed incident patterns.
        anomalies: Records flagged by anomaly detection.
        dataset_name: Uploaded dataset filename.
        file_hash: SHA-256 hash of the uploaded file.
        model_info: Optional anomaly model metadata.
        storylines: Optional provenance graph storylines.
        anti_forensic_indicators: Optional anti-forensic indicator list.

    Returns:
        Generated PDF file path.
    """

    records = _as_list(records)
    correlations = _as_list(correlations)
    incidents = _as_list(incidents)
    anomalies = _as_list(anomalies)
    storylines = _as_list(storylines)
    anti_forensic_indicators = _as_list(anti_forensic_indicators)
    record_count = int(total_records) if total_records is not None else len(records)

    model_info = model_info or {}

    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    generated_at = datetime.now(timezone.utc).strftime(
```

```javascript
    async function executeScan(url, formData) {
        closeIngest();
        document.getElementById("global-alert-banner")?.classList.add("hidden");
        const bar = document.getElementById("scan-progress-bar");
        const fill = document.getElementById("scan-progress-fill");
        const stage = document.getElementById("scan-stage-label");
        const pct = document.getElementById("scan-pct-label");

        fill.style.width = "5%";
        bar.classList.remove("hidden");
        const stages = [
            [18, "Normalizing timestamps & verifying SHA-256..."],
            [46, "Scoring Hawkes cross-source bridges..."],
            [74, "Running Contextual Tri-Model Ensemble & Markov AI..."],
            [90, "Synthesizing Provenance Graph storylines..."]
        ];
        let step = 0;
        const timer = setInterval(() => {
            if (step < stages.length) {
                fill.style.width = stages[step][0] + "%";
                stage.textContent = stages[step][1];
                pct.textContent = stages[step][0] + "%";
                step++;
            }
        }, 320);

        try {
            const opts = { method: "POST", cache: "no-store" };
            if (formData) opts.body = formData;
            const res = await fetch(url, opts);
            const rawText = await res.text();
            let data = null;
            try {
                data = JSON.parse(rawText);
            } catch (_parseErr) {
                data = { error: `Invalid server response (HTTP ${res.status}). Restart app.py if files were updated.` };
            }
            clearInterval(timer);

            const invalidPayload = !res.ok || !data || data.error || typeof data.total_records !== "number";
            if (invalidPayload) {
                bar.classList.add("hidden");
                const errMsg = (data && data.error) ? data.error : `Scan failed (HTTP ${res.status}).`;
                pushActivity(errMsg, "rose");
                showAlert(errMsg, true);
                return;
            }

            fill.style.width = "100%";
            stage.textContent = "Analysis complete.";
            pct.textContent = "100%";
            hydrateCase(data);
            showAlert(`Processed ${data.total_records} records from ${data.dataset_name || "uploaded file"}.`, false);
            setTimeout(() => bar.classList.add("hidden"), 700);
        } catch (err) {
            clearInterval(timer);
            bar.classList.add("hidden");
            const msg = `Connection failed: ${err?.message || "Check that app.py is running on port 5000."}`;
            pushActivity(msg, "rose");
            showAlert(msg, true);
        }
    }

    document.getElementById("modal-run-teacher")?.addEventListener("click", () => executeScan("/api/analyze-teacher-demo"));
    document.getElementById("qa-run-teacher")?.addEventListener("click", () => executeScan("/api/analyze-teacher-demo"));
    document.getElementById("modal-run-nist")?.addEventListener("click", () => executeScan("/api/analyze-sample"));
    document.getElementById("qa-run-nist")?.addEventListener("click", () => executeScan("/api/analyze-sample"));

    document.getElementById("csv-upload-form")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        const fileInput = document.getElementById("csv-file-input");
        const errBox = document.getElementById("ingest-error");
        const appendToggle = document.getElementById("upload-append-toggle");
        if (!fileInput?.files?.length) {
            errBox.textContent = "Please choose a CSV, JSON, or PDF file first.";
            errBox.classList.remove("hidden");
            return;
        }
        errBox.classList.add("hidden");
        const chosenFile = fileInput.files[0];
        const fd = new FormData();
        fd.append("evidence_file", chosenFile);
        if (appendToggle?.checked && currentCase?.case_id) {
            fd.append("append_case_id", currentCase.case_id);
        }
        // Reset file input immediately so selecting the same file again always fires change/submit
        fileInput.value = "";
        await executeScan("/api/analyze", fd);
    });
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
| TC01 | Initial Dashboard Load (GET /) | Bootstrap 914-row NIST case cleanly; 0 undefined/NaN fields | HTTP 200; 914 records hydrated; no literal NaN | Pass |
| TC02 | Teacher Demo Scan (POST /api/analyze-teacher-demo) | Process 32 records, 1+ storyline, 3 anti-forensic indicators | 32 records; NT-STORY-001 (1.00); 3 indicators | Pass |
| TC03 | Multipart CSV Upload (POST /api/analyze) | Process uploaded NIST CSV & update all KPI cards/charts | HTTP 200; 914 records; RFC-8259 JSON valid | Pass |
| TC04 | First PDF Upload (POST /api/analyze) | Extract text/events from PDF without returning 0 records | HTTP 200; >5 records parsed cleanly | Pass |
| TC05 | Repeat PDF Upload + Append (append_case_id) | Reset input, append records without ID collision or NaN error | HTTP 200; total_records doubled cleanly | Pass |
| TC06 | Cross-Source Correlation Unit Tests | Match Windows-NTFS in window; exclude unusable timestamps | 5/5 tests passed (test_correlation_engine.py) | Pass |
| TC07 | Incident Reconstruction Unit Tests | Detect 4625->4624 inside window; reject outside window | 2/2 tests passed (test_incident_reconstruction.py) | Pass |
| TC08 | Windows & NTFS Normalizer Unit Tests | Normalize schemas, flag epoch=1 placeholders, validate cols | 14/14 tests passed across both normalizers | Pass |
| TC09 | AI Copilot & PDF/JSON Export Routes | Return grounded Q&A, %PDF binary (view/download), valid JSON | HTTP 200; %PDF header & JSON verified | Pass |
| TC10 | Anomaly Threshold Slider & Triage UI | Filter flagged alerts dynamically; Isolate/Acknowledge log | Real-time table & feed update verified | Pass |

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
| Investigative Units (Pairs vs. Storylines) | 204 flat pairs | 8 storylines (25.5x compression) |
| Entity-Linked / Semantic Cross-Source Bridges | 0 | 199 |
| Reconstructed Patterns / Multi-Hop Chains | 7 (max 2 hops) | 35 (28 multi-hop, max 8 hops) |
| Anti-Forensic / Shadow-Copy Indicators | 0 | 11 |
| Mundane Telemetry (7036/1130) in Anomaly Alerts | 6.52% | 0.0% |
| Pipeline Runtime (seconds) | 2.215s | 3.091s |

### 5-Seed Ground-Truth DFIR Anomaly Benchmark (Mean +/- Std)
| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline IF (v1) | 0.305 ± 0.146 | 0.305 ± 0.146 | 0.305 ± 0.146 | 0.927 ± 0.008 | 0.374 ± 0.097 |
| Ablation: Contextual IF | 0.653 ± 0.156 | 0.653 ± 0.156 | 0.653 ± 0.156 | 0.965 ± 0.008 | 0.744 ± 0.137 |
| NexusTrace-X Ensemble | 0.900 ± 0.000 | 0.947 ± 0.000 | 0.923 ± 0.000 | 0.985 ± 0.006 | 0.937 ± 0.021 |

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

[1] J. R. Lyle, B. Guttman, J. Butler, K. Sauerwein, C. Reed, and C. Lloyd, Digital Investigation Techniques: A NIST Scientific Foundation Review, NISTIR 8354, Gaithersburg, MD, USA, Nov. 2022.

[2] International Organization for Standardization, ISO/IEC 27037:2012 – Information Technology – Security Techniques – Guidelines for Identification, Collection, Acquisition and Preservation of Digital Evidence, Geneva, Switzerland, 2012.

[3] B. Carrier, File System Forensic Analysis, Boston, MA, USA: Addison-Wesley Professional, 2005.

[4] E. Casey, Digital Evidence and Computer Crime: Forensic Science, Computers and the Internet, 3rd ed., Burlington, MA, USA: Academic Press, 2011.

[5] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation Forest," in Proc. IEEE International Conference on Data Mining (ICDM), Pisa, Italy, pp. 413–422, 2008.

[6] M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, "LOF: Identifying Density-Based Local Outliers," in Proc. ACM SIGMOD, Dallas, TX, USA, pp. 93–104, 2000.

[7] A. G. Hawkes, "Spectra of Some Self-Exciting and Mutually Exciting Point Processes," Biometrika, vol. 58, no. 1, pp. 83–90, Apr. 1971.

[8] National Institute of Standards and Technology, Computer Forensic Reference Data Sets (CFReDS) – Data Leakage Case, Gaithersburg, MD, USA.

[9] MITRE Corporation, MITRE ATT&CK Enterprise Matrix: Windows Security & Persistence Techniques, McLean, VA, USA.

[10] F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," Journal of Machine Learning Research, vol. 12, pp. 2825–2830, 2011.

[11] W. McKinney, "Data Structures for Statistical Computing in Python," in Proc. 9th Python in Science Conference (SciPy), pp. 56–61, 2010.

[12] F. Casino et al., "A Systematic Literature Review of Digital Forensics Investigation Frameworks," IEEE Access, vol. 9, pp. 121310–121342, 2021.

[13] S. Garfinkel, "Digital Forensics Research: The Next Ten Years," Digital Investigation, vol. 7, pp. S64–S73, 2010.

[14] M. Grinberg, Flask Web Development: Developing Web Applications with Python, 2nd ed., O'Reilly Media, 2018.

[15] B. Nelson, A. Phillips, and C. Steuart, Guide to Computer Forensics and Investigations, 6th ed., Cengage Learning, 2018.

