# NexusTrace: AI-Driven Cross-Source Digital Forensic Correlation & Incident Reconstruction Platform

## Project Metadata

| Attribute | Details |
| --- | --- |
| **Project Name** | NexusTrace (NexusTrace-X Research Edition) |
| **Version / Health Tag** | 4.0-cyber-spa (CXAI-3.0 Anomaly Engine) |
| **Backend Stack** | Python 3, Flask (threaded), pandas, NumPy, scikit-learn, ReportLab, Matplotlib |
| **Frontend Stack** | HTML5, Tailwind CSS, Vanilla JavaScript, Chart.js 4.4.3 |
| **Repository** | https://github.com/sowmyar8-byte/incident-reconstruction-and-correlation- |
| **Status** | Active Research Prototype — Verified via 5 Automated Test Suites |

**Overview Summary:** NexusTrace is a digital forensic intelligence web application and research prototype designed to ingest heterogeneous forensic event logs (Windows Event Logs, NTFS file-system records, JSON exports, and PDF forensic documents), map disjoint artifact schemas into a unified forensic ontology, discover cross-source temporal-semantic bridges, reconstruct timestamp-matched multi-hop incident storylines with dual-hypothesis reasoning, and detect contextual anomalies using an explainable unsupervised ML ensemble.

---

## 1. Introduction

### 1.1 Background
Modern digital forensic investigations require examiners to correlate evidence across isolated system artifacts, notably Windows Security/System Event Logs (EVTX exports) and NTFS file-system metadata ($MFT, $UsnJrnl, Volume Shadow Copies). In real forensic datasets such as the NIST Data Leakage Case, Windows records carry attributes like user_sid, computer_name, and execution_process_id, whereas NTFS records carry filename, inode, file_executable, and is_allocated—creating a cross-schema gap with zero shared exact-equality join keys.

### 1.2 Problem Statement
Baseline correlation tools rely either on rigid exact-entity joins (yielding zero matches across disjoint schemas) or naive +/- time-window pairing (flooding analysts with hundreds of unranked pairs). Similarly, standard pointwise anomaly detectors (e.g., Isolation Forest on basic row counts) frequently flag high-volume routine telemetry such as Windows Event 7036 without contextual rationale or multi-event narrative.

### 1.3 Motivation & Objectives
NexusTrace bridges these gaps while adhering to strict forensic soundness: statistical leads and ML scores never claim proof of human identity (identity_verified remains False unless explicitly corroborated). Key objectives are: (1) unified multi-source ingestion (CSV, JSON, PDF) with SHA-256 verification; (2) cross-schema ontology & Hawkes temporal-semantic bridging; (3) timestamp-matched multi-hop storyline synthesis with benign counter-hypotheses; (4) explainable contextual anomaly detection with interactive threshold triage; and (5) responsive dark-mode visualization and PDF/JSON reporting.

---

## 2. System Architecture & Workflow

NexusTrace follows a modular client-server architecture. A Flask backend (app.py) exposes both HTML rendering (GET /) and JSON REST endpoints (/api/analyze, /api/analyze-sample, /api/analyze-teacher-demo, /api/ai-copilot, /export/report/<case_id>, /export/json/<case_id>). Uploaded evidence passes sequentially through ingestion, ontology enrichment, correlation, incident reconstruction, anomaly detection, provenance graph synthesis, and AI Copilot indexing before being sanitized to strict RFC-8259 JSON and persisted under reports/cases/<case_id>.json.

### 2.1 End-to-End Data Flow

- 1. Input / Ingestion: User uploads .csv, .json, or .pdf via the top-bar modal (or triggers built-in 914-event NIST / 32-event Teacher Demo scans). evidence_engine.py computes SHA-256, extracts records, maps column aliases, and normalizes UTC timestamps.
- 2. Ontology & Anti-Forensic Scan: forensic_ontology.py assigns each record a unified forensic_role, MITRE ATT&CK tactic hint, and salience score, while scanning for Event 4616 clock changes, unallocated NTFS entries (is_allocated=0), and live-vs-VSS1 shadow-copy pairs.
- 3. Correlation & Multi-Hop Reconstruction: correlation_engine.py ranks cross-source pairs using a Hawkes exponential temporal decay kernel modulated by cross-role affinity. incident_reconstruction.py extracts both 2-event pairs and 3-to-8-hop causal chains.
- 4. Contextual Anomaly & AI Layer: anomaly_detection.py runs an Isolation Forest + LOF + Robust MAD ensemble over 13 contextual features and computes feature attributions and counterfactual hints. ai_forensic_copilot.py computes Markov transition surprises, LSA behavioral clusters, and a weakly self-trained Neural MLP score.
- 5. Provenance Graph & SPA Visualization: provenance_graph.py merges links via weighted PageRank into ranked Incident Storylines with Dual Hypotheses. templates/dashboard.html and static/js/dashboard.js render Overview KPIs, Storyline Timelines, Record Processing tables, Chart.js Analytics, and Threshold Anomaly Triage without page reloads.

### 2.2 Directory & File Overview

| Path | Responsibility |
| --- | --- |
| `app.py` | Flask server, REST/SPA API routes, JSON sanitizer, pipeline orchestration, PDF/JSON exports |
| `requirements.txt` | Core Python dependencies (Flask, pandas, numpy, scikit-learn, matplotlib, joblib) |
| `modules/evidence_engine.py` | CSV/JSON/PDF parsing, column alias normalization, SHA-256 calculation, UUID assignment |
| `modules/forensic_ontology.py` | Windows/NTFS Forensic Action Taxonomy, cross-role affinity matrix, anti-forensic detector |
| `modules/correlation_engine.py` | Cross-source temporal windowing with Hawkes exponential semantic bridge scoring |
| `modules/incident_reconstruction.py` | Pairwise incident rules (4625->4624, 4720->4728, 4648->4624) + multi-hop chain discovery |
| `modules/provenance_graph.py` | Directed weighted provenance graph, PageRank centrality, Storyline & Dual-Hypothesis synthesis |
| `modules/anomaly_detection.py` | 13-feature Tri-Model Ensemble (IF + LOF + MAD), Shannon entropy profile, XAI drivers & counterfactuals |
| `modules/ai_forensic_copilot.py` | Markov role transition surprisal, TF-IDF+SVD+KMeans clustering, 32x16 MLP risk scorer, Q&A |
| `modules/report_generator.py` | ReportLab multi-section PDF investigation report generator |
| `modules/windows_event_normalizer.py` | Standalone Windows EVTX CSV normalizer (preserves IDs and mixed timestamps) |
| `modules/ntfs_normalizer.py` | Chunked NTFS MFT CSV normalizer with placeholder epoch=1 detection |
| `modules/dataset_correlation.py` | Streaming chunked Windows-NTFS correlation for multi-million-row offline timelines |
| `modules/evidence_integrator.py` | SQLite disk-backed chronological merger for large Windows + NTFS CSVs |
| `modules/prepare_event_dataset.py` | Helper pipeline script for preparing normalized Windows event datasets |
| `templates/dashboard.html` | Dark-mode Tailwind CSS SPA shell with 5 functional sections, slide-over drawer & upload modal |
| `static/js/dashboard.js` | Vanilla JS state manager, Chart.js graphs, threshold slider, triage & repeat-upload handling |
| `data/raw/uploads/` | Curated demo datasets: NexusTrace_NIST_demo_sample.csv (914 rows), NexusTrace_Teacher_Demo_Case.csv (32 rows) |
| `experiments/evaluate_nexustrace.py` | Automated ablation benchmark comparing Baseline v1 vs. NexusTrace-X v2 + 300-DPI figures |
| `reports/evaluation/` | Generated benchmark_summary.md, benchmark_metrics.csv, fig1_anomaly_roc_pr.png, fig2_nist_comparison.png |
| `tests/` | 5 automated test suites verifying normalizers, correlation, reconstruction, PDF/CSV uploads & routes |
| `scripts/` | Offline dataset inspection and NIST demo extraction utilities |

---

## 3. Core Modules & Features

### 3.1 Overview Dashboard (view-overview)

- 4 clickable KPI summary cards: Total Records Processed, Normalized Events, Anomalies Flagged, and Active Pipeline Status (storyline count & compression ratio).
- Quick-action triggers: Teacher Demo (32 Events), NIST Scan (914 Events), and Ask AI Copilot.
- Animated Chart.js Throughput & Anomaly Pulse sparkline plus a live System Activity Feed logging ingestion, storyline counts, anti-forensic hits, and analyst triage actions.

### 3.2 Timestamp-Matched Incident Storyline (view-storyline)

- Storyline selector pills (NT-STORY-001, etc.) displaying span in minutes, storyline score, and Dual-Hypothesis cards (Investigative Hypothesis vs. Benign Alternative).
- Chronological step-by-step timeline ordered by UTC timestamp with exact T+0.0s / +delta_seconds badges, source tags (WINDOWS / NTFS), anomaly flags, and match reasons.
- Timestamp-Matched Cross-Source Bridges table summarizing Windows-to-NTFS pairs, causal direction, bridge type, and Hawkes score.

### 3.3 Record Processing & Multi-Source Ingestion (view-records)

- Real-time text search across evidence_id, source, event_type, forensic_role, filename, and description.
- Severity filter pills (All, Normal, Suspicious, Critical) and a Hide Routine 7036 toggle switch.
- Clickable table rows opening a Slide-Over Inspection Drawer showing full metadata, MITRE tactic, XAI feature attribution bars, and counterfactual hints without cluttering the table.

### 3.4 Analytics & Graphs (view-analytics)

- Interactive Chart.js Multi-Series Event & Entropy Timeline with 1H, 24H, and 7D window toggles (Event Volume, Entropy Index x10, Anomaly Risk x40).
- Chart.js Source Distribution doughnut chart (Windows Event Log vs. NTFS File System vs. PDF Document).
- Chart.js Volume by Forensic Category bar chart highlighting top ontology roles.

### 3.5 Anomaly Detection & Triage (view-anomalies)

- Interactive Confidence Threshold Slider (0.15 to 0.90) dynamically filtering flagged records and updating active alert counters in real time.
- Visual confidence score meters per flagged record and one-click Isolate / Acknowledge action buttons that update row status and push live events to the System Activity Feed.

### 3.6 Supporting AI, Provenance & Reporting Modules

- AI Forensic Copilot Drawer (/api/ai-copilot): Answers case-grounded questions on storylines, Event 4616/VSS indicators, Markov transition surprises, LSA clusters, and XAI scores.
- PDF & JSON Exports: Generates multi-section ReportLab PDFs (/export/report/<case_id> and inline /view) and downloadable provenance JSON bundles (/export/json/<case_id>).

---

## 4. Implementation Details

### 4.1 Multi-Format Evidence Parsing & Merging
evidence_engine.py supports .csv (via pandas), .json (list or dict record arrays), and .pdf (pure-Python FlateDecode stream decompression via zlib plus Tj/TJ text literal extraction and regex timestamp/Event-ID detection). Column aliases map datetime/TimeCreated/date to timestamp, source_name/channel/provider to source, event_id/EventID/action to event_type, and message/filename/file_path to description. Mixed timestamp strings are parsed with pd.to_datetime(..., format='mixed', errors='coerce', utc=True). When 'Append & merge records into active case' is checked, app.py merges prior case records with new uploads and suffixes colliding evidence_ids.

### 4.2 Hawkes Correlation & Storyline Graph Construction
correlate_events() groups records by source, locates candidate matches within +/- time_window_minutes using binary search (searchsorted), and ranks matches via (0.55 * role_affinity + 0.45 * salience_mean) * exp(-dt / tau) + entity_boost. build_forensic_provenance_graph() connects CAUSAL_SEQUENCE, SEMANTIC_CROSS_BRIDGE, SHADOW_DIVERGENCE (live NTFS vs. VSS1), and ENTITY_COHERENCE edges, computes weighted PageRank, extracts connected episodes via BFS, and computes per-step delta_seconds.

### 4.3 Contextual Tri-Model Anomaly & XAI Attribution
detect_anomalies() requires at least 20 records and extracts 13 features: cyclical hour/weekday (4), log source/event counts (2), event self-information -log2(P) (1), log description length (1), +/-30s burst density (1), inter-arrival gap (1), +/-10-event Shannon entropy (1), nearest cross-source proximity exp(-dt/60) (1), and ontology role_salience (1). Scores combine Isolation Forest (0.40), Local Outlier Factor (0.25), Robust MAD deviation (0.25), and role salience (0.10), with routine high-frequency low-salience telemetry attenuated by 0.62x.

### 4.4 Strict JSON Sanitization & Frontend State Sync
Pandas DataFrames frequently contain float('nan') or pd.NA in sparse columns (e.g., user_sid on NTFS rows). app.py runs _sanitize_json() recursively before jsonify() and serializes case caches with allow_nan=False. On the frontend, dashboard.js validates res.ok && typeof data.total_records === 'number' before calling hydrateCase(), updates all 4 views and Chart.js instances from a single currentCase object, and resets fileInput.value = '' on submit.

---

## 5. Testing, Bug Fixes & Limitations

### 5.1.1 Empirical Evaluation on Real NIST Sample (N=914)

| Metric | Baseline (v1) | NexusTrace-X (v2) |
| --- | ---: | ---: |
| Investigative Units (Pairs vs. Storylines) | 204 flat pairs | 8 storylines (25.5x compression) |
| Entity-Linked / Semantic Cross-Source Bridges | 0 | 199 |
| Reconstructed Patterns / Multi-Hop Chains | 7 (max 2 hops) | 35 (28 multi-hop, max 8 hops) |
| Anti-Forensic / Shadow-Copy Indicators | 0 | 11 |
| Mundane Telemetry (7036/1130) in Alerts | 6.52% | 0.0% |
| Pipeline Runtime (seconds) | 2.215s | 3.091s |

### 5.1.2 Ground-Truth DFIR Anomaly Benchmark (5-Seed Mean +/- Std)

| Method | Precision | Recall | F1-Score | ROC-AUC | PR-AUC |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline IF (v1) | 0.305 +/- 0.146 | 0.305 +/- 0.146 | 0.305 +/- 0.146 | 0.927 +/- 0.008 | 0.374 +/- 0.097 |
| Ablation: Contextual IF | 0.653 +/- 0.156 | 0.653 +/- 0.156 | 0.653 +/- 0.156 | 0.965 +/- 0.008 | 0.744 +/- 0.137 |
| NexusTrace-X Ensemble | 0.900 +/- 0.000 | 0.947 +/- 0.000 | 0.923 +/- 0.000 | 0.985 +/- 0.006 | 0.937 +/- 0.021 |

### 5.1 Automated Verification & Benchmark Evaluation
Five test suites verify system behavior: test_incident_reconstruction.py (2 tests), test_correlation_engine.py (5 tests), test_windows_event_normalizer.py (8 tests), test_ntfs_normalizer.py (6 tests), and test_nexustrace_x.py (5 integration tests covering ontology, Hawkes correlation, multi-hop chains, XAI ensemble, provenance storylines, strict RFC-8259 JSON, CSV upload, repeat PDF upload + append, Teacher Demo, AI Copilot, and PDF/JSON exports). Empirical evaluation results from experiments/evaluate_nexustrace.py are summarized in the tables above.

### 5.2 Critical Bug Fixes Resolved
1) Fixed 'Processed undefined records from undefined' & initial 0-record display: eliminated NaN literals in Flask JSON via _sanitize_json() and guarded executeScan() against non-JSON or error payloads. 2) Fixed repeat PDF upload & file input lock: added pure-Python PDF extraction in evidence_engine.py, reset fileInput.value = '' after submission, cleared stale alerts/buffers, and fixed mixed timestamp coercion during append/merge (format='mixed'). 3) Fixed PDF report rendering: switched to absolute BASE_DIR paths, io.BytesIO streaming, Paragraph cell wrapping, and added an inline browser viewer (/export/report/<case_id>/view).

### 5.3 Current Limitations
1) Interactive SPA analysis caps deep pairwise/graph processing at the first 5,000 chronological records per upload (large multi-million-row offline timelines use modules/dataset_correlation.py and modules/evidence_integrator.py). 2) Records previewed/merged in the browser UI are bounded to 500 enriched rows in case_payload. 3) Pure-Python PDF extraction relies on embedded text streams and FlateDecode content; scanned image-only PDFs without OCR yield a metadata placeholder record rather than full OCR text. 4) The self-trained Neural MLP (32x16, max_iter=250) can emit a scikit-learn ConvergenceWarning on small datasets (e.g., 32 rows) and uses ontology salience anchors rather than supervised attack ground truth. 5) Frontend styling/charts load Tailwind CSS and Chart.js from public CDNs and require internet access in the browser.

---

## 6. Conclusion & Future Scope

### 6.1 Conclusion
NexusTrace successfully unifies heterogeneous Windows Event Log and NTFS file-system forensics into a cohesive investigative platform. By combining a cross-source Forensic Action Ontology, Hawkes temporal-semantic bridging, multi-hop Provenance Graph storylines with dual-hypothesis reasoning, and a Contextual Tri-Model XAI Ensemble, the platform compresses 204 flat NIST correlation pairs into 8 ranked storylines (25.5x compression), reduces mundane telemetry alerts from 6.52% to 0.0%, and improves ground-truth DFIR anomaly PR-AUC from 0.374 to 0.937.

### 6.2 Future Scope

- Add OCR fallback (e.g., Tesseract) for scanned image-only forensic PDFs and direct binary EVTX/$MFT parsers.
- Replace CDN-hosted Tailwind/Chart.js with locally vendored static assets for air-gapped forensic lab deployments.
- Expose streaming background job queues so >5,000-row datasets run full-scale provenance synthesis asynchronously.
- Integrate optional LLM/RAG backends for richer natural-language Copilot reasoning while retaining strict evidence citations.

---

## 7. Appendix: Active Relevant Source Code

The following active workspace source files constitute the running NexusTrace application (excluding virtual environments, caches, and large raw datasets):

### `requirements.txt` — Python Dependency Manifest

```text
﻿Flask
pandas
numpy
scikit-learn
matplotlib
joblib
```

### `app.py` — Flask Backend API & SPA Entry Point

```python
﻿import io
import json
import math
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from flask import (
    Flask,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from werkzeug.utils import secure_filename

from modules.ai_forensic_copilot import (
    answer_copilot_query,
    compute_semantic_clusters,
    compute_sequence_transition_surprises,
    generate_ai_investigation_brief,
)
from modules.anomaly_detection import detect_anomalies
from modules.correlation_engine import correlate_events
from modules.evidence_engine import process_evidence
from modules.forensic_ontology import enrich_dataframe_with_ontology
from modules.incident_reconstruction import (
    reconstruct_incidents,
    reconstruct_multi_hop_chains,
)
from modules.provenance_graph import build_forensic_provenance_graph
from modules.report_generator import generate_investigation_report


BASE_DIR = Path(__file__).resolve().parent
UPLOAD_FOLDER = BASE_DIR / "data" / "raw" / "uploads"
CASES_FOLDER = BASE_DIR / "reports" / "cases"
SAMPLE_DATASET_PATH = UPLOAD_FOLDER / "NexusTrace_NIST_demo_sample.csv"
TEACHER_DEMO_PATH = UPLOAD_FOLDER / "NexusTrace_Teacher_Demo_Case.csv"
ALLOWED_EXTENSIONS = {"csv", "json", "pdf"}

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "templates"),
    static_folder=str(BASE_DIR / "static"),
)
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024

UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
CASES_FOLDER.mkdir(parents=True, exist_ok=True)


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def _list_recent_cases(limit=5):
    cases = []
    if not CASES_FOLDER.is_dir():
        return cases
    json_files = sorted(
        CASES_FOLDER.glob("*.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    for path in json_files[:limit]:
        if not re.fullmatch(r"[a-f0-9]{16}", path.stem):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            cases.append({
                "case_id": data.get("case_id", path.stem),
                "dataset_name": data.get("dataset_name", "Dataset"),
                "total_records": data.get("total_records", 0),
                "storyline_count": len(data.get("storylines", [])),
                "anomaly_count": len(data.get("anomalies", [])),
                "created_at": data.get("created_at", ""),
            })
        except Exception:
            continue
    return cases


def _load_case(case_id):
    if not re.fullmatch(r"[a-f0-9]{16}", case_id or ""):
        return None
    case_path = CASES_FOLDER / f"{case_id}.json"
    if not case_path.is_file():
        return None
    return json.loads(case_path.read_text(encoding="utf-8"))


def _classify_severity(score, label, salience):
    if score >= 0.72 or (label == "Anomaly" and salience >= 0.85):
        return "Critical"
    if label == "Anomaly" or score >= 0.48 or salience >= 0.75:
        return "Suspicious"
    return "Normal"


def _sanitize_json(obj):
    """Recursively convert NaN/Inf/pd.NA/numpy/Timestamp values into strict RFC-8259 JSON types."""
    if obj is None or obj is pd.NA or obj is pd.NaT:
        return None
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, (int, np.integer)):
        return int(obj)
    if isinstance(obj, (float, np.floating)):
        val = float(obj)
        return val if math.isfinite(val) else None
    if isinstance(obj, (pd.Timestamp, datetime)):
        return obj.isoformat()
    if isinstance(obj, dict):
        return {str(k): _sanitize_json(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [_sanitize_json(v) for v in obj]
    try:
        if pd.isna(obj):
            return None
    except (TypeError, ValueError):
        pass
    return obj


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

    anomalies = []
    anomaly_df = None
    model_info = {}
    timeline_profile = []

    ml_message = (
        "At least 20 valid evidence records are required "
        "for contextual anomaly detection."
    )

    if len(evidence_df) >= 20:
        anomaly_df = detect_anomalies(evidence_df)
        model_info = anomaly_df.attrs.get("model_info", {})
        timeline_profile = model_info.get("timeline_profile", [])

        anomalies = anomaly_df[
            anomaly_df["anomaly_label"] == "Anomaly"
        ].to_dict(orient="records")

        ml_message = (
            f"{model_info.get('model_name', 'Contextual Ensemble')} completed "
            f"with counterfactual feature attributions."
        )

    provenance = build_forensic_provenance_graph(
        evidence_df=evidence_df,
        correlations=correlations,
        incidents=incidents,
        anomaly_df=anomaly_df,
    )

    markov_analysis = compute_sequence_transition_surprises(evidence_df)
    semantic_analysis = compute_semantic_clusters(evidence_df)
    ai_brief = generate_ai_investigation_brief(
        records_count=len(evidence_df),
        storylines=provenance["storylines"],
        anomalies=anomalies,
        anti_forensic_indicators=provenance["anti_forensic_indicators"],
        markov_result=markov_analysis,
        semantic_result=semantic_analysis,
    )

    # Build enriched chronological records list for interactive SPA filtering & threshold slider
    base_enriched = (
        anomaly_df.copy()
        if anomaly_df is not None
        else enrich_dataframe_with_ontology(evidence_df)
    )
    if "anomaly_score" not in base_enriched.columns:
        base_enriched["anomaly_score"] = base_enriched["role_salience"]
        base_enriched["anomaly_label"] = "Normal"
        base_enriched["top_drivers"] = [[] for _ in range(len(base_enriched))]
        base_enriched["explanation_summary"] = "Rule-based ontology profile."
        base_enriched["counterfactual_hint"] = ""

    base_enriched["_ts_sort"] = base_enriched["timestamp"]
    base_enriched = base_enriched.sort_values("_ts_sort", kind="stable").drop(columns=["_ts_sort"])

    # Compute source & category distribution counts across all records
    source_counts = {
        str(k): int(v)
        for k, v in base_enriched["source"].astype(str).value_counts().items()
    }
    role_counts = {
        str(k): int(v)
        for k, v in base_enriched["forensic_role"].astype(str).value_counts().head(8).items()
    }

    records_enriched = []
    for row in base_enriched.head(500).to_dict(orient="records"):
        score = float(row.get("anomaly_score", 0.0) or 0.0)
        salience = float(row.get("role_salience", 0.35) or 0.35)
        label = str(row.get("anomaly_label", "Normal"))
        severity = _classify_severity(score, label, salience)
        records_enriched.append({
            "evidence_id": str(row.get("evidence_id", "")),
            "timestamp": str(row.get("timestamp", "")),
            "source": str(row.get("source", "")),
            "event_type": str(row.get("event_type", "")),
            "description": str(row.get("description", "") or ""),
            "forensic_role": str(row.get("forensic_role", "GENERAL_SYSTEM_EVENT")),
            "mitre_tactic": str(row.get("mitre_tactic", "Telemetry")),
            "role_salience": round(salience, 3),
            "anomaly_score": round(score, 4),
            "anomaly_label": label,
            "severity": severity,
            "filename": str(row.get("filename", "") or ""),
            "user_sid": str(row.get("user_sid", "") or ""),
            "execution_process_id": str(row.get("execution_process_id", "") or ""),
            "top_drivers": row.get("top_drivers") or [],
            "explanation_summary": str(row.get("explanation_summary", "") or ""),
            "counterfactual_hint": str(row.get("counterfactual_hint", "") or ""),
        })

    case_id = uuid.uuid4().hex[:16]
    case_payload = {
        "case_id": case_id,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "dataset_name": dataset_name,
        "file_hash": file_hash,
        "total_records": total_records_count,
        "normalized_events": len(base_enriched),
        "source_counts": source_counts,
        "role_counts": role_counts,
        "correlations": correlations,
        "incidents": incidents,
        "anomalies": anomalies,
        "ml_available": len(evidence_df) >= 20,
        "ml_message": ml_message,
        "model_info": model_info,
        "storylines": provenance["storylines"],
        "graph_nodes": provenance["graph_nodes"],
        "graph_edges": provenance["graph_edges"],
        "anti_forensic_indicators": provenance["anti_forensic_indicators"],
        "graph_metrics": provenance["graph_metrics"],
        "timeline_profile": timeline_profile,
        "markov_analysis": markov_analysis,
        "semantic_analysis": semantic_analysis,
        "ai_brief": ai_brief,
        "records_preview": records_enriched,
    }

    case_payload = _sanitize_json(case_payload)

    case_json_path = CASES_FOLDER / f"{case_id}.json"
    case_json_path.write_text(
        json.dumps(case_payload, allow_nan=False, indent=2),
        encoding="utf-8",
    )

    return case_payload


def _get_or_bootstrap_case():
    recent = _list_recent_cases(limit=1)
    if recent:
        loaded = _load_case(recent[0]["case_id"])
        if (
            loaded
            and isinstance(loaded.get("total_records"), int)
            and loaded["total_records"] > 0
            and loaded.get("records_preview")
            and "severity" in loaded["records_preview"][0]
        ):
            try:
                json.dumps(loaded, allow_nan=False)
                return loaded
            except ValueError:
                pass
    if SAMPLE_DATASET_PATH.is_file():
        return _run_full_pipeline(SAMPLE_DATASET_PATH, "NexusTrace_NIST_demo_sample.csv")
    return None


@app.route("/")
def home():
    case_data = _get_or_bootstrap_case()
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/api/case/<case_id>")
def api_get_case(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found."}), 404
    return jsonify(case_data)


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    uploaded_file = request.files.get("evidence_file")
    if not uploaded_file or uploaded_file.filename == "":
        return jsonify({"error": "Please select a CSV, JSON, or PDF evidence file."}), 400
    if not allowed_file(uploaded_file.filename):
        ext = uploaded_file.filename.rsplit(".", 1)[-1].lower() if "." in uploaded_file.filename else "unknown"
        return jsonify({"error": f"Unsupported file type '.{ext}'. Please upload a .csv, .json, or .pdf file."}), 400

    safe_name = secure_filename(uploaded_file.filename)
    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    file_path = UPLOAD_FOLDER / unique_name

    append_case_id = (request.form.get("append_case_id") or "").strip()
    append_case_data = _load_case(append_case_id) if append_case_id else None

    try:
        uploaded_file.save(str(file_path))
        case_payload = _run_full_pipeline(file_path, safe_name, append_case_data=append_case_data)
        if case_payload is None:
            return jsonify({"error": "No valid records could be extracted from that file."}), 400
        return jsonify(case_payload)
    except Exception as error:
        return jsonify({"error": f"Analysis failed: {error}"}), 400
    finally:
        # Remove temporary upload file to prevent duplicate clutter
        if file_path.is_file() and file_path not in (SAMPLE_DATASET_PATH, TEACHER_DEMO_PATH):
            try:
                file_path.unlink()
            except OSError:
                pass


@app.route("/api/analyze-sample", methods=["POST"])
def api_analyze_sample():
    if not SAMPLE_DATASET_PATH.is_file():
        return jsonify({"error": "Built-in NIST demo sample not found."}), 404
    try:
        case_payload = _run_full_pipeline(
            SAMPLE_DATASET_PATH,
            "NexusTrace_NIST_demo_sample.csv",
        )
        return jsonify(case_payload)
    except Exception as error:
        return jsonify({"error": f"Sample analysis failed: {error}"}), 500


@app.route("/api/analyze-teacher-demo", methods=["POST"])
def api_analyze_teacher_demo():
    if not TEACHER_DEMO_PATH.is_file():
        return jsonify({"error": "Teacher demo dataset not found."}), 404
    try:
        case_payload = _run_full_pipeline(
            TEACHER_DEMO_PATH,
            "NexusTrace_Teacher_Demo_Case.csv",
        )
        return jsonify(case_payload)
    except Exception as error:
        return jsonify({"error": f"Teacher demo analysis failed: {error}"}), 500


@app.route("/analyze", methods=["POST"])
def analyze():
    uploaded_file = request.files.get("evidence_file")
    if not uploaded_file or uploaded_file.filename == "":
        return redirect(url_for("home"))
    if not allowed_file(uploaded_file.filename):
        return redirect(url_for("home"))
    safe_name = secure_filename(uploaded_file.filename)
    unique_name = f"{uuid.uuid4().hex}_{safe_name}"
    file_path = UPLOAD_FOLDER / unique_name
    uploaded_file.save(str(file_path))
    case_payload = _run_full_pipeline(file_path, safe_name)
    if case_payload is None:
        return redirect(url_for("home"))
    return redirect(url_for("case_overview", case_id=case_payload["case_id"]), code=303)


@app.route("/analyze-sample", methods=["POST"])
def analyze_sample():
    if not SAMPLE_DATASET_PATH.is_file():
        return redirect(url_for("home"))
    case_payload = _run_full_pipeline(
        SAMPLE_DATASET_PATH,
        "NexusTrace_NIST_demo_sample.csv",
    )
    return redirect(url_for("case_overview", case_id=case_payload["case_id"]), code=303)


@app.route("/case/<case_id>")
def case_overview(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="overview",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/graph")
def case_graph(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="analytics",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/ai-xai")
def case_ai_xai(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="anomalies",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/correlations")
def case_correlations(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="analytics",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/case/<case_id>/evidence")
def case_evidence(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        abort(404)
    return render_template(
        "dashboard.html",
        initial_case=case_data,
        initial_section="records",
        sample_available=SAMPLE_DATASET_PATH.is_file(),
        recent_cases=_list_recent_cases(limit=5),
    )


@app.route("/api/ai-copilot", methods=["POST"])
def api_ai_copilot():
    data = request.get_json(silent=True) or {}
    case_id = data.get("case_id", "")
    query = data.get("query", "")
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404
    response_text = answer_copilot_query(case_data, query)
    return jsonify({"answer": response_text})


def _build_pdf_bytes(case_data, case_id):
    pdf_path = CASES_FOLDER / f"NexusTrace_Report_{case_id}.pdf"
    generate_investigation_report(
        output_path=str(pdf_path),
        records=case_data.get("records_preview", []),
        correlations=case_data.get("correlations", []),
        incidents=case_data.get("incidents", []),
        anomalies=case_data.get("anomalies", []),
        dataset_name=case_data.get("dataset_name", "Uploaded Dataset"),
        file_hash=case_data.get("file_hash", "Not supplied"),
        model_info=case_data.get("model_info", {}),
        storylines=case_data.get("storylines", []),
        anti_forensic_indicators=case_data.get("anti_forensic_indicators", []),
        total_records=case_data.get("total_records"),
    )
    return pdf_path.read_bytes()


@app.route("/export/report/<case_id>")
def export_report(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404

    pdf_bytes = _build_pdf_bytes(case_data, case_id)
    resp = send_file(
        io.BytesIO(pdf_bytes),
        as_attachment=True,
        download_name=f"NexusTrace_Report_{case_id}.pdf",
        mimetype="application/pdf",
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/export/report/<case_id>/view")
def view_report(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404

    pdf_bytes = _build_pdf_bytes(case_data, case_id)
    resp = send_file(
        io.BytesIO(pdf_bytes),
        as_attachment=False,
        download_name=f"NexusTrace_Report_{case_id}.pdf",
        mimetype="application/pdf",
    )
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


@app.route("/export/json/<case_id>")
def export_json(case_id):
    case_data = _load_case(case_id)
    if case_data is None:
        return jsonify({"error": "Case not found or invalid case ID."}), 404

    json_bytes = (CASES_FOLDER / f"{case_id}.json").read_bytes()
    return send_file(
        io.BytesIO(json_bytes),
        as_attachment=True,
        download_name=f"NexusTrace_Provenance_{case_id}.json",
        mimetype="application/json",
    )


@app.route("/health")
def health():
    return {
        "status": "ok",
        "application": "NexusTrace-X",
        "version": "4.0-cyber-spa",
    }


@app.errorhandler(404)
def not_found(error):
    return redirect(url_for("home"))


@app.errorhandler(413)
def file_too_large(error):
    return jsonify({"error": "File exceeds 100 MB upload limit."}), 413


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True,
    )
```

### `modules/evidence_engine.py` — Evidence Ingestion (CSV, JSON, PDF) & Hashing

```python
import hashlib
import json
import re
import uuid
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd


REQUIRED_COLUMNS = [
    "timestamp",
    "source",
    "event_type",
    "description",
]

COLUMN_ALIASES = {
    "timestamp": ["timestamp", "datetime", "time_created", "TimeCreated", "date", "time", "created_at"],
    "source": ["source", "source_name", "channel", "provider", "log_source", "origin"],
    "event_type": ["event_type", "event", "action", "activity", "original_event_id", "event_id", "EventID"],
    "description": ["description", "message", "details", "summary", "filename", "file_path", "name"],
}

_TS_REGEX = re.compile(
    r"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_WIN_ID_REGEX = re.compile(r"\b(4616|4624|4625|4634|4648|4672|4720|4722|4724|4728|4732|4733|4738|7036)\b")


def calculate_file_hash(file_path):
    """Calculate the SHA-256 hash of the uploaded evidence file."""
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(65536), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def _unescape_pdf_text(raw_bytes):
    """Decode PDF literal string escape sequences into clean UTF-8/latin1 text."""
    text = raw_bytes.decode("latin1", errors="ignore")
    text = (
        text.replace(r"\(", "(")
        .replace(r"\)", ")")
        .replace(r"\\", "\\")
        .replace(r"\n", " ")
        .replace(r"\r", " ")
        .replace(r"\t", " ")
    )
    text = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8)), text)
    return re.sub(r"\s+", " ", text).strip()


def _extract_pdf_lines(file_path, max_lines=5000):
    """
    Pure-Python PDF text extractor supporting FlateDecode streams, literal
    PDF text operators (Tj / TJ), and ASCII fallback without external packages.
    """
    raw = Path(file_path).read_bytes()
    chunks = []

    # 1. Decompress FlateDecode / content streams
    for match in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.DOTALL):
        stream_data = match.group(1)
        decoded = None
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                decoded = zlib.decompress(stream_data, wbits)
                break
            except Exception:
                continue
        if decoded is None:
            decoded = stream_data

        # Extract text inside (...) Tj and [...] TJ arrays
        literals = re.findall(rb"\((?:\\.|[^\\()])*\)", decoded)
        if literals:
            line_buf = []
            for lit in literals:
                piece = _unescape_pdf_text(lit[1:-1])
                if piece:
                    line_buf.append(piece)
                if len(line_buf) >= 12 or piece.endswith((".", ":", "|")):
                    joined = " ".join(line_buf).strip()
                    if len(joined) >= 4:
                        chunks.append(joined)
                    line_buf = []
                if len(chunks) >= max_lines:
                    break
            if line_buf and len(chunks) < max_lines:
                joined = " ".join(line_buf).strip()
                if len(joined) >= 4:
                    chunks.append(joined)
        if len(chunks) >= max_lines:
            break

    # 2. Fallback: extract printable ASCII lines if no PDF text streams matched
    if not chunks:
        ascii_lines = re.findall(rb"[ -~]{12,}", raw)
        for b_line in ascii_lines:
            s = b_line.decode("ascii", errors="ignore").strip()
            if s.startswith(("%PDF", "obj", "endobj", "xref", "trailer", "/Type", "/Font", "<<")):
                continue
            chunks.append(s)
            if len(chunks) >= max_lines:
                break

    # 3. Last resort: record PDF page/object count so valid PDFs never return 0 records
    if not chunks:
        page_count = len(re.findall(rb"/Type\s*/Page\b", raw))
        chunks.append(f"PDF Document ingested ({max(1, page_count)} page structure(s) detected)")

    return chunks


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


def _apply_column_aliases(df):
    """Map common forensic CSV/JSON header variants to NexusTrace canonical columns."""
    col_map_lower = {c.strip().lower(): c for c in df.columns}
    out = df.copy()

    for canonical, aliases in COLUMN_ALIASES.items():
        if canonical in out.columns:
            continue
        for alias in aliases:
            if alias in out.columns:
                out[canonical] = out[alias]
                break
            if alias.lower() in col_map_lower:
                out[canonical] = out[col_map_lower[alias.lower()]]
                break

    if "source" not in out.columns:
        out["source"] = "Uploaded Telemetry"
    if "description" not in out.columns:
        out["description"] = out.get("event_type", "Forensic event record")
    if "event_type" not in out.columns and "original_event_id" in out.columns:
        out["event_type"] = "Event " + out["original_event_id"].astype(str)

    return out


def process_evidence(file_path):
    """
    Load, validate and normalize CSV, JSON, or PDF forensic evidence.

    Existing evidence IDs are preserved.
    New UUIDs are generated only when IDs are missing or blank.
    Duplicate existing IDs are rejected to avoid ambiguous references.
    """
    path = Path(file_path)
    file_hash = calculate_file_hash(file_path)
    suffix = path.suffix.lower()

    if suffix == ".pdf":
        df = _extract_records_from_pdf(file_path)
    elif suffix == ".json":
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            records = raw.get("records_preview") or raw.get("records") or raw.get("events") or [raw]
        elif isinstance(raw, list):
            records = raw
        else:
            raise ValueError("Unsupported JSON structure for forensic events.")
        df = pd.DataFrame(records)
    else:
        df = pd.read_csv(file_path, low_memory=False)

    df = _apply_column_aliases(df)

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}. Found columns: {list(df.columns)[:12]}"
        )

    # Preserve the original timestamp before normalization.
    df["original_timestamp"] = df["timestamp"]

    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        format="mixed",
        errors="coerce",
        utc=True,
    )

    # Remove records with invalid timestamps.
    df = df.dropna(subset=["timestamp"]).copy()

    # Preserve existing evidence IDs whenever available.
    if "evidence_id" in df.columns:
        df["evidence_id"] = (
            df["evidence_id"]
            .astype("string")
            .str.strip()
        )

        missing_ids = (
            df["evidence_id"].isna()
            | df["evidence_id"].eq("")
        )

        df.loc[missing_ids, "evidence_id"] = [
            str(uuid.uuid4())
            for _ in range(int(missing_ids.sum()))
        ]

        if df["evidence_id"].duplicated().any():
            raise ValueError(
                "Duplicate evidence IDs detected. "
                "Please verify the source dataset."
            )
    else:
        df["evidence_id"] = [
            str(uuid.uuid4())
            for _ in range(len(df))
        ]

    df["source_file_hash"] = file_hash

    return df
```

### `modules/forensic_ontology.py` — Cross-Source Forensic Action Ontology & Anti-Forensic Signals

```python
"""
Unified Cross-Source Forensic Action Ontology & Anti-Forensic Signal Extractor.

Maps heterogeneous Windows Event Log records and NTFS file-system artifacts
into a shared forensic semantic space so cross-source relationships can be
scored and bridged even when raw schemas share zero common entity keys.
"""

import re
import pandas as pd


# Unified forensic roles with MITRE ATT&CK tactic hints and salience weights.
# Salience reflects investigative priority (not proof of malicious intent).
WINDOWS_EVENT_ONTOLOGY = {
    "4625": {
        "role": "CREDENTIAL_FAILURE",
        "tactic": "Credential Access (TA0006)",
        "salience": 0.72,
        "phase": 1,
        "label": "Failed Authentication",
    },
    "4624": {
        "role": "SESSION_AUTHENTICATION",
        "tactic": "Initial Access / Lateral Movement (TA0001)",
        "salience": 0.55,
        "phase": 2,
        "label": "Successful Logon",
    },
    "4648": {
        "role": "EXPLICIT_CREDENTIAL_USE",
        "tactic": "Lateral Movement / Privilege Use (TA0008)",
        "salience": 0.78,
        "phase": 2,
        "label": "Explicit Credential Logon",
    },
    "4672": {
        "role": "PRIVILEGE_ASSIGNMENT",
        "tactic": "Privilege Escalation (TA0004)",
        "salience": 0.76,
        "phase": 3,
        "label": "Special Privilege Assignment",
    },
    "4720": {
        "role": "ACCOUNT_CREATION",
        "tactic": "Persistence (TA0003)",
        "salience": 0.88,
        "phase": 3,
        "label": "User Account Created",
    },
    "4722": {
        "role": "ACCOUNT_ENABLE",
        "tactic": "Persistence (TA0003)",
        "salience": 0.82,
        "phase": 3,
        "label": "User Account Enabled",
    },
    "4724": {
        "role": "CREDENTIAL_RESET",
        "tactic": "Credential Access / Persistence (TA0006)",
        "salience": 0.84,
        "phase": 3,
        "label": "Password Reset Attempt",
    },
    "4728": {
        "role": "PRIVILEGE_GROUP_CHANGE",
        "tactic": "Privilege Escalation (TA0004)",
        "salience": 0.90,
        "phase": 4,
        "label": "Security-Enabled Global Group Addition",
    },
    "4732": {
        "role": "LOCAL_GROUP_CHANGE",
        "tactic": "Privilege Escalation (TA0004)",
        "salience": 0.86,
        "phase": 4,
        "label": "Security-Enabled Local Group Change",
    },
    "4733": {
        "role": "LOCAL_GROUP_REMOVAL",
        "tactic": "Defense Evasion / Account Change (TA0005)",
        "salience": 0.70,
        "phase": 4,
        "label": "Security-Enabled Local Group Removal",
    },
    "4738": {
        "role": "ACCOUNT_MODIFICATION",
        "tactic": "Persistence (TA0003)",
        "salience": 0.80,
        "phase": 4,
        "label": "User Account Changed",
    },
    "4616": {
        "role": "CLOCK_MODIFICATION",
        "tactic": "Defense Evasion / Anti-Forensics (TA0005)",
        "salience": 0.94,
        "phase": 5,
        "label": "System Time Changed",
    },
    "4634": {
        "role": "SESSION_LOGOFF",
        "tactic": "Session Lifecycle",
        "salience": 0.25,
        "phase": 5,
        "label": "Account Logoff",
    },
    "7036": {
        "role": "SERVICE_STATE_CHANGE",
        "tactic": "Execution / Persistence (TA0002)",
        "salience": 0.22,
        "phase": 2,
        "label": "Service Control State Change",
    },
    "42": {
        "role": "POWER_TRANSITION",
        "tactic": "System Lifecycle",
        "salience": 0.30,
        "phase": 1,
        "label": "System Sleep / Wake Transition",
    },
    "1": {
        "role": "KERNEL_TIME_SYNC",
        "tactic": "System Lifecycle",
        "salience": 0.32,
        "phase": 1,
        "label": "Kernel Time / Clock Reference",
    },
}


# Cross-source causal affinity matrix between Windows roles and NTFS artifact roles.
# Represents domain-grounded coupling strength (0.0 - 1.0) used by the Hawkes-style
# semantic bridge scorer.
CROSS_ROLE_AFFINITY = {
    ("ACCOUNT_CREATION", "DELETED_OR_UNALLOCATED_ARTIFACT"): 0.90,
    ("ACCOUNT_CREATION", "EXECUTABLE_ARTIFACT"): 0.88,
    ("ACCOUNT_CREATION", "SHADOW_VOLUME_ARTIFACT"): 0.82,
    ("ACCOUNT_CREATION", "MFT_OR_SYSTEM_METADATA"): 0.78,
    ("ACCOUNT_CREATION", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.76,
    ("ACCOUNT_ENABLE", "SHADOW_VOLUME_ARTIFACT"): 0.78,
    ("ACCOUNT_ENABLE", "MFT_OR_SYSTEM_METADATA"): 0.74,
    ("ACCOUNT_MODIFICATION", "SHADOW_VOLUME_ARTIFACT"): 0.78,
    ("ACCOUNT_MODIFICATION", "MFT_OR_SYSTEM_METADATA"): 0.75,
    ("CREDENTIAL_RESET", "SHADOW_VOLUME_ARTIFACT"): 0.80,
    ("CREDENTIAL_RESET", "MFT_OR_SYSTEM_METADATA"): 0.76,
    ("PRIVILEGE_GROUP_CHANGE", "EXECUTABLE_ARTIFACT"): 0.90,
    ("PRIVILEGE_GROUP_CHANGE", "LNK_OR_USN_ACTIVITY"): 0.82,
    ("PRIVILEGE_GROUP_CHANGE", "SHADOW_VOLUME_ARTIFACT"): 0.84,
    ("PRIVILEGE_GROUP_CHANGE", "MFT_OR_SYSTEM_METADATA"): 0.80,
    ("LOCAL_GROUP_CHANGE", "EXECUTABLE_ARTIFACT"): 0.86,
    ("LOCAL_GROUP_CHANGE", "SHADOW_VOLUME_ARTIFACT"): 0.80,
    ("LOCAL_GROUP_CHANGE", "MFT_OR_SYSTEM_METADATA"): 0.76,
    ("EXPLICIT_CREDENTIAL_USE", "EXECUTABLE_ARTIFACT"): 0.90,
    ("EXPLICIT_CREDENTIAL_USE", "LNK_OR_USN_ACTIVITY"): 0.82,
    ("EXPLICIT_CREDENTIAL_USE", "DELETED_OR_UNALLOCATED_ARTIFACT"): 0.86,
    ("EXPLICIT_CREDENTIAL_USE", "SHADOW_VOLUME_ARTIFACT"): 0.78,
    ("EXPLICIT_CREDENTIAL_USE", "MFT_OR_SYSTEM_METADATA"): 0.76,
    ("SESSION_AUTHENTICATION", "EXECUTABLE_ARTIFACT"): 0.78,
    ("SESSION_AUTHENTICATION", "LNK_OR_USN_ACTIVITY"): 0.74,
    ("SESSION_AUTHENTICATION", "SHADOW_VOLUME_ARTIFACT"): 0.70,
    ("SESSION_AUTHENTICATION", "MFT_OR_SYSTEM_METADATA"): 0.68,
    ("PRIVILEGE_ASSIGNMENT", "EXECUTABLE_ARTIFACT"): 0.84,
    ("PRIVILEGE_ASSIGNMENT", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.78,
    ("PRIVILEGE_ASSIGNMENT", "SHADOW_VOLUME_ARTIFACT"): 0.76,
    ("PRIVILEGE_ASSIGNMENT", "MFT_OR_SYSTEM_METADATA"): 0.74,
    ("CLOCK_MODIFICATION", "MFT_OR_SYSTEM_METADATA"): 0.95,
    ("CLOCK_MODIFICATION", "SHADOW_VOLUME_ARTIFACT"): 0.94,
    ("CLOCK_MODIFICATION", "DELETED_OR_UNALLOCATED_ARTIFACT"): 0.95,
    ("CLOCK_MODIFICATION", "EXECUTABLE_ARTIFACT"): 0.90,
    ("CLOCK_MODIFICATION", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.88,
    ("CREDENTIAL_FAILURE", "EXECUTABLE_ARTIFACT"): 0.72,
    ("CREDENTIAL_FAILURE", "SHADOW_VOLUME_ARTIFACT"): 0.68,
    ("SERVICE_STATE_CHANGE", "EXECUTABLE_ARTIFACT"): 0.72,
    ("SERVICE_STATE_CHANGE", "RECOVERY_OR_SYSTEM_ARTIFACT"): 0.50,
    ("KERNEL_TIME_SYNC", "SHADOW_VOLUME_ARTIFACT"): 0.70,
    ("KERNEL_TIME_SYNC", "MFT_OR_SYSTEM_METADATA"): 0.66,
}


def _clean_str(val):
    if val is None:
        return ""
    try:
        if pd.isna(val):
            return ""
    except (TypeError, ValueError):
        pass
    s = str(val).strip()
    return "" if s.lower() in ("nan", "none", "null", "nat") else s


def _as_flag(val):
    s = _clean_str(val).lower()
    if s in ("1", "1.0", "true", "yes"):
        return True
    try:
        return float(s) == 1.0
    except ValueError:
        return False


def _extract_event_id_str(row):
    raw = _clean_str(row.get("original_event_id", ""))
    if raw:
        m = re.match(r"^(\d+)", raw.replace(".0", ""))
        if m:
            return m.group(1)
    etype = _clean_str(row.get("event_type", "")).lower()
    name_map = {
        "failed login": "4625",
        "failed logon": "4625",
        "successful login": "4624",
        "successful logon": "4624",
        "explicit credential logon": "4648",
        "special privilege assignment": "4672",
        "user account created": "4720",
        "group membership changed": "4728",
        "member added to security-enabled group": "4728",
        "logoff": "4634",
    }
    if etype in name_map:
        return name_map[etype]
    m = re.search(r"\b(\d{1,5})\b", etype)
    return m.group(1) if m else ""


def classify_forensic_record(row):
    """
    Classify any normalized Windows or NTFS record into the unified
    NexusTrace Forensic Action Ontology.
    """
    source = _clean_str(row.get("source", "")).lower()
    event_id = _extract_event_id_str(row)

    if "ntfs" in source or "file system" in source:
        filename = _clean_str(row.get("filename", "")).lower()
        file_path = _clean_str(row.get("file_path", "")).lower()
        combined_path = f"{filename} {file_path}"

        is_shadow = "vss" in combined_path
        is_mft = "$mft" in combined_path or "$logfile" in combined_path or "$usnjrnl" in combined_path
        is_recovery = "recovery" in combined_path or "winsxs" in combined_path
        is_exec = _as_flag(row.get("file_executable")) or any(
            ext in combined_path for ext in (".exe", ".dll", ".bat", ".ps1", ".vbs", ".cmd", ".msi")
        )
        is_lnk_usn = _as_flag(row.get("lnk_shell_items")) or _as_flag(row.get("usnjrnl")) or _as_flag(row.get("NTFS_USN_change"))
        alloc_raw = _clean_str(row.get("is_allocated", ""))
        is_unallocated = alloc_raw in ("0", "0.0", "false", "False")

        flags = []
        if is_shadow:
            flags.append("VSS_SHADOW_COPY")
        if is_unallocated:
            flags.append("UNALLOCATED_DELETED")
        if is_exec:
            flags.append("EXECUTABLE")
        if is_lnk_usn:
            flags.append("USN_OR_LNK")
        if is_mft:
            flags.append("MFT_METADATA")
        if is_recovery:
            flags.append("RECOVERY_PATH")

        if is_unallocated:
            return {
                "forensic_role": "DELETED_OR_UNALLOCATED_ARTIFACT",
                "mitre_tactic": "Defense Evasion / Artifact Deletion (TA0005)",
                "role_salience": 0.90,
                "causal_phase": 5,
                "canonical_event_id": "NTFS-UNALLOC",
                "artifact_flags": flags,
            }
        if is_exec:
            return {
                "forensic_role": "EXECUTABLE_ARTIFACT",
                "mitre_tactic": "Execution / Staging (TA0002)",
                "role_salience": 0.85,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-EXEC",
                "artifact_flags": flags,
            }
        if is_shadow:
            return {
                "forensic_role": "SHADOW_VOLUME_ARTIFACT",
                "mitre_tactic": "Volume Shadow / Historical Snapshot",
                "role_salience": 0.72,
                "causal_phase": 4,
                "canonical_event_id": "NTFS-VSS",
                "artifact_flags": flags,
            }
        if is_lnk_usn:
            return {
                "forensic_role": "LNK_OR_USN_ACTIVITY",
                "mitre_tactic": "Execution / File Modification Trace",
                "role_salience": 0.68,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-USN",
                "artifact_flags": flags,
            }
        if is_mft:
            return {
                "forensic_role": "MFT_OR_SYSTEM_METADATA",
                "mitre_tactic": "File System Metadata Structure",
                "role_salience": 0.62,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-MFT",
                "artifact_flags": flags,
            }
        if is_recovery:
            return {
                "forensic_role": "RECOVERY_OR_SYSTEM_ARTIFACT",
                "mitre_tactic": "System Recovery / Staging Path",
                "role_salience": 0.58,
                "causal_phase": 3,
                "canonical_event_id": "NTFS-REC",
                "artifact_flags": flags,
            }
        return {
            "forensic_role": "GENERAL_FS_ACTIVITY",
            "mitre_tactic": "File System Activity",
            "role_salience": 0.40,
            "causal_phase": 3,
            "canonical_event_id": "NTFS-GEN",
            "artifact_flags": flags,
        }

    # Windows or generic event log
    if event_id in WINDOWS_EVENT_ONTOLOGY:
        info = WINDOWS_EVENT_ONTOLOGY[event_id]
        flags = []
        if event_id == "4616":
            flags.append("CLOCK_CHANGE_SIGNAL")
        if _as_flag(row.get("recovered")):
            flags.append("RECOVERED_LOG_RECORD")
        return {
            "forensic_role": info["role"],
            "mitre_tactic": info["tactic"],
            "role_salience": info["salience"],
            "causal_phase": info["phase"],
            "canonical_event_id": event_id,
            "artifact_flags": flags,
        }

    return {
        "forensic_role": "GENERAL_SYSTEM_EVENT",
        "mitre_tactic": "System Telemetry",
        "role_salience": 0.35,
        "causal_phase": 2,
        "canonical_event_id": event_id or "WIN-GEN",
        "artifact_flags": ["RECOVERED_LOG_RECORD"] if _as_flag(row.get("recovered")) else [],
    }


def enrich_dataframe_with_ontology(df):
    """Add ontology columns to a normalized evidence DataFrame without mutating input."""
    if df.empty:
        out = df.copy()
        for col in ("forensic_role", "mitre_tactic", "role_salience", "causal_phase", "canonical_event_id", "artifact_flags"):
            out[col] = pd.Series(dtype="object")
        return out

    records = df.to_dict(orient="records")
    classifications = [classify_forensic_record(r) for r in records]
    out = df.copy()
    out["forensic_role"] = [c["forensic_role"] for c in classifications]
    out["mitre_tactic"] = [c["mitre_tactic"] for c in classifications]
    out["role_salience"] = [c["role_salience"] for c in classifications]
    out["causal_phase"] = [c["causal_phase"] for c in classifications]
    out["canonical_event_id"] = [c["canonical_event_id"] for c in classifications]
    out["artifact_flags"] = [c["artifact_flags"] for c in classifications]
    return out


def get_cross_role_affinity(role_a, role_b):
    """Symmetric lookup of domain-grounded affinity between two forensic roles."""
    if role_a == role_b:
        return 0.45
    return max(
        CROSS_ROLE_AFFINITY.get((role_a, role_b), 0.0),
        CROSS_ROLE_AFFINITY.get((role_b, role_a), 0.0),
        0.20,  # baseline temporal-only prior
    )


def detect_anti_forensic_indicators(df):
    """
    Scan normalized records for high-value forensic invariants:
    1. System clock modification (Windows Event 4616)
    2. Unallocated / deleted NTFS entries (is_allocated == 0)
    3. Volume Shadow Copy (VSS1) vs live volume (NTFS) divergence on shared inode/name
    4. Placeholder or anomalous timestamps (Suspected Placeholder)
    """
    indicators = []
    if df.empty:
        return indicators

    enriched = df if "forensic_role" in df.columns else enrich_dataframe_with_ontology(df)

    # 1. Clock modification events
    clock_rows = enriched[enriched["canonical_event_id"] == "4616"]
    for _, row in clock_rows.iterrows():
        indicators.append({
            "indicator_type": "System Clock Modification (Event 4616)",
            "severity": "High",
            "evidence_id": _clean_str(row.get("evidence_id")),
            "timestamp": str(row.get("timestamp")),
            "summary": "Windows Security Event 4616 recorded a system time modification. Subsequent file and log timestamps should be cross-checked for clock skew or timestomping.",
        })

    # 2. Deleted / Unallocated NTFS records
    if "is_allocated" in enriched.columns:
        unalloc = enriched[
            enriched["is_allocated"].astype("string").str.strip().isin(["0", "0.0", "false", "False"])
        ]
        for _, row in unalloc.iterrows():
            indicators.append({
                "indicator_type": "Unallocated / Deleted NTFS Record",
                "severity": "Medium-High",
                "evidence_id": _clean_str(row.get("evidence_id")),
                "timestamp": str(row.get("timestamp")),
                "summary": f"NTFS record '{_clean_str(row.get('filename') or row.get('name'))}' is marked unallocated (is_allocated=0), indicating possible deletion or MFT slot reuse.",
            })

    # 3. Shadow Copy vs Live Volume divergence
    if "filename" in enriched.columns:
        ntfs_rows = enriched[enriched["source"].astype("string").str.contains("NTFS", case=False, na=False)].copy()
        if not ntfs_rows.empty:
            ntfs_rows["_norm_path"] = (
                ntfs_rows["filename"]
                .astype("string")
                .fillna("")
                .str.replace(r"^VSS\d+:", "", regex=True)
                .str.strip()
                .str.lower()
            )
            ntfs_rows["_is_vss"] = (
                ntfs_rows["filename"]
                .astype("string")
                .fillna("")
                .str.contains(r"^VSS\d+:", regex=True, na=False)
            )
            grouped = ntfs_rows[ntfs_rows["_norm_path"] != ""].groupby("_norm_path")
            for norm_path, grp in grouped:
                if grp["_is_vss"].any() and (~grp["_is_vss"]).any():
                    vss_ids = grp.loc[grp["_is_vss"], "evidence_id"].tolist()
                    live_ids = grp.loc[~grp["_is_vss"], "evidence_id"].tolist()
                    indicators.append({
                        "indicator_type": "Live vs. Volume Shadow Copy (VSS) Pairing",
                        "severity": "Medium",
                        "evidence_id": f"{live_ids[0]} <-> {vss_ids[0]}",
                        "timestamp": str(grp["timestamp"].iloc[0]),
                        "summary": f"Artifact '{norm_path}' appears in both live NTFS ({len(live_ids)} record(s)) and Volume Shadow Copy ({len(vss_ids)} record(s)), enabling differential timeline verification.",
                    })

    return indicators
```

### `modules/correlation_engine.py` — Hawkes-Inspired Cross-Source Temporal-Semantic Correlation

```python

import math
import pandas as pd

from modules.forensic_ontology import (
    classify_forensic_record,
    get_cross_role_affinity,
)


ENTITY_COLUMNS = [
    "computer_name",
    "user_sid",
    "file_path",
    "filename",
    "execution_process_id"
]


def correlate_events(
    df,
    time_window_minutes=10,
    max_matches_per_event=3,
    max_results=500
):
    """
    Identify cross-source temporal associations.

    Results are investigative leads, not proof of
    identity, causation, or a confirmed incident.

    The function is intended for manageable uploaded
    datasets, not the complete 1.9-million-row timeline.
    """

    if df.empty:
        return []

    if (
        isinstance(time_window_minutes, bool)
        or not isinstance(time_window_minutes, (int, float))
        or not math.isfinite(time_window_minutes)
        or time_window_minutes <= 0
    ):
        raise ValueError("Time window must be a positive finite number.")

    for value, name in [
        (max_matches_per_event, "max_matches_per_event"),
        (max_results, "max_results")
    ]:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError(f"{name} must be a positive integer.")

    required = [
        "timestamp",
        "source",
        "event_type",
        "evidence_id"
    ]

    missing = [column for column in required if column not in df.columns]

    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    events = df.copy()

    for column in ["source", "event_type", "evidence_id"]:
        events[column] = events[column].astype("string").str.strip()

        if events[column].isna().any() or events[column].eq("").any():
            raise ValueError(f"Missing or empty values found in {column}.")

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce",
        utc=True
    )

    if events["timestamp"].isna().any():
        raise ValueError("Invalid timestamps found.")

    # Respect the dataset's timestamp usability indicator.
    if "timestamp_usable_for_correlation" in events.columns:
        usable = events["timestamp_usable_for_correlation"]

        if usable.dtype != bool:
            usable = (
                usable.astype("string")
                .str.strip()
                .str.lower()
                .map({"true": True, "false": False})
            )

        events = events.loc[usable.fillna(False)].copy()

    events = events.sort_values("timestamp").reset_index(drop=True)

    if events["source"].nunique() < 2:
        return []

    window = pd.Timedelta(minutes=time_window_minutes)

    # Store records by source for cross-source comparisons.
    source_groups = {
        source: group.reset_index(drop=True)
        for source, group in events.groupby("source", sort=True)
    }

    results = []
    result_number = 1

    source_names = list(source_groups.keys())

    for source_index, source_a in enumerate(source_names):
        group_a = source_groups[source_a]

        for source_b in source_names[source_index + 1:]:
            group_b = source_groups[source_b]

            timestamps_b = group_b["timestamp"]
            roles_a = [classify_forensic_record(row) for _, row in group_a.iterrows()]
            roles_b = [classify_forensic_record(row) for _, row in group_b.iterrows()]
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

                    if event_a["timestamp"] <= event_b["timestamp"]:
                        causal_direction = f"{role_a['forensic_role']} -> {role_b['forensic_role']}"
                    else:
                        causal_direction = f"{role_b['forensic_role']} -> {role_a['forensic_role']}"

                    results.append({
                        "cluster_id": f"NT-CL-{result_number:04d}",
                        "event_count": 2,
                        "sources": [source_a, source_b],
                        "evidence_ids": [
                            event_a["evidence_id"],
                            event_b["evidence_id"]
                        ],
                        "events": event_records,
                        "matched_entities": matched_entities,
                        "correlation_window_minutes": time_window_minutes,
                        "time_difference_minutes": round(difference, 4),
                        "semantic_bridge_score": semantic_bridge_score,
                        "hawkes_temporal_weight": round(hawkes_decay, 4),
                        "role_affinity": round(affinity, 4),
                        "forensic_roles": [
                            role_a["forensic_role"],
                            role_b["forensic_role"],
                        ],
                        "bridge_type": bridge_type,
                        "causal_direction": causal_direction,
                        "correlation_method": (
                            "Temporal + Shared Entity Context"
                            if matched_entities
                            else f"Hawkes Semantic Bridge ({bridge_type})"
                        ),
                        "confidence": (
                            "High Investigative Priority"
                            if semantic_bridge_score >= 0.55
                            else "Requires Investigation"
                        ),
                        "correlation_reason": (
                            "Records from two different evidence sources "
                            "occurred within the configured time window. "
                            + (
                                "Matching entity values were observed. "
                                if matched_entities
                                else "Cross-schema semantic ontology bridged disjoint artifacts. "
                            )
                            + f"Bridge score: {semantic_bridge_score:.2f} ({causal_direction})."
                        ),
                        "identity_verified": False,
                        "status": "Requires Review"
                    })

                    result_number += 1

                    if len(results) >= max_results:
                        results.sort(
                            key=lambda item: (
                                -item["semantic_bridge_score"],
                                item["time_difference_minutes"],
                            )
                        )
                        return results

    results.sort(
        key=lambda item: (
            -item["semantic_bridge_score"],
            item["time_difference_minutes"],
        )
    )
    return results
```

### `modules/incident_reconstruction.py` — Pairwise & Multi-Hop Incident Sequence Reconstruction

```python

import math
import re

import pandas as pd


def _clean_value(value):
    """Normalize values and safely handle missing data."""

    if value is None:
        return ""

    try:
        if pd.isna(value):
            return ""
    except (TypeError, ValueError):
        pass

    value = str(value).strip()

    if value.lower() in ("", "nan", "none", "null", "nat"):
        return ""

    return value


def _get_event_id(row):
    """Identify supported Windows event IDs."""

    original_id = _clean_value(
        row.get("original_event_id", "")
    )

    if original_id:
        match = re.search(
            r"\b(4624|4625|4648|4720|4728)\b",
            original_id
        )

        if match:
            return match.group(1)

    event_type = _clean_value(
        row.get("event_type", "")
    ).lower()

    name_mapping = {
        "failed login": "4625",
        "failed logon": "4625",
        "successful login": "4624",
        "successful logon": "4624",
        "explicit credential logon": "4648",
        "user account created": "4720",
        "member added to security-enabled group": "4728",
        "group membership changed": "4728",
    }

    if event_type in name_mapping:
        return name_mapping[event_type]

    match = re.search(
        r"\b(4624|4625|4648|4720|4728)\b",
        event_type
    )

    return match.group(1) if match else ""


def _get_source(row):
    """Return the available evidence source."""

    source_name = _clean_value(
        row.get("source_name", "")
    )

    if source_name:
        return source_name

    source = _clean_value(
        row.get("source", "")
    )

    return source if source else "Unknown Source"


def _compare_attributes(row_i, row_j):
    """
    Compare meaningful attributes between two events.

    Matching User SIDs indicate identity-attribute support.
    Matching non-zero process IDs indicate contextual support.
    Computer names are retained as environmental context only.
    """

    matched_attributes = []
    contextual_attributes = []

    # Computer name: environmental context only.
    computer_i = _clean_value(
        row_i.get("computer_name", "")
    )

    computer_j = _clean_value(
        row_j.get("computer_name", "")
    )

    if computer_i and computer_i == computer_j:
        contextual_attributes.append("computer_name")

    # User SID comparison.
    sid_i = _clean_value(
        row_i.get("user_sid", "")
    )

    sid_j = _clean_value(
        row_j.get("user_sid", "")
    )

    if sid_i and sid_i == sid_j:
        matched_attributes.append("user_sid")

    # Process ID comparison.
    pid_i = _clean_value(
        row_i.get("execution_process_id", "")
    )

    pid_j = _clean_value(
        row_j.get("execution_process_id", "")
    )

    invalid_pids = ("", "0", "0.0")

    if (
        pid_i not in invalid_pids
        and pid_j not in invalid_pids
        and pid_i == pid_j
    ):
        matched_attributes.append(
            "execution_process_id"
        )

    # Assign evidence classification.
    if "user_sid" in matched_attributes:
        classification = "Identity Attribute Supported"
        strength = 3

    elif "execution_process_id" in matched_attributes:
        classification = "Attribute Supported"
        strength = 2

    else:
        classification = "Temporal Only"
        strength = 1

    return {
        "matched_attributes": matched_attributes,
        "contextual_attributes": contextual_attributes,
        "user_sid_matched": (
            "user_sid" in matched_attributes
        ),
        "evidence_classification": classification,
        "strength": strength,
    }


def reconstruct_incidents(df, time_window_minutes=10):
    """
    Reconstruct possible incidents using evidence-aware
    candidate ranking and one-to-one event pairing.

    Results represent investigative candidates, not
    confirmed incidents or proof of causation.
    """

    incidents = []

    # Validate input.
    if not isinstance(df, pd.DataFrame):
        raise TypeError(
            "Input evidence must be a pandas DataFrame."
        )

    if (
        isinstance(time_window_minutes, bool)
        or not isinstance(time_window_minutes, (int, float))
    ):
        raise ValueError(
            "Time window must be a positive number."
        )

    if not math.isfinite(float(time_window_minutes)):
        raise ValueError(
            "Time window must be finite."
        )

    if time_window_minutes <= 0:
        raise ValueError(
            "Time window must be greater than zero."
        )

    if df.empty or "timestamp" not in df.columns:
        return incidents

    df = df.copy()

    # Respect the dataset's timestamp usability indicator.
    if "timestamp_usable_for_correlation" in df.columns:

        usable = (
            df["timestamp_usable_for_correlation"]
            .astype("string")
            .str.strip()
            .str.lower()
            .isin(["true", "1", "yes"])
        )

        df = df.loc[usable].copy()

    # Normalize timestamps.
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce",
        utc=True
    )

    df = df.dropna(
        subset=["timestamp"]
    ).copy()

    if df.empty:
        return incidents

    df = df.sort_values(
        "timestamp",
        kind="stable"
    ).reset_index(drop=True)

    # Supported incident patterns.
    patterns = {
        "4625": {
            "target": "4624",
            "incident_type": "Authentication Sequence",
            "event_sequence": [
                "Failed Login",
                "Successful Login",
            ],
            "explanation": (
                "A failed login attempt was followed by a "
                "successful login within the configured "
                "time window. This sequence requires "
                "investigation and does not establish "
                "that the events were caused by the same actor."
            ),
        },

        "4720": {
            "target": "4728",
            "incident_type": (
                "Account Creation Followed by Group Addition"
            ),
            "event_sequence": [
                "User Account Created",
                "Member Added to Security-Enabled Group",
            ],
            "explanation": (
                "A user-account creation event was followed "
                "by a security-group membership addition "
                "within the configured time window."
            ),
        },

        "4648": {
            "target": "4624",
            "incident_type": (
                "Explicit Credentials Followed by Logon"
            ),
            "event_sequence": [
                "Explicit Credential Logon",
                "Successful Logon",
            ],
            "explanation": (
                "Explicit credential use was followed by "
                "a successful logon within the configured "
                "time window."
            ),
        },
    }

    event_ids = [
        _get_event_id(row)
        for _, row in df.iterrows()
    ]

    paired_indices = set()

    # Process events chronologically.
    for i, row_i in df.iterrows():

        if i in paired_indices:
            continue

        pattern = patterns.get(event_ids[i])

        if pattern is None:
            continue

        start_time = row_i["timestamp"]

        candidates = []

        # Evaluate all eligible target events.
        for j in range(i + 1, len(df)):

            if j in paired_indices:
                continue

            if event_ids[j] != pattern["target"]:
                continue

            row_j = df.iloc[j]

            diff_mins = (
                row_j["timestamp"] - start_time
            ).total_seconds() / 60.0

            if diff_mins < 0:
                continue

            if diff_mins > time_window_minutes:
                break

            attribute_result = _compare_attributes(
                row_i,
                row_j
            )

            candidates.append({
                "index": j,
                "row": row_j,
                "time_difference": diff_mins,
                "attribute_result": attribute_result,
            })

        if not candidates:
            continue

        # Rank by evidence strength, then temporal proximity.
        candidates.sort(
            key=lambda candidate: (
                -candidate["attribute_result"]["strength"],
                candidate["time_difference"],
            )
        )

        best_candidate = candidates[0]

        j = best_candidate["index"]
        row_j = best_candidate["row"]

        attribute_result = (
            best_candidate["attribute_result"]
        )

        # Preserve existing dashboard fields.
        incident = {
            "incident_type": pattern["incident_type"],

            "start_time": start_time.isoformat(),

            "end_time": row_j["timestamp"].isoformat(),

            "evidence_ids": [
                _clean_value(
                    row_i.get("evidence_id", "")
                ),
                _clean_value(
                    row_j.get("evidence_id", "")
                ),
            ],

            "event_sequence": pattern["event_sequence"],

            "sources": [
                _get_source(row_i),
                _get_source(row_j),
            ],

            "time_difference_minutes": round(
                best_candidate["time_difference"],
                2
            ),

            "correlation_window_minutes": (
                time_window_minutes
            ),

            "explanation": pattern["explanation"],

            "investigation_status": "Requires Review",

            "pairing_method": (
                "Evidence-Aware Candidate Ranking"
            ),

            # Compatibility field. This is deliberately
            # false because matching attributes do not
            # verify a person's real-world identity.
            "identity_verified": False,

            "user_sid_matched": (
                attribute_result["user_sid_matched"]
            ),

            "evidence_classification": (
                attribute_result["evidence_classification"]
            ),

            "matched_attributes": (
                attribute_result["matched_attributes"]
            ),

            "contextual_attributes": (
                attribute_result["contextual_attributes"]
            ),

            "match_type": (
                attribute_result["evidence_classification"]
            ),
        }

        incidents.append(incident)

        # One-to-one pairing.
        paired_indices.add(i)
        paired_indices.add(j)

    return incidents


def reconstruct_multi_hop_chains(df, time_window_minutes=10):
    """
    Discover multi-hop (3+ event) causal chains and anti-forensic sequences
    across Windows Security logs and NTFS file-system artifacts.
    """
    if not isinstance(df, pd.DataFrame) or df.empty or "timestamp" not in df.columns:
        return []

    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce", utc=True)
    work = work.dropna(subset=["timestamp"]).sort_values("timestamp", kind="stable").reset_index(drop=True)
    if work.empty:
        return []

    event_ids = [_get_event_id_extended(row) for _, row in work.iterrows()]
    chains = []
    used_indices = set()

    # 1. Account Provisioning & Privilege Manipulation Chains
    acct_set = {"4720", "4722", "4724", "4728", "4732", "4738"}
    acct_labels = {
        "4720": "Account Created (4720)",
        "4722": "Account Enabled (4722)",
        "4724": "Password Reset (4724)",
        "4728": "Global Group Added (4728)",
        "4732": "Local Group Modified (4732)",
        "4738": "Account Changed (4738)",
    }

    i = 0
    while i < len(work):
        if i in used_indices or event_ids[i] not in acct_set:
            i += 1
            continue
        start_ts = work.iloc[i]["timestamp"]
        chain_idx = [i]
        seen_eids_in_chain = {event_ids[i]}
        for j in range(i + 1, len(work)):
            if j in used_indices:
                continue
            dt = (work.iloc[j]["timestamp"] - start_ts).total_seconds() / 60.0
            if dt > time_window_minutes:
                break
            eid_j = event_ids[j]
            if eid_j in acct_set and (eid_j not in seen_eids_in_chain or dt <= 0.5):
                chain_idx.append(j)
                seen_eids_in_chain.add(eid_j)
                if len(chain_idx) >= 8:
                    break
        if len(seen_eids_in_chain) >= 3:
            rows = [work.iloc[idx] for idx in chain_idx]
            span = (rows[-1]["timestamp"] - rows[0]["timestamp"]).total_seconds() / 60.0
            sids = {_clean_value(r.get("user_sid")) for r in rows if _clean_value(r.get("user_sid"))}
            chains.append({
                "incident_type": "Multi-Hop Account & Privilege Chain",
                "hop_count": len(rows),
                "distinct_stages": len(seen_eids_in_chain),
                "start_time": rows[0]["timestamp"].isoformat(),
                "end_time": rows[-1]["timestamp"].isoformat(),
                "evidence_ids": [_clean_value(r.get("evidence_id")) for r in rows],
                "event_sequence": [acct_labels.get(event_ids[idx], f"Event {event_ids[idx]}") for idx in chain_idx],
                "sources": sorted({_get_source(r) for r in rows}),
                "time_difference_minutes": round(span, 2),
                "correlation_window_minutes": time_window_minutes,
                "explanation": (
                    f"Reconstructed a {len(rows)}-step account manipulation episode spanning "
                    f"{len(seen_eids_in_chain)} distinct security stages within {span:.2f} minutes."
                ),
                "investigation_status": "Requires Review",
                "pairing_method": "Multi-Hop Causal Chain Synthesis",
                "identity_verified": False,
                "user_sid_matched": len(sids) == 1 and all(_clean_value(r.get("user_sid")) for r in rows),
                "evidence_classification": "Multi-Hop Sequence",
            })
            used_indices.update(chain_idx)
        i += 1

    # 2. Authentication -> Special Privilege Escalation (4625/4648 -> 4624 -> 4672)
    for i in range(len(work)):
        if i in used_indices or event_ids[i] not in ("4625", "4648", "4624"):
            continue
        start_ts = work.iloc[i]["timestamp"]
        seq_idx = [i]
        has_4624 = event_ids[i] == "4624"
        has_4672 = False
        for j in range(i + 1, len(work)):
            if j in used_indices:
                continue
            dt = (work.iloc[j]["timestamp"] - start_ts).total_seconds() / 60.0
            if dt > min(time_window_minutes, 5.0):
                break
            ej = event_ids[j]
            if not has_4624 and ej == "4624":
                seq_idx.append(j)
                has_4624 = True
            elif has_4624 and not has_4672 and ej == "4672":
                seq_idx.append(j)
                has_4672 = True
                break
        if len(seq_idx) >= 3 or (event_ids[i] == "4624" and has_4672):
            rows = [work.iloc[idx] for idx in seq_idx]
            span = (rows[-1]["timestamp"] - rows[0]["timestamp"]).total_seconds() / 60.0
            chains.append({
                "incident_type": "Logon & Special Privilege Escalation Chain",
                "hop_count": len(rows),
                "distinct_stages": len(rows),
                "start_time": rows[0]["timestamp"].isoformat(),
                "end_time": rows[-1]["timestamp"].isoformat(),
                "evidence_ids": [_clean_value(r.get("evidence_id")) for r in rows],
                "event_sequence": [_clean_value(r.get("event_type")) for r in rows],
                "sources": sorted({_get_source(r) for r in rows}),
                "time_difference_minutes": round(span, 2),
                "correlation_window_minutes": time_window_minutes,
                "explanation": (
                    "Authentication event(s) culminated in Special Privilege Assignment (4672) "
                    "within the tight escalation window."
                ),
                "investigation_status": "Requires Review",
                "pairing_method": "Multi-Hop Causal Chain Synthesis",
                "identity_verified": False,
                "user_sid_matched": False,
                "evidence_classification": "Multi-Hop Sequence",
            })
            used_indices.update(seq_idx)

    # 3. Clock Modification Window (4616 -> adjacent cross-source events)
    for i in range(len(work)):
        if event_ids[i] != "4616":
            continue
        ts_4616 = work.iloc[i]["timestamp"]
        nearby_idx = [i]
        for j in range(i + 1, len(work)):
            dt = (work.iloc[j]["timestamp"] - ts_4616).total_seconds() / 60.0
            if dt > 2.0:
                break
            if event_ids[j] != "4616":
                nearby_idx.append(j)
                if len(nearby_idx) >= 4:
                    break
        if len(nearby_idx) >= 2:
            rows = [work.iloc[idx] for idx in nearby_idx]
            span = (rows[-1]["timestamp"] - rows[0]["timestamp"]).total_seconds() / 60.0
            chains.append({
                "incident_type": "System Clock Modification Episode (4616)",
                "hop_count": len(rows),
                "distinct_stages": len(rows),
                "start_time": rows[0]["timestamp"].isoformat(),
                "end_time": rows[-1]["timestamp"].isoformat(),
                "evidence_ids": [_clean_value(r.get("evidence_id")) for r in rows],
                "event_sequence": [_clean_value(r.get("event_type")) for r in rows],
                "sources": sorted({_get_source(r) for r in rows}),
                "time_difference_minutes": round(span, 2),
                "correlation_window_minutes": time_window_minutes,
                "explanation": (
                    "Windows Event 4616 (System Time Changed) occurred immediately prior to "
                    "subsequent telemetry/filesystem events; verify for clock skew or timestomping."
                ),
                "investigation_status": "Requires Review",
                "pairing_method": "Anti-Forensic Clock Anchor",
                "identity_verified": False,
                "user_sid_matched": False,
                "evidence_classification": "Anti-Forensic Clock Indicator",
            })

    return chains


def _get_event_id_extended(row):
    """Extended event ID extraction supporting additional security & lifecycle IDs."""
    base_id = _get_event_id(row)
    if base_id:
        return base_id
    original_id = _clean_value(row.get("original_event_id", ""))
    if original_id:
        m = re.search(r"\b(4616|4634|4672|4722|4724|4732|4733|4738|7036)\b", original_id)
        if m:
            return m.group(1)
    etype = _clean_value(row.get("event_type", "")).lower()
    extra_map = {
        "special privilege assignment": "4672",
        "group membership changed": "4728",
        "logoff": "4634",
    }
    if etype in extra_map:
        return extra_map[etype]
    m = re.search(r"\b(4616|4634|4672|4722|4724|4732|4733|4738|7036)\b", etype)
    return m.group(1) if m else ""
```

### `modules/provenance_graph.py` — Heterogeneous Provenance Graph & Storyline Synthesis

```python
"""
Heterogeneous Forensic Provenance Graph (FPG) & Automated Storyline Synthesis.

Unifies disjoint Windows Event Logs, NTFS File-System records, multi-hop
incident chains, and contextual anomalies into a directed weighted provenance
graph, extracting ranked multi-artifact storylines with dual-hypothesis
(investigative vs. benign alternative) forensic reasoning.
"""

from collections import defaultdict
import math

import numpy as np
import pandas as pd

from modules.forensic_ontology import (
    classify_forensic_record,
    detect_anti_forensic_indicators,
    enrich_dataframe_with_ontology,
)


def _clean(val):
    if val is None:
        return ""
    try:
        if pd.isna(val):
            return ""
    except (TypeError, ValueError):
        pass
    s = str(val).strip()
    return "" if s.lower() in ("nan", "none", "null", "nat") else s


def _compute_weighted_pagerank(node_ids, edges, damping=0.85, iterations=25):
    """Lightweight power-iteration PageRank without external graph dependencies."""
    n = len(node_ids)
    if n == 0:
        return {}
    idx_map = {nid: i for i, nid in enumerate(node_ids)}
    adj = np.zeros((n, n), dtype=float)
    for edge in edges:
        u = idx_map.get(edge["source"])
        v = idx_map.get(edge["target"])
        if u is not None and v is not None and u != v:
            w = float(edge.get("weight", 1.0))
            # Bidirectional influence with causal forward bias
            adj[u, v] += w
            adj[v, u] += 0.35 * w

    row_sums = adj.sum(axis=1)
    transition = np.zeros_like(adj)
    for i in range(n):
        if row_sums[i] > 0:
            transition[i] = adj[i] / row_sums[i]
        else:
            transition[i] = 1.0 / n

    scores = np.full(n, 1.0 / n)
    teleport = (1.0 - damping) / n
    for _ in range(iterations):
        scores = teleport + damping * (scores @ transition)

    max_s = float(scores.max()) if n > 0 else 1.0
    if max_s > 0:
        scores = scores / max_s
    return {nid: round(float(scores[idx_map[nid]]), 4) for nid in node_ids}


def _build_dual_hypotheses(storyline_nodes, edge_types, multi_hop_chains):
    """
    Generate both an investigative hypothesis and plausible benign counter-
    hypotheses to guard against forensic confirmation bias.
    """
    roles = {n["forensic_role"] for n in storyline_nodes}
    sources = {n["source"] for n in storyline_nodes}
    event_ids = {n["canonical_event_id"] for n in storyline_nodes}
    pids = sorted({n["pid"] for n in storyline_nodes if n.get("pid")})
    sids = sorted({n["user_sid"] for n in storyline_nodes if n.get("user_sid")})
    files = sorted({n["artifact_label"] for n in storyline_nodes if "NTFS" in n["source"] and n.get("artifact_label")})

    # Primary investigative hypothesis
    if "CLOCK_MODIFICATION" in roles:
        title = "Potential Anti-Forensic Clock Manipulation & Adjacent Activity"
        hypothesis = (
            "System clock modification (Event 4616) occurred in temporal proximity to "
            "file-system or security events. Timestamp ordering across sources may reflect "
            "intentional or unintended clock skew."
        )
        benign = (
            "Routine NTP/W32Time synchronization, VM host-guest time resync after sleep/wake "
            "(Event 42 / Kernel Event 1), or daylight-saving/timezone adjustment."
        )
    elif {"ACCOUNT_CREATION", "PRIVILEGE_GROUP_CHANGE"} & roles or {"4720", "4728", "4732", "4724", "4722", "4738"} & event_ids:
        title = "Account Lifecycle & Privilege Escalation Episode"
        hypothesis = (
            "A coordinated sequence of account creation/modification, credential reset, "
            "and security-group membership changes occurred within a tight window, "
            "optionally bridged to NTFS artifacts."
        )
        benign = (
            "Authorized IT administrator onboarding, automated provisioning script, "
            "or OS/application service-account setup during system deployment."
        )
    elif "DELETED_OR_UNALLOCATED_ARTIFACT" in roles or "SHADOW_DIVERGENCE" in edge_types:
        title = "Shadow-Volume Divergence & Artifact Cleanup / Staging"
        hypothesis = (
            "Live NTFS artifacts diverge from Volume Shadow Copy (VSS1) or include "
            "unallocated/deleted entries proximate to privileged or logon activity."
        )
        benign = (
            "Scheduled Windows Volume Shadow Copy Service (VSS) snapshot creation, "
            "Windows Update / Recovery cleanup, or temporary installer self-deletion."
        )
    elif len(sources) >= 2 and ("EXECUTABLE_ARTIFACT" in roles or "LNK_OR_USN_ACTIVITY" in roles):
        title = "Cross-Source Execution / Artifact Staging Bridge"
        hypothesis = (
            "Windows security/service events exhibit strong Hawkes temporal coupling "
            "with executable, LNK, or USN-journal NTFS records."
        )
        benign = (
            "Normal user application launch, scheduled background updater, or "
            "Windows Prefetch/Defender scan coinciding with routine logon events."
        )
    else:
        title = "Multi-Artifact Temporal & Contextual Episode"
        hypothesis = (
            "Multiple salient forensic records cluster tightly in time and graph "
            "centrality across one or more evidence sources."
        )
        benign = (
            "Coincidental background OS telemetry burst during startup, resume, or "
            "automated maintenance tasks."
        )

    checks = []
    if pids:
        checks.append(f"Inspect parent/child process lineage for PID(s): {', '.join(pids[:4])}.")
    if sids:
        checks.append(f"Verify authorization scope for User SID(s): {', '.join(sids[:3])}.")
    else:
        checks.append("No common User SID spanned all nodes; independently corroborate actor identity.")
    if files:
        checks.append(f"Examine MFT timestamps ($STANDARD_INFORMATION vs $FILE_NAME) and SHA-256 for: {', '.join(files[:3])}.")
    if multi_hop_chains:
        checks.append(f"Validate causal continuity across {len(multi_hop_chains)} multi-hop sequence(s) in raw EVTX logs.")
    if not checks:
        checks.append("Cross-check raw EVTX/MFT records surrounding the episode timestamps.")

    return {
        "storyline_title": title,
        "investigative_hypothesis": hypothesis,
        "benign_counter_hypothesis": benign,
        "verification_checklist": checks,
    }


def build_forensic_provenance_graph(
    evidence_df,
    correlations=None,
    incidents=None,
    anomaly_df=None,
    time_window_minutes=10,
    max_storylines=8,
    max_graph_nodes=85,
):
    """
    Construct the Heterogeneous Forensic Provenance Graph (FPG) and extract
    ranked multi-artifact Forensic Storylines.

    Returns a dictionary containing:
        - storylines: list of ranked multi-artifact storyline objects
        - graph_nodes: compact node list for interactive visualization
        - graph_edges: typed edge list for interactive visualization
        - anti_forensic_indicators: clock/VSS/unallocated signals
        - graph_metrics: summary topology & compression statistics
    """
    correlations = correlations or []
    incidents = incidents or []

    if evidence_df is None or evidence_df.empty:
        return {
            "storylines": [],
            "graph_nodes": [],
            "graph_edges": [],
            "anti_forensic_indicators": [],
            "graph_metrics": {
                "total_nodes": 0,
                "total_edges": 0,
                "storyline_count": 0,
                "compression_ratio": 0.0,
                "cross_source_bridge_edges": 0,
            },
        }

    df = enrich_dataframe_with_ontology(evidence_df).copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce", utc=True)
    df = df.dropna(subset=["timestamp"]).sort_values("timestamp", kind="stable").reset_index(drop=True)

    # Merge anomaly scores if available
    anomaly_map = {}
    if anomaly_df is not None and not anomaly_df.empty and "evidence_id" in anomaly_df.columns:
        for _, arow in anomaly_df.iterrows():
            eid = _clean(arow.get("evidence_id"))
            if eid:
                anomaly_map[eid] = {
                    "anomaly_score": float(arow.get("anomaly_score", 0.0)),
                    "anomaly_label": _clean(arow.get("anomaly_label", "Normal")),
                    "explanation_summary": _clean(arow.get("explanation_summary", "")),
                    "counterfactual_hint": _clean(arow.get("counterfactual_hint", "")),
                }

    anti_forensic = detect_anti_forensic_indicators(df)

    # Build node registry keyed by evidence_id
    nodes_by_id = {}
    for _, row in df.iterrows():
        eid = _clean(row.get("evidence_id"))
        if not eid:
            continue
        anom = anomaly_map.get(eid, {})
        fname = _clean(row.get("filename")) or _clean(row.get("file_path")) or _clean(row.get("name"))
        nodes_by_id[eid] = {
            "id": eid,
            "timestamp": row["timestamp"].isoformat(),
            "_ts": row["timestamp"],
            "source": _clean(row.get("source")),
            "event_type": _clean(row.get("event_type")),
            "forensic_role": _clean(row.get("forensic_role")),
            "mitre_tactic": _clean(row.get("mitre_tactic")),
            "role_salience": float(row.get("role_salience", 0.35)),
            "canonical_event_id": _clean(row.get("canonical_event_id")),
            "artifact_flags": row.get("artifact_flags") or [],
            "user_sid": _clean(row.get("user_sid")),
            "pid": _clean(row.get("execution_process_id")),
            "computer_name": _clean(row.get("computer_name")),
            "inode": _clean(row.get("inode")),
            "artifact_label": fname or _clean(row.get("event_type")),
            "anomaly_score": anom.get("anomaly_score", 0.0),
            "anomaly_label": anom.get("anomaly_label", "Normal"),
            "explanation_summary": anom.get("explanation_summary", ""),
            "counterfactual_hint": anom.get("counterfactual_hint", ""),
        }

    edges = []
    seen_edges = set()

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

    # 2. Edges from Top Hawkes Semantic Cross-Source Correlations
    sorted_corrs = sorted(
        correlations,
        key=lambda c: -float(c.get("semantic_bridge_score", 0.0)),
    )
    for corr in sorted_corrs[:160]:
        score = float(corr.get("semantic_bridge_score", 0.3))
        if score < 0.28 and not corr.get("matched_entities"):
            continue
        ev_list = corr.get("events") or []
        if len(ev_list) >= 2:
            e1 = ev_list[0].get("evidence_id")
            e2 = ev_list[1].get("evidence_id")
            if e1 in nodes_by_id and e2 in nodes_by_id:
                if nodes_by_id[e1]["_ts"] <= nodes_by_id[e2]["_ts"]:
                    src, dst = e1, e2
                else:
                    src, dst = e2, e1
                add_edge(
                    src,
                    dst,
                    "SEMANTIC_CROSS_BRIDGE",
                    max(0.35, score),
                    corr.get("bridge_type", "Cross-Source Bridge"),
                )

    # 3. Shadow Copy vs Live NTFS Divergence Edges
    ntfs_nodes = [n for n in nodes_by_id.values() if "NTFS" in n["source"]]
    norm_groups = defaultdict(list)
    for n in ntfs_nodes:
        raw_name = n["artifact_label"].lower()
        if raw_name:
            norm_name = raw_name.replace("vss1:", "").replace("vss2:", "").strip()
            norm_groups[norm_name].append(n)
    for norm_name, grp in norm_groups.items():
        vss = [g for g in grp if "VSS_SHADOW_COPY" in g["artifact_flags"]]
        live = [g for g in grp if "VSS_SHADOW_COPY" not in g["artifact_flags"]]
        for vn in vss[:3]:
            for ln in live[:3]:
                add_edge(vn["id"], ln["id"], "SHADOW_DIVERGENCE", 0.88, f"VSS vs Live ({norm_name[:28]})")

    # 4. Multi-Hop Windows Causal & Entity Coherence Edges within tight window
    window_delta = pd.Timedelta(minutes=time_window_minutes)
    salient_nodes = sorted(
        [
            n for n in nodes_by_id.values()
            if n["role_salience"] >= 0.55 or n["anomaly_label"] == "Anomaly"
        ],
        key=lambda x: x["_ts"],
    )
    for i in range(len(salient_nodes)):
        ni = salient_nodes[i]
        for j in range(i + 1, min(i + 20, len(salient_nodes))):
            nj = salient_nodes[j]
            dt = (nj["_ts"] - ni["_ts"]).total_seconds() / 60.0
            if dt > time_window_minutes:
                break
            # Shared non-trivial User SID or non-system PID
            if ni["user_sid"] and ni["user_sid"] == nj["user_sid"]:
                add_edge(ni["id"], nj["id"], "ENTITY_COHERENCE", 0.85, f"Shared SID ({ni['user_sid'][-8:]})")
            elif ni["pid"] and ni["pid"] == nj["pid"] and ni["pid"] not in ("4", "4.0", "0", "0.0"):
                if dt <= 2.0:
                    add_edge(ni["id"], nj["id"], "ENTITY_COHERENCE", 0.72, f"Shared PID ({ni['pid']})")

            # Multi-hop account/privilege transition chains (e.g., 4720->4722->4724->4728->4732->4738)
            account_chain = {"4720", "4722", "4724", "4728", "4732", "4738"}
            if (
                ni["canonical_event_id"] in account_chain
                and nj["canonical_event_id"] in account_chain
                and ni["canonical_event_id"] != nj["canonical_event_id"]
                and dt <= 3.0
            ):
                add_edge(
                    ni["id"],
                    nj["id"],
                    "CAUSAL_SEQUENCE",
                    0.90,
                    f"Account Lifecycle ({ni['canonical_event_id']}->{nj['canonical_event_id']})",
                )
            elif (
                ni["canonical_event_id"] == "4624"
                and nj["canonical_event_id"] == "4672"
                and dt <= 1.0
            ):
                add_edge(
                    ni["id"],
                    nj["id"],
                    "CAUSAL_SEQUENCE",
                    0.86,
                    "Logon -> Special Privilege (4624->4672)",
                )
            elif (
                ni["canonical_event_id"] == "4616"
                and dt <= 2.0
            ):
                add_edge(
                    ni["id"],
                    nj["id"],
                    "CAUSAL_SEQUENCE",
                    0.89,
                    "Clock Shift Window (4616)",
                )

    # Filter active nodes (participating in at least one edge)
    active_ids = set()
    for e in edges:
        active_ids.add(e["source"])
        active_ids.add(e["target"])

    pagerank = _compute_weighted_pagerank(list(active_ids), edges)

    # Connected components via BFS to synthesize Storylines
    adj_undirected = defaultdict(list)
    for e in edges:
        adj_undirected[e["source"]].append((e["target"], e))
        adj_undirected[e["target"]].append((e["source"], e))

    visited = set()
    raw_components = []
    for nid in active_ids:
        if nid in visited:
            continue
        queue = [nid]
        comp_nodes = []
        comp_edges = []
        seen_comp_edges = set()
        visited.add(nid)
        while queue:
            curr = queue.pop(0)
            comp_nodes.append(curr)
            for nbr, edge_obj in adj_undirected[curr]:
                ekey = (edge_obj["source"], edge_obj["target"], edge_obj["edge_type"])
                if ekey not in seen_comp_edges:
                    seen_comp_edges.add(ekey)
                    comp_edges.append(edge_obj)
                if nbr not in visited:
                    visited.add(nbr)
                    queue.append(nbr)
        if len(comp_nodes) >= 2:
            raw_components.append((comp_nodes, comp_edges))

    # Split overly large components (>18 nodes) into temporal sub-episodes
    # while keeping smaller components intact
    episodes = []
    for comp_nodes, comp_edges in raw_components:
        if len(comp_nodes) <= 18:
            episodes.append((comp_nodes, comp_edges))
        else:
            sorted_nids = sorted(comp_nodes, key=lambda x: nodes_by_id[x]["_ts"])
            chunk_size = 14
            for start in range(0, len(sorted_nids), chunk_size):
                sub_set = set(sorted_nids[start:start + chunk_size])
                sub_edges = [
                    e for e in comp_edges
                    if e["source"] in sub_set and e["target"] in sub_set
                ]
                if len(sub_set) >= 2 and sub_edges:
                    episodes.append((list(sub_set), sub_edges))

    # Score and rank storylines
    storylines = []
    for comp_nodes, comp_edges in episodes:
        node_objs = sorted(
            [nodes_by_id[nid] for nid in comp_nodes],
            key=lambda x: x["_ts"],
        )
        sources = sorted({n["source"] for n in node_objs})
        edge_types = {e["edge_type"] for e in comp_edges}
        salience_mean = sum(n["role_salience"] for n in node_objs) / len(node_objs)
        anomaly_hits = sum(1 for n in node_objs if n["anomaly_label"] == "Anomaly")
        cross_source_bonus = 0.22 if len(sources) >= 2 else 0.0
        causal_bonus = 0.18 if "CAUSAL_SEQUENCE" in edge_types else 0.0
        shadow_bonus = 0.15 if "SHADOW_DIVERGENCE" in edge_types else 0.0
        anomaly_bonus = min(0.20, 0.07 * anomaly_hits)

        storyline_score = round(
            min(
                1.0,
                0.42 * salience_mean
                + cross_source_bonus
                + causal_bonus
                + shadow_bonus
                + anomaly_bonus
                + min(0.12, 0.015 * len(comp_nodes)),
            ),
            4,
        )

        # Check whether identity can be verified across all nodes
        sids = {n["user_sid"] for n in node_objs if n["user_sid"]}
        identity_supported = len(sids) == 1 and all(n["user_sid"] for n in node_objs)

        multi_hop_edges = [e for e in comp_edges if e["edge_type"] == "CAUSAL_SEQUENCE"]
        hypotheses = _build_dual_hypotheses(node_objs, edge_types, multi_hop_edges)

        start_ts = node_objs[0]["_ts"]
        end_ts = node_objs[-1]["_ts"]
        span_minutes = round((end_ts - start_ts).total_seconds() / 60.0, 2)

        tactics = []
        for n in node_objs:
            if n["mitre_tactic"] not in tactics:
                tactics.append(n["mitre_tactic"])

        timeline_steps = []
        for idx_n, n in enumerate(node_objs):
            delta_sec = (
                round((n["_ts"] - node_objs[idx_n - 1]["_ts"]).total_seconds(), 1)
                if idx_n > 0
                else 0.0
            )
            linked_labels = [
                e["label"] for e in comp_edges
                if e["source"] == n["id"] or e["target"] == n["id"]
            ]
            match_reason = linked_labels[0] if linked_labels else f"+{delta_sec}s temporal window"
            timeline_steps.append({
                "step_index": idx_n + 1,
                "evidence_id": n["id"],
                "timestamp": n["timestamp"],
                "delta_seconds": delta_sec,
                "source": n["source"],
                "event_type": n["event_type"],
                "forensic_role": n["forensic_role"],
                "mitre_tactic": n["mitre_tactic"],
                "artifact_label": n["artifact_label"],
                "match_reason": match_reason,
                "pagerank": pagerank.get(n["id"], 0.0),
                "anomaly_label": n["anomaly_label"],
                "anomaly_score": round(n["anomaly_score"], 4),
            })

        storylines.append({
            "storyline_score": storyline_score,
            "storyline_title": hypotheses["storyline_title"],
            "investigative_hypothesis": hypotheses["investigative_hypothesis"],
            "benign_counter_hypothesis": hypotheses["benign_counter_hypothesis"],
            "verification_checklist": hypotheses["verification_checklist"],
            "node_count": len(node_objs),
            "edge_count": len(comp_edges),
            "sources": sources,
            "cross_source": len(sources) >= 2,
            "edge_types": sorted(edge_types),
            "tactics": tactics[:5],
            "anomaly_count": anomaly_hits,
            "start_time": start_ts.isoformat(),
            "end_time": end_ts.isoformat(),
            "span_minutes": span_minutes,
            "identity_verified": False,
            "identity_attribute_supported": identity_supported,
            "timeline_steps": timeline_steps,
            "edges": comp_edges,
        })

    storylines.sort(key=lambda s: (-s["storyline_score"], -s["node_count"]))
    storylines = storylines[:max_storylines]
    for idx, sl in enumerate(storylines, start=1):
        sl["storyline_id"] = f"NT-STORY-{idx:03d}"

    # Build compact visualization graph centered on top storylines
    vis_node_ids = []
    vis_set = set()
    for sl in storylines:
        for step in sl["timeline_steps"]:
            if step["evidence_id"] not in vis_set and len(vis_node_ids) < max_graph_nodes:
                vis_set.add(step["evidence_id"])
                vis_node_ids.append(step["evidence_id"])

    vis_nodes = []
    for nid in vis_node_ids:
        n = nodes_by_id[nid]
        vis_nodes.append({
            "id": nid,
            "label": f"{n['canonical_event_id']} · {n['artifact_label'][:26]}",
            "source": n["source"],
            "event_type": n["event_type"],
            "forensic_role": n["forensic_role"],
            "timestamp": n["timestamp"],
            "salience": round(n["role_salience"], 3),
            "pagerank": pagerank.get(nid, 0.0),
            "anomaly_label": n["anomaly_label"],
            "anomaly_score": round(n["anomaly_score"], 4),
        })

    vis_edges = [
        e for e in edges
        if e["source"] in vis_set and e["target"] in vis_set
    ]

    cross_bridge_count = sum(1 for e in edges if e["edge_type"] == "SEMANTIC_CROSS_BRIDGE")
    raw_pair_count = max(1, len(correlations))
    compression_ratio = round(
        len(correlations) / max(1, len(storylines)),
        2,
    ) if storylines else 0.0

    return {
        "storylines": storylines,
        "graph_nodes": vis_nodes,
        "graph_edges": vis_edges,
        "anti_forensic_indicators": anti_forensic,
        "graph_metrics": {
            "total_nodes": len(active_ids),
            "total_edges": len(edges),
            "storyline_count": len(storylines),
            "compression_ratio": compression_ratio,
            "cross_source_bridge_edges": cross_bridge_count,
            "shadow_divergence_edges": sum(1 for e in edges if e["edge_type"] == "SHADOW_DIVERGENCE"),
            "causal_sequence_edges": sum(1 for e in edges if e["edge_type"] == "CAUSAL_SEQUENCE"),
            "visualized_nodes": len(vis_nodes),
            "visualized_edges": len(vis_edges),
            "raw_correlation_count": raw_pair_count,
        },
    }
```

### `modules/anomaly_detection.py` — Contextual Tri-Model Anomaly Ensemble & Counterfactual XAI

```python
import math
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import RobustScaler

from modules.forensic_ontology import enrich_dataframe_with_ontology


MINIMUM_RECORDS = 20
MODEL_NAME = "Contextual Tri-Model Ensemble (IF + LOF + Robust MAD)"
MODEL_VERSION = "NexusTrace-X CXAI-3.0"

FEATURE_COLUMNS = [
    "hour_sin",
    "hour_cos",
    "weekday_sin",
    "weekday_cos",
    "source_frequency_log",
    "event_frequency_log",
    "event_self_information",
    "description_length_log",
    "local_burst_density_log",
    "inter_arrival_log",
    "local_window_entropy",
    "cross_source_proximity",
    "forensic_role_risk",
]

FEATURE_LABELS = {
    "hour_sin": "Time-of-day phase (sin)",
    "hour_cos": "Time-of-day phase (cos)",
    "weekday_sin": "Day-of-week phase (sin)",
    "weekday_cos": "Day-of-week phase (cos)",
    "source_frequency_log": "Source rarity",
    "event_frequency_log": "Event-type rarity",
    "event_self_information": "Event surprise (bits)",
    "description_length_log": "Description structure",
    "local_burst_density_log": "Local 30s burst density",
    "inter_arrival_log": "Inter-arrival gap",
    "local_window_entropy": "Neighborhood Shannon entropy",
    "cross_source_proximity": "Cross-source temporal coupling",
    "forensic_role_risk": "Forensic ontology salience",
}


def _shannon_entropy(labels):
    """Compute Shannon entropy (in bits) of a sequence of categorical labels."""
    n = len(labels)
    if n <= 1:
        return 0.0
    _, counts = np.unique(labels, return_counts=True)
    probs = counts / float(n)
    return float(-np.sum(probs * np.log2(probs + 1e-12)))


def _minmax(arr):
    arr = np.asarray(arr, dtype=float)
    lo = float(np.min(arr))
    hi = float(np.max(arr))
    if hi - lo < 1e-12:
        return np.zeros_like(arr)
    return (arr - lo) / (hi - lo)


def _build_counterfactual_hint(top_drivers, row_features):
    """Generate a human-readable counterfactual normalization hint from top feature drivers."""
    if not top_drivers:
        return "Record lies near the statistical baseline across contextual features."

    primary = top_drivers[0]["feature"]
    if primary == "forensic_role_risk":
        return (
            "Score would drop toward normal if this record belonged to routine telemetry "
            "rather than a high-salience forensic role (e.g., privilege, clock, or unallocated artifact)."
        )
    if primary in ("local_burst_density_log", "inter_arrival_log"):
        return (
            "Score would normalize if surrounding ±30s event density matched the dataset median "
            "or inter-arrival spacing increased."
        )
    if primary in ("event_self_information", "event_frequency_log", "source_frequency_log"):
        return (
            "Score would normalize if this event category appeared at baseline frequency "
            "rather than representing a rare occurrence in the log."
        )
    if primary == "local_window_entropy":
        return (
            "Score would normalize if the ±10-event neighborhood exhibited typical event-type "
            "diversity rather than an abrupt diversity spike or repetitive burst."
        )
    if primary == "cross_source_proximity":
        return (
            "Score would normalize if this artifact occurred independently rather than tightly "
            "coupled with a cross-source event."
        )
    return (
        f"Score would approach normal baseline if '{FEATURE_LABELS.get(primary, primary)}' "
        f"(currently {row_features.get(primary, 0.0):.2f}) aligned with the dataset median."
    )


def detect_anomalies(
    df,
    contamination=0.10,
    min_records=MINIMUM_RECORDS,
):
    """
    Detect unusual and contextually salient forensic event patterns using a
    Multi-Scale Contextual Tri-Model Ensemble (Isolation Forest + LOF + Robust MAD)
    with exact marginal feature attribution and counterfactual explanations.

    Higher anomaly scores indicate greater model-detected unusualness and
    contextual salience. Scores are not probabilities of malicious activity.

    Returns the original records (plus ontology & XAI columns) with:
        - anomaly_label
        - anomaly_score
        - model_decision_score
        - anomaly_rank
        - top_drivers
        - explanation_summary
        - counterfactual_hint

    Model configuration and timeline entropy profile are stored in DataFrame.attrs.
    """

    # --------------------------------------------------
    # 1. Validate input
    # --------------------------------------------------

    if not isinstance(df, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame.")

    if df.empty:
        raise ValueError("No evidence records were provided.")

    if not isinstance(min_records, int) or min_records < 2:
        raise ValueError("min_records must be an integer of at least 2.")

    if len(df) < min_records:
        raise ValueError(
            f"At least {min_records} evidence records are required "
            "for initial anomaly detection."
        )

    if (
        not isinstance(contamination, (int, float))
        or not np.isfinite(contamination)
        or not 0 < contamination <= 0.5
    ):
        raise ValueError(
            "Contamination must be a number greater than 0 "
            "and less than or equal to 0.5."
        )

    required_columns = [
        "timestamp",
        "source",
        "event_type",
        "description",
    ]

    missing = [c for c in required_columns if c not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {missing}")

    # Preserve original row order index while sorting chronologically for context extraction
    result = enrich_dataframe_with_ontology(df).copy()
    result["_orig_pos"] = np.arange(len(result))

    # --------------------------------------------------
    # 2. Normalize input values for feature extraction
    # --------------------------------------------------

    timestamps = pd.to_datetime(
        result["timestamp"],
        errors="coerce",
        utc=True,
    )

    if timestamps.isna().any():
        raise ValueError("Invalid timestamps found in evidence records.")

    result["_ts_parsed"] = timestamps
    result = result.sort_values("_ts_parsed", kind="stable").reset_index(drop=True)
    timestamps = result["_ts_parsed"]

    sources = (
        result["source"]
        .astype("string")
        .fillna("unknown")
        .str.strip()
        .str.casefold()
        .replace("", "unknown")
    )

    event_types = (
        result["event_type"]
        .astype("string")
        .fillna("unknown")
        .str.strip()
        .str.casefold()
        .replace("", "unknown")
    )

    descriptions = result["description"].fillna("").astype(str)

    # --------------------------------------------------
    # 3. Extract cyclical time & frequency features
    # --------------------------------------------------

    hour_of_day = (
        timestamps.dt.hour
        + timestamps.dt.minute / 60.0
        + timestamps.dt.second / 3600.0
    )
    result["hour_sin"] = np.sin(2 * np.pi * hour_of_day / 24.0)
    result["hour_cos"] = np.cos(2 * np.pi * hour_of_day / 24.0)

    weekday_position = timestamps.dt.dayofweek + hour_of_day / 24.0
    result["weekday_sin"] = np.sin(2 * np.pi * weekday_position / 7.0)
    result["weekday_cos"] = np.cos(2 * np.pi * weekday_position / 7.0)

    n_total = float(len(result))
    source_counts = sources.value_counts()
    event_counts = event_types.value_counts()

    result["source_frequency_log"] = np.log1p(sources.map(source_counts).astype(float))
    result["event_frequency_log"] = np.log1p(event_types.map(event_counts).astype(float))

    # Information-theoretic self-information: -log2(P(event_type))
    event_probs = event_types.map(event_counts).astype(float) / n_total
    result["event_self_information"] = -np.log2(np.clip(event_probs, 1e-9, 1.0))

    result["description_length_log"] = np.log1p(descriptions.str.len().astype(float))

    # --------------------------------------------------
    # 4. Extract multi-scale contextual & entropy features
    # --------------------------------------------------

    ts_seconds = timestamps.astype("int64").to_numpy() / 1e9
    n = len(ts_seconds)

    # Local +/- 30s burst density via binary search
    left_idx = np.searchsorted(ts_seconds, ts_seconds - 30.0, side="left")
    right_idx = np.searchsorted(ts_seconds, ts_seconds + 30.0, side="right")
    burst_counts = np.maximum(0, (right_idx - left_idx) - 1)
    result["local_burst_density_log"] = np.log1p(burst_counts.astype(float))

    # Inter-arrival minimum gap to neighboring event
    gaps = np.zeros(n, dtype=float)
    if n > 1:
        diffs = np.diff(ts_seconds)
        gaps[0] = diffs[0]
        gaps[-1] = diffs[-1]
        if n > 2:
            gaps[1:-1] = np.minimum(diffs[:-1], diffs[1:])
    result["inter_arrival_log"] = np.log1p(np.maximum(0.0, gaps))

    # Local +/- 10-event Shannon entropy of event_types
    event_arr = event_types.to_numpy()
    window_radius = min(10, max(2, n // 10))
    entropies = np.zeros(n, dtype=float)
    for idx in range(n):
        lo = max(0, idx - window_radius)
        hi = min(n, idx + window_radius + 1)
        entropies[idx] = _shannon_entropy(event_arr[lo:hi])
    result["local_window_entropy"] = entropies

    # Nearest cross-source temporal coupling (exp(-dt/60))
    source_arr = sources.to_numpy()
    unique_sources = np.unique(source_arr)
    cross_prox = np.zeros(n, dtype=float)
    if len(unique_sources) >= 2:
        for src_val in unique_sources:
            other_times = ts_seconds[source_arr != src_val]
            if len(other_times) == 0:
                continue
            mask = source_arr == src_val
            src_times = ts_seconds[mask]
            pos = np.searchsorted(other_times, src_times)
            min_dt = np.full(len(src_times), np.inf)
            valid_right = pos < len(other_times)
            min_dt[valid_right] = np.minimum(
                min_dt[valid_right],
                np.abs(other_times[pos[valid_right]] - src_times[valid_right]),
            )
            valid_left = pos > 0
            min_dt[valid_left] = np.minimum(
                min_dt[valid_left],
                np.abs(other_times[pos[valid_left] - 1] - src_times[valid_left]),
            )
            cross_prox[mask] = np.exp(-min_dt / 60.0)
    result["cross_source_proximity"] = cross_prox

    # Forensic role salience from unified ontology
    result["forensic_role_risk"] = pd.to_numeric(
        result["role_salience"], errors="coerce"
    ).fillna(0.35).astype(float)

    # --------------------------------------------------
    # 5. Prepare scaled feature matrix
    # --------------------------------------------------

    X = result[FEATURE_COLUMNS].replace([np.inf, -np.inf], np.nan)
    if X.isna().any().any():
        raise ValueError("Invalid numerical feature values were generated.")

    X_values = X.to_numpy(dtype=float)
    scaler = RobustScaler()
    X_scaled = scaler.fit_transform(X_values)

    # --------------------------------------------------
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

    result["model_decision_score"] = if_decision
    result["if_component_score"] = np.round(if_norm, 4)
    result["lof_component_score"] = np.round(lof_norm, 4)
    result["mad_component_score"] = np.round(mad_norm, 4)
    result["anomaly_score"] = np.round(ensemble_score, 4)
    result["anomaly_label"] = [
        "Anomaly" if idx in flagged_indices else "Normal"
        for idx in range(n)
    ]

    result["anomaly_rank"] = (
        pd.Series(ensemble_score, index=result.index)
        .rank(ascending=False, method="first")
        .astype(int)
    )

    # --------------------------------------------------
    # 7. Exact Marginal Feature Attribution & Counterfactual XAI
    # --------------------------------------------------

    top_drivers_col = []
    explanation_col = []
    counterfactual_col = []

    for idx in range(n):
        row_contrib = weighted_dev[idx]
        total_c = float(np.sum(row_contrib)) + 1e-9
        top_feats_idx = np.argsort(-row_contrib)[:3]
        drivers = []
        row_feat_dict = {
            FEATURE_COLUMNS[f_i]: float(X_values[idx, f_i])
            for f_i in range(len(FEATURE_COLUMNS))
        }

        for f_i in top_feats_idx:
            fname = FEATURE_COLUMNS[f_i]
            pct = round(100.0 * float(row_contrib[f_i]) / total_c, 1)
            direction = "high" if z_matrix[idx, f_i] >= 0 else "low"
            drivers.append({
                "feature": fname,
                "label": FEATURE_LABELS.get(fname, fname),
                "contribution_pct": pct,
                "direction": direction,
                "value": round(float(X_values[idx, f_i]), 3),
            })

        top_drivers_col.append(drivers)

        if idx in flagged_indices:
            driver_text = "; ".join(
                f"{d['label']} ({d['direction']}, {d['contribution_pct']}%)"
                for d in drivers[:2]
            )
            role_name = str(result.iloc[idx].get("forensic_role", "SYSTEM_EVENT"))
            explanation_col.append(
                f"Flagged by Tri-Model Contextual Ensemble (score {ensemble_score[idx]:.3f}, role {role_name}). "
                f"Primary drivers: {driver_text}."
            )
            counterfactual_col.append(_build_counterfactual_hint(drivers, row_feat_dict))
        else:
            explanation_col.append("Within expected contextual baseline.")
            counterfactual_col.append("")

    result["top_drivers"] = top_drivers_col
    result["explanation_summary"] = explanation_col
    result["counterfactual_hint"] = counterfactual_col

    # Build compact timeline entropy & burst series (up to 48 bins) for dashboard visualization
    bins = min(48, max(6, n // 15))
    bin_indices = np.array_split(np.arange(n), bins)
    timeline_profile = []
    for b_idx in bin_indices:
        if len(b_idx) == 0:
            continue
        timeline_profile.append({
            "timestamp": timestamps.iloc[b_idx[0]].isoformat(),
            "event_count": int(len(b_idx)),
            "mean_entropy": round(float(np.mean(entropies[b_idx])), 3),
            "max_anomaly": round(float(np.max(ensemble_score[b_idx])), 4),
            "anomaly_hits": int(sum(1 for k in b_idx if k in flagged_indices)),
        })

    # --------------------------------------------------
    # 8. Store model information for the dashboard & paper metrics
    # --------------------------------------------------

    result.attrs["model_info"] = {
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,
        "learning_type": "Unsupervised Tri-Model Contextual Ensemble + XAI",
        "records_analyzed": len(result),
        "anomalies_detected": int(len(flagged_indices)),
        "contamination": float(contamination),
        "n_estimators": 200,
        "lof_neighbors": n_neighbors,
        "random_state": 42,
        "minimum_records": min_records,
        "features": FEATURE_COLUMNS.copy(),
        "timeline_profile": timeline_profile,
        "score_explanation": (
            "Calibrated fusion of Isolation Forest, Local Outlier Factor, "
            "and Robust MAD contextual deviations combined with Forensic Ontology salience. "
            "Scores represent contextual unusualness, not proof of malicious intent."
        ),
        "limitations": [
            "Frequency and entropy baselines are computed relative to the uploaded dataset.",
            "Description length does not perform deep NLP parsing of free-text logs.",
            "Anomaly results and counterfactual hints require human investigator verification.",
            "The model does not independently establish malicious intent or actor identity.",
        ],
    }

    result = result.drop(columns=["_orig_pos", "_ts_parsed"], errors="ignore")

    return result.sort_values(
        "anomaly_score",
        ascending=False,
    ).reset_index(drop=True)
```

### `modules/ai_forensic_copilot.py` — Markov Transitions, LSA Clustering, MLP & AI Copilot

```python
"""
NexusTrace-X AI Forensic Copilot & Multi-Paradigm ML Engine.

Combines three complementary AI models for digital forensic intelligence:
  1. First-Order Markov Behavioral Transition Model (detects improbable
     cross-event sequence transitions via Laplace-smoothed surprisal).
  2. Unsupervised NLP Semantic Clustering (TF-IDF + TruncatedSVD LSA +
     KMeans clustering with centroid-distance semantic outlier detection).
  3. Weakly Self-Trained Neural MLP Risk Scorer + Case-Grounded AI Copilot
     for executive briefing and interactive investigator Q&A.
"""

from collections import Counter, defaultdict
import math
import re

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler

from modules.forensic_ontology import enrich_dataframe_with_ontology


def _clean(val):
    if val is None:
        return ""
    try:
        if pd.isna(val):
            return ""
    except (TypeError, ValueError):
        pass
    s = str(val).strip()
    return "" if s.lower() in ("nan", "none", "null", "nat") else s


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

    # Deduplicate repetitive identical role-pair surprises while keeping highest priority
    records.sort(key=lambda r: (-r["priority_score"], r["delta_seconds"]))
    seen_pairs = set()
    diverse = []
    for r in records:
        key = (r["from_role"], r["to_role"], r["cross_source"])
        if key in seen_pairs and len(diverse) < top_k:
            continue
        seen_pairs.add(key)
        diverse.append(r)
        if len(diverse) >= top_k:
            break

    unique_pairs = sum(len(c) for c in trans_counts.values())
    return {
        "transitions": diverse,
        "mean_surprisal": round(float(np.mean(surprisals)) if surprisals else 0.0, 3),
        "unique_transitions": unique_pairs,
    }


def compute_semantic_clusters(df):
    """
    Cluster heterogeneous records in TF-IDF + TruncatedSVD latent semantic space
    and measure each record's distance to its behavioral cluster centroid.
    """
    if df is None or len(df) < 10:
        return {"clusters": [], "role_distribution": [], "neural_risk_summary": {}}

    work = df if "forensic_role" in df.columns else enrich_dataframe_with_ontology(df)
    work = work.copy().reset_index(drop=True)

    corpus = []
    for _, row in work.iterrows():
        text = " ".join([
            _clean(row.get("source")),
            _clean(row.get("event_type")),
            _clean(row.get("forensic_role")),
            _clean(row.get("mitre_tactic")),
            _clean(row.get("description")),
            _clean(row.get("filename")),
            _clean(row.get("source_name")),
        ])
        corpus.append(text.strip() or "system event")

    vectorizer = TfidfVectorizer(
        max_features=256,
        stop_words="english",
        token_pattern=r"(?u)\b[a-zA-Z0-9_\-\$]{2,}\b",
    )
    tfidf = vectorizer.fit_transform(corpus)
    n_samples, n_feats = tfidf.shape

    n_comp = min(12, max(2, min(n_samples - 1, n_feats - 1)))
    if n_feats >= 3 and n_samples >= 4:
        svd = TruncatedSVD(n_components=n_comp, random_state=42)
        emb = svd.fit_transform(tfidf)
    else:
        emb = tfidf.toarray()

    n_clusters = min(6, max(2, int(round(math.sqrt(n_samples / 20.0)))))
    n_clusters = min(n_clusters, n_samples)
    km = KMeans(n_clusters=n_clusters, n_init=10, random_state=42)
    labels = km.fit_predict(emb)

    # Distance from each sample to its assigned cluster centroid
    centroids = km.cluster_centers_
    dists = np.linalg.norm(emb - centroids[labels], axis=1)

    clusters = []
    for cid in range(n_clusters):
        mask = labels == cid
        sub = work.loc[mask]
        if sub.empty:
            continue
        top_roles = sub["forensic_role"].value_counts().head(2).index.tolist()
        top_sources = sub["source"].value_counts().head(2).index.tolist()
        mean_salience = float(pd.to_numeric(sub["role_salience"], errors="coerce").fillna(0.35).mean())
        sub_dists = dists[mask]
        clusters.append({
            "cluster_id": f"AI-CLUSTER-{cid + 1}",
            "size": int(mask.sum()),
            "pct": round(100.0 * float(mask.sum()) / len(work), 1),
            "dominant_roles": top_roles,
            "dominant_sources": top_sources,
            "mean_salience": round(mean_salience, 3),
            "semantic_dispersion": round(float(np.mean(sub_dists)), 3),
            "label": " / ".join(r.replace("_", " ").title() for r in top_roles[:2]),
        })
    clusters.sort(key=lambda c: (-c["mean_salience"], -c["size"]))

    # Role distribution summary for visualization
    role_counts = work["forensic_role"].value_counts().head(8)
    role_distribution = [
        {
            "role": str(role),
            "label": str(role).replace("_", " ").title(),
            "count": int(cnt),
            "pct": round(100.0 * int(cnt) / len(work), 1),
        }
        for role, cnt in role_counts.items()
    ]

    # Weakly self-trained Neural MLP Risk Scorer over LSA embeddings + salience
    neural_summary = _run_self_trained_mlp(work, emb, dists)

    return {
        "clusters": clusters,
        "role_distribution": role_distribution,
        "neural_risk_summary": neural_summary,
    }


def _run_self_trained_mlp(work, emb, centroid_dists):
    """
    Self-supervised Neural MLP (32->16) trained on high-confidence behavioral
    anchors (high-salience security/anti-forensic vs. routine telemetry) to
    estimate continuous neural forensic risk scores across all events.
    """
    salience = pd.to_numeric(work["role_salience"], errors="coerce").fillna(0.35).to_numpy()
    X_raw = np.column_stack([emb, centroid_dists, salience])
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X_raw)

    high_mask = salience >= 0.72
    low_mask = salience <= 0.36
    if high_mask.sum() >= 3 and low_mask.sum() >= 5:
        train_mask = high_mask | low_mask
        y_train = np.where(high_mask[train_mask], 1, 0)
        mlp = MLPClassifier(
            hidden_layer_sizes=(32, 16),
            max_iter=250,
            random_state=42,
        )
        mlp.fit(X_scaled[train_mask], y_train)
        probs = mlp.predict_proba(X_scaled)[:, 1]
        model_status = "Self-Trained Neural MLP (32x16)"
    else:
        # Calibrated sigmoid fallback when dataset lacks dual anchors
        z = (salience - 0.5) * 4.0 + (centroid_dists - np.mean(centroid_dists))
        probs = 1.0 / (1.0 + np.exp(-z))
        model_status = "Calibrated Semantic Sigmoid Fallback"

    high_risk_count = int((probs >= 0.70).sum())
    mean_risk = float(np.mean(probs))
    top_idx = np.argsort(-probs)[:5]
    top_neural_events = [
        {
            "evidence_id": _clean(work.iloc[i].get("evidence_id")),
            "event_type": _clean(work.iloc[i].get("event_type")),
            "forensic_role": _clean(work.iloc[i].get("forensic_role")),
            "neural_risk_prob": round(float(probs[i]), 4),
        }
        for i in top_idx
    ]
    return {
        "model_architecture": model_status,
        "high_risk_events": high_risk_count,
        "mean_neural_risk": round(mean_risk, 4),
        "top_neural_events": top_neural_events,
    }


def generate_ai_investigation_brief(
    records_count,
    storylines,
    anomalies,
    anti_forensic_indicators,
    markov_result,
    semantic_result,
):
    """Synthesize a concise, grounded AI Executive Forensic Brief from all models."""
    storylines = storylines or []
    anomalies = anomalies or []
    anti_forensic_indicators = anti_forensic_indicators or []
    transitions = (markov_result or {}).get("transitions", [])
    clusters = (semantic_result or {}).get("clusters", [])
    neural = (semantic_result or {}).get("neural_risk_summary", {})

    top_story = storylines[0] if storylines else None
    top_anom = anomalies[0] if anomalies else None
    top_trans = transitions[0] if transitions else None

    findings = []
    if top_story:
        findings.append(
            f"Priority Storyline {top_story.get('storyline_id')}: "
            f"{top_story.get('storyline_title')} "
            f"(score {top_story.get('storyline_score')}, {top_story.get('node_count')} linked events across "
            f"{', '.join(top_story.get('sources', []))})."
        )
    if anti_forensic_indicators:
        findings.append(
            f"Detected {len(anti_forensic_indicators)} anti-forensic / volume-divergence indicator(s), "
            f"led by {anti_forensic_indicators[0].get('indicator_type')}."
        )
    if top_trans:
        findings.append(
            f"Highest Markov sequence surprise ({top_trans['surprisal_bits']} bits): "
            f"{top_trans['from_role']} -> {top_trans['to_role']} "
            f"({'cross-source' if top_trans['cross_source'] else 'same-source'}, {top_trans['delta_seconds']}s gap)."
        )
    if top_anom:
        findings.append(
            f"Top XAI Anomaly: {top_anom.get('event_type')} ({top_anom.get('evidence_id')}, "
            f"ensemble score {top_anom.get('anomaly_score')})."
        )

    headline = (
        f"AI Forensic Synthesis across {records_count} records: "
        f"{len(clusters)} LSA behavioral clusters, "
        f"{neural.get('high_risk_events', 0)} high-risk neural alerts "
        f"({neural.get('model_architecture', 'MLP')}), and "
        f"{len(storylines)} provenance storylines."
    )

    return {
        "headline": headline,
        "key_findings": findings,
        "recommended_prompts": [
            "Summarize the top forensic storyline and benign alternatives",
            "What anti-forensic or shadow-copy signals were found?",
            "Explain the top AI anomaly and how to verify it",
            "Which Markov sequence transitions are most unusual?",
        ],
    }


def answer_copilot_query(case_data, query):
    """
    Answer an investigator's natural-language question strictly grounded in
    the analyzed case's computed artifacts (no hallucinated IDs or claims).
    """
    q = (query or "").strip().lower()
    if not q:
        return "Please enter an investigation question about the analyzed case."

    storylines = case_data.get("storylines", [])
    anomalies = case_data.get("anomalies", [])
    anti_forensic = case_data.get("anti_forensic_indicators", [])
    markov = case_data.get("markov_analysis", {})
    semantic = case_data.get("semantic_analysis", {})
    metrics = case_data.get("graph_metrics", {})

    if any(w in q for w in ("story", "incident", "attack", "chain", "top", "summary", "summarize")):
        if not storylines:
            return "No multi-artifact storylines were synthesized in this dataset."
        sl = storylines[0]
        checks = " | ".join(sl.get("verification_checklist", [])[:2])
        return (
            f"Top Storyline [{sl.get('storyline_id')}] '{sl.get('storyline_title')}' "
            f"(Score: {sl.get('storyline_score')}, Nodes: {sl.get('node_count')}, Span: {sl.get('span_minutes')} min). "
            f"Investigative Hypothesis: {sl.get('investigative_hypothesis')} "
            f"Benign Counter-Hypothesis: {sl.get('benign_counter_hypothesis')} "
            f"Next Checks: {checks}"
        )

    if any(w in q for w in ("anti", "clock", "4616", "shadow", "vss", "delete", "unalloc")):
        if not anti_forensic:
            return "No clock-modification (4616), unallocated NTFS, or VSS shadow-copy divergence signals were detected."
        items = "; ".join(
            f"{a['indicator_type']} ({a['evidence_id']} at {a['timestamp']})"
            for a in anti_forensic[:4]
        )
        return (
            f"Found {len(anti_forensic)} anti-forensic / volume-divergence signal(s): {items}. "
            f"Recommended action: compare NTFS $STANDARD_INFORMATION vs $FILE_NAME timestamps and verify W32Time events."
        )

    if any(w in q for w in ("anomal", "xai", "explain", "why", "flag", "score")):
        if not anomalies:
            return "No records were flagged as anomalies in the current run."
        a = anomalies[0]
        return (
            f"Top Flagged Anomaly: {a.get('event_type')} [{a.get('evidence_id')}] "
            f"(Ensemble Score: {a.get('anomaly_score')}, Role: {a.get('forensic_role')}). "
            f"Rationale: {a.get('explanation_summary')} "
            f"Counterfactual: {a.get('counterfactual_hint')}"
        )

    if any(w in q for w in ("markov", "sequence", "transition", "surpris")):
        trans = markov.get("transitions", [])
        if not trans:
            return "Insufficient sequential records to build Markov transition statistics."
        t0 = trans[0]
        return (
            f"Mean timeline Markov surprisal is {markov.get('mean_surprisal')} bits across "
            f"{markov.get('unique_transitions')} unique transitions. "
            f"Most unexpected jump: {t0['from_role']} ({t0['from_evidence_id']}) -> "
            f"{t0['to_role']} ({t0['to_evidence_id']}) with {t0['surprisal_bits']} bits of surprisal "
            f"({t0['delta_seconds']}s apart)."
        )

    if any(w in q for w in ("cluster", "nlp", "neural", "mlp", "bridge", "graph")):
        clusters = semantic.get("clusters", [])
        neural = semantic.get("neural_risk_summary", {})
        return (
            f"LSA + KMeans grouped {case_data.get('total_records')} records into {len(clusters)} behavioral clusters. "
            f"The {neural.get('model_architecture', 'Neural MLP')} flagged {neural.get('high_risk_events', 0)} "
            f"high-risk records (>=0.70 probability). Provenance Graph contains {metrics.get('total_nodes', 0)} active nodes, "
            f"{metrics.get('cross_source_bridge_edges', 0)} cross-source semantic bridges, and achieves "
            f"{metrics.get('compression_ratio', 0)}x alert compression."
        )

    # Default comprehensive answer
    return (
        f"Case '{case_data.get('dataset_name')}' ({case_data.get('total_records')} records): "
        f"{len(storylines)} provenance storylines, {len(anomalies)} XAI anomalies, "
        f"{len(anti_forensic)} anti-forensic indicators, and "
        f"{semantic.get('neural_risk_summary', {}).get('high_risk_events', 0)} high-risk neural alerts. "
        f"Ask specifically about storylines, anomalies, anti-forensic signals, Markov transitions, or clusters."
    )
```

### `modules/report_generator.py` — ReportLab Forensic PDF Investigation Report Generator

```python

from pathlib import Path
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    KeepTogether
)


# --------------------------------------------------
# NEXUSTRACE PDF INVESTIGATION REPORT GENERATOR
# --------------------------------------------------

DARK = colors.HexColor("#17231C")
GREEN = colors.HexColor("#527F60")
LIGHT_GREEN = colors.HexColor("#EAF2EC")
LIGHT_GREY = colors.HexColor("#F2F4F2")
MID_GREY = colors.HexColor("#66736A")
BORDER = colors.HexColor("#D8E0DA")


def _get_value(item, key, default="N/A"):
    """Safely retrieve a value from a dictionary or pandas row."""
    try:
        value = item.get(key, default)
        if value is None:
            return default

        if str(value).strip().lower() in ("", "nan", "none"):
            return default

        return value
    except Exception:
        return default


def _as_list(value):
    """Convert supported input data into a list of dictionaries."""
    if value is None:
        return []

    if hasattr(value, "to_dict"):
        try:
            return value.to_dict(orient="records")
        except TypeError:
            pass

    if isinstance(value, dict):
        return [value]

    try:
        return list(value)
    except TypeError:
        return []


def _safe_text(value):
    """Escape dynamic values before placing them in PDF paragraphs."""
    return escape(str(value))


def _make_table(data, widths=None):
    """Create consistently styled PDF tables."""
    table = Table(
        data,
        colWidths=widths,
        repeatRows=1,
        hAlign="LEFT"
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), DARK),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("LEADING", (0, 0), (-1, -1), 11),
        ("BACKGROUND", (0, 1), (-1, -1), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))

    return table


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
        "%d %B %Y, %H:%M UTC"
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=25,
        leading=31,
        textColor=DARK,
        alignment=TA_LEFT,
        spaceAfter=8
    ))

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        leading=16,
        textColor=MID_GREY,
        spaceAfter=15
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=14,
        leading=18,
        textColor=DARK,
        spaceBefore=15,
        spaceAfter=8
    ))

    if "Heading3" not in styles:
        styles.add(ParagraphStyle(
            name="Heading3",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=DARK,
            spaceBefore=10,
            spaceAfter=6
        ))

    styles.add(ParagraphStyle(
        name="ReportBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=14,
        textColor=DARK,
        spaceAfter=7
    ))

    styles.add(ParagraphStyle(
        name="SmallNote",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=MID_GREY
    ))

    styles.add(ParagraphStyle(
        name="CardValue",
        parent=styles["Normal"],
        fontName="Helvetica-Bold",
        fontSize=17,
        textColor=GREEN,
        alignment=TA_CENTER
    ))

    styles.add(ParagraphStyle(
        name="CardLabel",
        parent=styles["Normal"],
        fontSize=8,
        textColor=MID_GREY,
        alignment=TA_CENTER
    ))

    story = []

    # --------------------------------------------------
    # PAGE HEADER / FOOTER
    # --------------------------------------------------

    def page_decoration(canvas, doc):
        canvas.saveState()

        page_width, page_height = A4

        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.6)
        canvas.line(
            18 * mm,
            page_height - 15 * mm,
            page_width - 18 * mm,
            page_height - 15 * mm
        )

        canvas.setFont("Helvetica-Bold", 8)
        canvas.setFillColor(GREEN)
        canvas.drawString(
            18 * mm,
            page_height - 12 * mm,
            "NEXUSTRACE | FORENSIC INTELLIGENCE"
        )

        canvas.setStrokeColor(BORDER)
        canvas.line(
            18 * mm,
            14 * mm,
            page_width - 18 * mm,
            14 * mm
        )

        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(MID_GREY)
        canvas.drawString(
            18 * mm,
            9 * mm,
            "Confidential Investigation Report"
        )

        canvas.drawRightString(
            page_width - 18 * mm,
            9 * mm,
            f"Page {doc.page}"
        )

        canvas.restoreState()

    # --------------------------------------------------
    # COVER / REPORT INTRODUCTION
    # --------------------------------------------------

    story.append(Spacer(1, 18 * mm))

    story.append(Paragraph(
        "DIGITAL FORENSIC<br/>INVESTIGATION REPORT",
        styles["ReportTitle"]
    ))

    story.append(Paragraph(
        "Evidence Correlation, Incident Reconstruction "
        "and Machine-Learning Analysis",
        styles["ReportSubtitle"]
    ))

    story.append(Spacer(1, 8 * mm))

    metadata = [
        ["REPORT INFORMATION", "DETAILS"],
        ["Platform", "NexusTrace"],
        ["Dataset", _safe_text(dataset_name)],
        ["Generated", generated_at],
        ["Processing status", "Analysis completed"],
    ]

    story.append(_make_table(
        metadata,
        [55 * mm, 115 * mm]
    ))

    story.append(Spacer(1, 12 * mm))

    story.append(Paragraph(
        "1. INVESTIGATION OVERVIEW",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "This report presents the computational findings generated "
        "by NexusTrace from the uploaded digital forensic dataset. "
        "The platform processes event records, identifies candidate "
        "cross-source relationships, reconstructs configured event "
        "sequences and flags unusual records using machine learning.",
        styles["ReportBody"]
    ))

    # --------------------------------------------------
    # SUMMARY STATISTICS
    # --------------------------------------------------

    story.append(Paragraph(
        "Analysis Summary",
        styles["Heading3"]
    ))

    summary = [
        [
            Paragraph(
                f"<b>{record_count}</b><br/><font size='8'>Evidence Records</font>",
                styles["CardValue"]
            ),
            Paragraph(
                f"<b>{len(correlations)}</b><br/><font size='8'>Correlations</font>",
                styles["CardValue"]
            ),
            Paragraph(
                f"<b>{len(incidents)}</b><br/><font size='8'>Incident Patterns</font>",
                styles["CardValue"]
            ),
            Paragraph(
                f"<b>{len(anomalies)}</b><br/><font size='8'>Anomalies</font>",
                styles["CardValue"]
            )
        ]
    ]

    summary_table = Table(
        summary,
        colWidths=[42.5 * mm] * 4,
        rowHeights=[25 * mm]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREEN),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))

    story.append(summary_table)

    # --------------------------------------------------
    # DATASET INTEGRITY
    # --------------------------------------------------

    story.append(Paragraph(
        "2. DATASET AND INTEGRITY INFORMATION",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "A SHA-256 digest can be used to check whether the uploaded "
        "file has changed since its hash was calculated. It supports "
        "integrity verification but does not independently establish "
        "the authenticity or origin of the dataset.",
        styles["ReportBody"]
    ))

    integrity_data = [
        ["Property", "Value"],
        ["Dataset filename", _safe_text(dataset_name)],
        ["Processed records", str(record_count)],
        ["SHA-256", Paragraph(_safe_text(file_hash), styles["SmallNote"])],
    ]

    story.append(_make_table(
        integrity_data,
        [48 * mm, 122 * mm]
    ))

    # --------------------------------------------------
    # CORRELATION FINDINGS
    # --------------------------------------------------

    story.append(Paragraph(
        "3. CROSS-SOURCE CORRELATION FINDINGS",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"NexusTrace generated {len(correlations)} candidate "
        "relationships between records from different evidence "
        "sources. The engine uses timestamp proximity and checks "
        "available shared entity values.",
        styles["ReportBody"]
    ))

    story.append(Paragraph(
        "<b>Important:</b> Temporal proximity does not establish "
        "identity, causation or direct interaction between events. "
        "Candidates must be reviewed against the original records.",
        styles["ReportBody"]
    ))

    correlation_rows = [[
        "Candidate",
        "Sources",
        "Time Difference",
        "Matching Entities",
        "Status"
    ]]

    for item in correlations[:30]:
        sources = _get_value(item, "sources", [])
        if isinstance(sources, list):
            sources = " / ".join(map(str, sources))

        entities = _get_value(item, "matched_entities", {})
        if isinstance(entities, dict):
            entities = ", ".join(entities.keys()) or "None"

        correlation_rows.append([
            _safe_text(_get_value(item, "cluster_id")),
            Paragraph(_safe_text(sources), styles["SmallNote"]),
            _safe_text(
                str(_get_value(item, "time_difference_minutes")) + " min"
            ),
            Paragraph(_safe_text(entities), styles["SmallNote"]),
            Paragraph(_safe_text(_get_value(item, "status")), styles["SmallNote"])
        ])

    if len(correlation_rows) == 1:
        correlation_rows.append([
            "No candidates", "-", "-", "-", "-"
        ])

    story.append(_make_table(
        correlation_rows,
        [27 * mm, 39 * mm, 28 * mm, 38 * mm, 38 * mm]
    ))

    if len(correlations) > 30:
        story.append(Paragraph(
            f"Showing 30 of {len(correlations)} candidates. "
            "The remaining candidates are not included in this summary table.",
            styles["SmallNote"]
        ))

    # --------------------------------------------------
    # INCIDENT RECONSTRUCTION
    # --------------------------------------------------

    story.append(Paragraph(
        "4. INCIDENT RECONSTRUCTION",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"The reconstruction engine identified {len(incidents)} "
        "occurrences of configured event sequences within the "
        "specified time window.",
        styles["ReportBody"]
    ))

    verified_count = sum(
        bool(_get_value(item, "identity_verified", False))
        for item in incidents
    )

    incident_rows = [[
        "Pattern",
        "Event Sequence",
        "Time Difference",
        "Identity",
        "Status"
    ]]

    for item in incidents[:30]:
        sequence = _get_value(item, "event_sequence", [])
        if isinstance(sequence, list):
            sequence = " → ".join(map(str, sequence))

        incident_rows.append([
            Paragraph(_safe_text(_get_value(item, "incident_type")), styles["SmallNote"]),
            Paragraph(_safe_text(sequence), styles["SmallNote"]),
            _safe_text(
                str(_get_value(item, "time_difference_minutes")) + " min"
            ),
            (
                "Verified"
                if _get_value(item, "identity_verified", False)
                else "Not verified"
            ),
            Paragraph(_safe_text(
                _get_value(item, "investigation_status")
            ), styles["SmallNote"])
        ])

    if len(incident_rows) == 1:
        incident_rows.append([
            "No patterns", "-", "-", "-", "-"
        ])

    story.append(_make_table(
        incident_rows,
        [39 * mm, 51 * mm, 25 * mm, 25 * mm, 30 * mm]
    ))

    story.append(Spacer(1, 5 * mm))

    story.append(Paragraph(
        f"Identity-verified patterns: {verified_count}. "
        f"Patterns without verified identity: "
        f"{len(incidents) - verified_count}.",
        styles["ReportBody"]
    ))

    # --------------------------------------------------
    # ANOMALY DETECTION
    # --------------------------------------------------

    story.append(Paragraph(
        "5. MACHINE-LEARNING ANOMALY ANALYSIS",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        f"The anomaly detection component flagged {len(anomalies)} "
        "records for further examination. These records were identified "
        "as unusual by the configured machine-learning model.",
        styles["ReportBody"]
    ))

    story.append(Paragraph(
        "An anomaly score indicates relative unusualness under the "
        "model. It is not a probability of malicious activity and "
        "should not be interpreted as proof of an attack.",
        styles["ReportBody"]
    ))

    anomaly_rows = [[
        "Evidence ID",
        "Event Type",
        "Score",
        "XAI Explanation"
    ]]

    for item in anomalies[:30]:
        rationale = _get_value(item, "explanation_summary", _get_value(item, "anomaly_label"))
        anomaly_rows.append([
            Paragraph(_safe_text(_get_value(item, "evidence_id")), styles["SmallNote"]),
            Paragraph(_safe_text(_get_value(item, "event_type")), styles["SmallNote"]),
            _safe_text(_get_value(item, "anomaly_score")),
            Paragraph(_safe_text(rationale), styles["SmallNote"])
        ])

    if len(anomaly_rows) == 1:
        anomaly_rows.append([
            "No anomaly records", "-", "-", "-"
        ])

    story.append(_make_table(
        anomaly_rows,
        [36 * mm, 38 * mm, 18 * mm, 78 * mm]
    ))

    if model_info:
        story.append(Spacer(1, 5 * mm))

        story.append(Paragraph(
            "<b>Model information</b>",
            styles["ReportBody"]
        ))

        model_rows = [["Parameter", "Value"]]

        for key in [
            "name",
            "model_name",
            "version",
            "model_version",
            "learning_type",
            "records",
            "records_analyzed",
            "contamination",
            "n_estimators",
            "lof_neighbors",
            "random_state",
            "features"
        ]:
            if key in model_info:
                model_rows.append([
                    _safe_text(key.replace("_", " ").title()),
                    Paragraph(_safe_text(model_info[key]), styles["SmallNote"])
                ])

        if len(model_rows) > 1:
            story.append(_make_table(
                model_rows,
                [55 * mm, 115 * mm]
            ))

    # --------------------------------------------------
    # PROVENANCE GRAPH STORYLINES & DUAL HYPOTHESES
    # --------------------------------------------------

    if storylines or anti_forensic_indicators:
        story.append(Paragraph(
            "5B. PROVENANCE STORYLINES & DUAL-HYPOTHESIS REASONING",
            styles["SectionHeading"]
        ))

        if anti_forensic_indicators:
            story.append(Paragraph(
                f"Detected {len(anti_forensic_indicators)} anti-forensic or volume-divergence signal(s) "
                "(clock changes, unallocated NTFS entries, or live vs. shadow-copy pairings).",
                styles["ReportBody"]
            ))

        storyline_rows = [[
            "Storyline ID",
            "Title & Sources",
            "Score",
            "Investigative vs. Benign Hypothesis"
        ]]

        for sl in storylines[:12]:
            hyp_text = (
                f"<b>Hypothesis:</b> {_safe_text(_get_value(sl, 'investigative_hypothesis'))}<br/>"
                f"<b>Benign Alt:</b> {_safe_text(_get_value(sl, 'benign_counter_hypothesis'))}"
            )
            title_text = (
                f"<b>{_safe_text(_get_value(sl, 'storyline_title'))}</b><br/>"
                f"Nodes: {_safe_text(_get_value(sl, 'node_count'))} | "
                f"Sources: {_safe_text(', '.join(_get_value(sl, 'sources', [])))}"
            )
            storyline_rows.append([
                _safe_text(_get_value(sl, "storyline_id")),
                Paragraph(title_text, styles["SmallNote"]),
                _safe_text(_get_value(sl, "storyline_score")),
                Paragraph(hyp_text, styles["SmallNote"])
            ])

        if len(storyline_rows) > 1:
            story.append(_make_table(
                storyline_rows,
                [26 * mm, 48 * mm, 16 * mm, 80 * mm]
            ))

    # --------------------------------------------------
    # METHODOLOGY AND LIMITATIONS
    # --------------------------------------------------

    story.append(Paragraph(
        "6. METHODOLOGY AND LIMITATIONS",
        styles["SectionHeading"]
    ))

    limitations = [
        "The correlation engine identifies candidate relationships "
        "using configured temporal windows and available entity context.",

        "The incident reconstruction engine searches for predefined "
        "event sequences rather than proving that an incident occurred.",

        "Identity verification requires matching, non-empty User SID "
        "values in both events.",

        "The anomaly detection model identifies statistical unusualness "
        "and does not independently classify malicious intent.",

        "Findings depend on the completeness, accuracy and context of "
        "the uploaded dataset.",

        "All generated findings require investigator review and "
        "independent validation."
    ]

    for point in limitations:
        story.append(Paragraph(
            "• " + _safe_text(point),
            styles["ReportBody"]
        ))

    # --------------------------------------------------
    # CONCLUSION
    # --------------------------------------------------

    story.append(Paragraph(
        "7. INVESTIGATION CONCLUSION",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "NexusTrace successfully processed the supplied dataset and "
        "generated evidence records, candidate correlations, configured "
        "incident patterns and machine-learning anomaly candidates. "
        "The combined analysis provides an organized starting point "
        "for digital forensic examination.",
        styles["ReportBody"]
    ))

    story.append(Paragraph(
        "The generated results are investigative leads rather than "
        "final forensic conclusions. Further validation using original "
        "evidence, relevant metadata and investigator expertise is "
        "necessary before drawing conclusions.",
        styles["ReportBody"]
    ))

    story.append(Spacer(1, 10 * mm))

    closing = Table(
        [[
            Paragraph(
                "<b>NEXUSTRACE</b><br/>"
                "Digital Forensic Intelligence Platform<br/>"
                "<font size='8'>End of Investigation Report</font>",
                styles["ReportBody"]
            )
        ]],
        colWidths=[170 * mm]
    )

    closing.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT_GREEN),
        ("BOX", (0, 0), (-1, -1), 0.7, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 12),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
    ]))

    story.append(closing)

    # --------------------------------------------------
    # GENERATE PDF
    # --------------------------------------------------

    document = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=22 * mm,
        bottomMargin=22 * mm,
        title="NexusTrace Investigation Report",
        author="NexusTrace",
        subject="Digital Forensic Investigation"
    )

    document.build(
        story,
        onFirstPage=page_decoration,
        onLaterPages=page_decoration
    )

    return str(output_path)
```

### `modules/windows_event_normalizer.py` — Windows Event Log Normalizer

```python

import pandas as pd


# Windows Security Event ID mappings.
# These mappings identify event categories, not confirmed attacks.
EVENT_MAPPINGS = {
    "4624": {
        "event_type": "Successful Login",
        "description": "A Windows logon event was recorded."
    },
    "4625": {
        "event_type": "Failed Login",
        "description": "A Windows logon failure event was recorded."
    },
    "4634": {
        "event_type": "Logoff",
        "description": "A Windows logoff event was recorded."
    },
    "4648": {
        "event_type": "Explicit Credential Logon",
        "description": "A logon attempt using explicit credentials was recorded."
    },
    "4672": {
        "event_type": "Special Privilege Assignment",
        "description": "Special privileges were assigned to a logon."
    },
    "4720": {
        "event_type": "User Account Created",
        "description": "A user account creation event was recorded."
    },
    "4728": {
        "event_type": "Group Membership Changed",
        "description": (
            "A member was added to a security-enabled global group."
        )
    }
}


REQUIRED_COLUMNS = [
    "id",
    "timestamp",
    "event_id",
    "source_name",
    "channel",
    "computer_name"
]


def normalize_windows_events(df):
    """
    Convert Windows event-log records into NexusTrace's
    normalized evidence format.

    Original event identifiers and forensic context are preserved.
    Unmapped event IDs are retained as Windows events.
    """

    if df.empty:
        return pd.DataFrame()

    # Validate required columns.
    missing_columns = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required Windows event columns: {missing_columns}"
        )

    result = df.copy()

    # Preserve original event identifiers as strings.
    result["event_id"] = (
        result["event_id"]
        .astype("string")
        .str.strip()
    )

    # Parse mixed timestamp formats without assuming UTC.
    result["timestamp"] = pd.to_datetime(
        result["timestamp"],
        format="mixed",
        errors="coerce"
    )

    # Remove records with invalid timestamps or missing IDs.
    result = result.dropna(
        subset=["timestamp", "id", "event_id"]
    ).copy()

    result["id"] = (
        result["id"]
        .astype(str)
        .str.strip()
    )

    result = result[
        (result["id"] != "") &
        (result["event_id"] != "")
    ].copy()

    # Normalize event source and channel text.
    for column in ["source_name", "channel", "computer_name"]:
        result[column] = (
            result[column]
            .fillna("Unknown")
            .astype(str)
            .str.strip()
        )

    # Map known and unknown Windows event IDs.
    def get_event_mapping(event_id):
        return EVENT_MAPPINGS.get(
            event_id,
            {
                "event_type": f"Windows Event {event_id}",
                "description": (
                    f"Windows event ID {event_id} was recorded. "
                    "Further investigation may be required."
                )
            }
        )

    result["event_type"] = result["event_id"].map(
        lambda event_id: get_event_mapping(event_id)["event_type"]
    )

    result["description"] = result["event_id"].map(
        lambda event_id: get_event_mapping(event_id)["description"]
    )

    # Preserve the original dataset ID as the evidence identifier.
    result["evidence_id"] = "WIN-" + result["id"]

    # Identify the logical evidence source.
    result["source"] = "Windows Event Log"

    # Preserve the original event context.
    result["original_event_id"] = result["event_id"]

    # Retain available forensic context fields.
    normalized_columns = [
        "timestamp",
        "source",
        "event_type",
        "description",
        "evidence_id",
        "original_event_id",
        "source_name",
        "channel",
        "computer_name",
        "user_sid",
        "execution_process_id",
        "recovered"
    ]

    available_columns = [
        column for column in normalized_columns
        if column in result.columns
    ]

    return (
        result[available_columns]
        .sort_values("timestamp", kind="stable")
        .reset_index(drop=True)
    )
```

### `modules/ntfs_normalizer.py` — NTFS File-System Chunk Normalizer

```python

import os
import pandas as pd


REQUIRED_COLUMNS = [
    "id",
    "timestamp",
    "epochtime",
    "filename",
    "inode"
]

OPTIONAL_COLUMNS = [
    "datetime",
    "file_path",
    "name",
    "file_type",
    "file_size",
    "sha_256",
    "directory",
    "file_executable",
    "file_graphic",
    "file_documents",
    "lnk_shell_items",
    "usnjrnl",
    "NTFS_USN_change",
    "is_allocated"
]


def normalize_ntfs_chunk(df):
    """
    Normalize one chunk of NTFS forensic records.

    Original timestamps and metadata are preserved.
    Timestamp quality is flagged conservatively.
    """

    if df.empty:
        return pd.DataFrame()

    missing = [
        column for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing required NTFS columns: {missing}"
        )

    result = df.copy()

    # Preserve original timestamp information.
    result["original_timestamp"] = result["timestamp"]
    result["original_datetime"] = (
        result["datetime"]
        if "datetime" in result.columns
        else None
    )

    # Parse timestamp without assuming timezone.
    result["timestamp"] = pd.to_datetime(
        result["timestamp"],
        errors="coerce"
    )

    # Preserve the original epoch value.
    result["original_epoch"] = result["epochtime"]

    result["epochtime"] = pd.to_numeric(
        result["epochtime"],
        errors="coerce"
    )

    # Remove records without usable identifiers or timestamps.
    result["id"] = (
        result["id"].astype("string").str.strip()
    )

    result = result.dropna(
        subset=["id", "timestamp"]
    ).copy()

    result = result[result["id"] != ""].copy()

    if result.empty:
        return pd.DataFrame()

    # Identify suspected placeholder timestamps.
    placeholder = result["epochtime"].eq(1)

    result["timestamp_quality"] = "Parsed - Unverified"
    result.loc[
        placeholder,
        "timestamp_quality"
    ] = "Suspected Placeholder"

    result["timestamp_usable_for_correlation"] = (
        ~placeholder
    )

    # Keep event meaning conservative.
    result["event_type"] = "NTFS File-System Record"

    result["description"] = (
        "A timestamped NTFS forensic artefact was recorded. "
        "The timestamp meaning requires further investigation."
    )

    # Use original dataset identifiers as evidence identifiers.
    result["evidence_id"] = "NTFS-" + result["id"].astype(str)

    result["source"] = "NTFS File System"

    # Preserve useful original forensic fields.
    output_columns = [
        "timestamp",
        "original_timestamp",
        "original_datetime",
        "original_epoch",
        "timestamp_quality",
        "timestamp_usable_for_correlation",
        "source",
        "event_type",
        "description",
        "evidence_id",
        "id",
        "filename",
        "inode"
    ]

    output_columns.extend([
        column for column in OPTIONAL_COLUMNS
        if column in result.columns
        and column not in output_columns
    ])

    return (
        result[output_columns]
        .reset_index(drop=True)
    )


def normalize_ntfs_csv(
    input_path,
    output_path,
    chunksize=100000
):
    """
    Normalize a large NTFS CSV file in chunks.

    This avoids loading the entire dataset into memory.
    """

    if not os.path.exists(input_path):
        raise FileNotFoundError(
            f"Input file not found: {input_path}"
        )

    os.makedirs(
        os.path.dirname(output_path),
        exist_ok=True
    )

    if os.path.exists(output_path):
        os.remove(output_path)

    total_input = 0
    total_output = 0
    total_placeholders = 0
    first_chunk = True

    for chunk in pd.read_csv(
        input_path,
        chunksize=chunksize,
        low_memory=False
    ):
        total_input += len(chunk)

        normalized = normalize_ntfs_chunk(chunk)

        if normalized.empty:
            continue

        total_output += len(normalized)

        total_placeholders += int(
            (
                normalized["timestamp_quality"]
                == "Suspected Placeholder"
            ).sum()
        )

        normalized.to_csv(
            output_path,
            mode="w" if first_chunk else "a",
            header=first_chunk,
            index=False
        )

        first_chunk = False

    return {
        "input_records": total_input,
        "normalized_records": total_output,
        "excluded_records": total_input - total_output,
        "suspected_placeholder_timestamps": total_placeholders,
        "output_path": output_path
    }
```

### `templates/dashboard.html` — Dark-Mode Cyber SPA Frontend Template (Tailwind + Chart.js)

```html
<!DOCTYPE html>
<html lang="en" class="dark">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NexusTrace-X | Cyber Forensics Command</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
    <script>
        tailwind.config = {
            darkMode: 'class',
            theme: {
                extend: {
                    fontFamily: {
                        sans: ['Inter', 'system-ui', 'sans-serif'],
                        mono: ['JetBrains Mono', 'monospace'],
                    },
                    colors: {
                        obsidian: '#070b14',
                        panel: '#0f172a',
                    }
                }
            }
        }
    </script>
    <style>
        body {
            background-color: #070b14;
            background-image:
                radial-gradient(circle at 12% 8%, rgba(6, 182, 212, 0.10), transparent 35%),
                radial-gradient(circle at 88% 12%, rgba(139, 92, 246, 0.10), transparent 36%),
                linear-gradient(rgba(148, 163, 184, 0.035) 1px, transparent 1px),
                linear-gradient(90deg, rgba(148, 163, 184, 0.035) 1px, transparent 1px);
            background-size: 100% 100%, 100% 100%, 40px 40px, 40px 40px;
            color: #f1f5f9;
        }
        .glass-card {
            background: rgba(15, 23, 42, 0.78);
            backdrop-filter: blur(16px);
            border: 1px solid rgba(51, 65, 85, 0.72);
            box-shadow: 0 12px 32px rgba(2, 6, 23, 0.55);
        }
        .glass-card:hover {
            border-color: rgba(6, 182, 212, 0.35);
        }
        .nav-btn.active {
            background: linear-gradient(90deg, rgba(6, 182, 212, 0.16), rgba(139, 92, 246, 0.10));
            border-color: rgba(6, 182, 212, 0.45);
            color: #22d3ee;
            box-shadow: 0 0 18px rgba(6, 182, 212, 0.14);
        }
        .view-section {
            display: none;
            animation: fadeIn 0.2s ease-out;
        }
        .view-section.active {
            display: block;
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(4px); }
            to { opacity: 1; transform: translateY(0); }
        }
        /* Custom Cyber Scrollbar */
        ::-webkit-scrollbar { width: 7px; height: 7px; }
        ::-webkit-scrollbar-track { background: #070b14; }
        ::-webkit-scrollbar-thumb { background: #1e293b; border-radius: 99px; }
        ::-webkit-scrollbar-thumb:hover { background: #06b6d4; }
    </style>
</head>
<body class="font-sans antialiased min-h-screen flex overflow-x-hidden">

    <!-- PERSISTENT LEFT SIDEBAR -->
    <aside class="w-64 shrink-0 bg-[#080d1a]/95 border-r border-slate-800/80 flex flex-col justify-between sticky top-0 h-screen z-30 hidden md:flex">
        <div class="p-5">
            <!-- Brand -->
            <div class="flex items-center gap-3 mb-8">
                <div class="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-400 via-sky-500 to-violet-500 flex items-center justify-center text-slate-950 font-bold text-base shadow-[0_0_20px_rgba(6,182,212,0.45)]">
                    NX
                </div>
                <div>
                    <div class="font-bold tracking-wider text-slate-100 text-base">NEXUS<span class="text-cyan-400">TRACE</span></div>
                    <div class="font-mono text-[10px] tracking-widest text-slate-400">CYBER AI · v4.0</div>
                </div>
            </div>

            <!-- Navigation -->
            <div class="text-[10px] font-mono uppercase tracking-widest text-slate-500 px-3 mb-2">Workspace</div>
            <nav class="space-y-1.5" id="sidebar-nav">
                <button type="button" data-view="overview" class="nav-btn active w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl border border-transparent text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-cyan-300 transition-all">
                    <span class="flex items-center gap-3">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M3 13h8V3H3v10zm0 8h8v-6H3v6zm10 0h8V11h-8v10zm0-18v6h8V3h-8z"/></svg>
                        Overview
                    </span>
                    <span class="w-1.5 h-1.5 rounded-full bg-cyan-400"></span>
                </button>

                <button type="button" data-view="storyline" class="nav-btn w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl border border-transparent text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-cyan-300 transition-all">
                    <span class="flex items-center gap-3">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
                        Incident Storyline
                    </span>
                    <span id="nav-count-storylines" class="font-mono text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300">0</span>
                </button>

                <button type="button" data-view="records" class="nav-btn w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl border border-transparent text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-cyan-300 transition-all">
                    <span class="flex items-center gap-3">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M4 6h16M4 12h16M4 18h10"/></svg>
                        Record Processing
                    </span>
                    <span id="nav-count-records" class="font-mono text-[11px] px-2 py-0.5 rounded-full bg-slate-800 text-slate-300">0</span>
                </button>

                <button type="button" data-view="analytics" class="nav-btn w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl border border-transparent text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-cyan-300 transition-all">
                    <span class="flex items-center gap-3">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M3 3v18h18M7 15l4-4 4 3 5-6"/></svg>
                        Analytics &amp; Graphs
                    </span>
                    <span class="font-mono text-[11px] px-2 py-0.5 rounded-full bg-violet-500/15 text-violet-300">3</span>
                </button>

                <button type="button" data-view="anomalies" class="nav-btn w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl border border-transparent text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-cyan-300 transition-all">
                    <span class="flex items-center gap-3">
                        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/></svg>
                        Anomaly Detection
                    </span>
                    <span id="nav-count-anomalies" class="font-mono text-[11px] px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300">0</span>
                </button>
            </nav>

            <!-- Quick Research Tools -->
            <div class="text-[10px] font-mono uppercase tracking-widest text-slate-500 px-3 mt-8 mb-2">Intelligence</div>
            <div class="space-y-1.5">
                <button type="button" id="btn-open-storylines" class="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-violet-300 transition-all">
                    <svg class="w-4 h-4 text-violet-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>
                    Provenance Storylines
                </button>
                <button type="button" id="btn-open-copilot" class="w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium text-slate-300 hover:bg-slate-800/60 hover:text-cyan-300 transition-all">
                    <svg class="w-4 h-4 text-cyan-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M8 10h.01M12 10h.01M16 10h.01M9 16H5a2 2 0 01-2-2V6a2 2 0 012-2h14a2 2 0 012 2v8a2 2 0 01-2 2h-5l-5 5v-5z"/></svg>
                    AI Forensic Copilot
                </button>
            </div>
        </div>

        <!-- Bottom Telemetry Status -->
        <div class="p-4 m-4 rounded-xl bg-slate-900/80 border border-slate-800">
            <div class="flex items-center justify-between text-xs mb-1.5">
                <span class="text-slate-400">Active Case</span>
                <span class="flex items-center gap-1.5 text-emerald-400 font-mono text-[11px]">
                    <span class="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span> ONLINE
                </span>
            </div>
            <div id="sidebar-case-name" class="font-mono text-xs text-cyan-300 truncate">—</div>
            <div id="sidebar-case-id" class="font-mono text-[10px] text-slate-500 mt-0.5">ID: —</div>
        </div>
    </aside>

    <!-- MAIN CONTENT SHELL -->
    <div class="flex-1 flex flex-col min-w-0">

        <!-- TOP COMMAND BAR -->
        <header class="h-16 px-6 border-b border-slate-800/80 bg-[#080d1a]/90 backdrop-blur-xl sticky top-0 z-20 flex items-center justify-between gap-4">
            <div class="flex items-center gap-3">
                <!-- Mobile View Switcher -->
                <select id="mobile-view-select" class="md:hidden bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs text-slate-200">
                    <option value="overview">Overview</option>
                    <option value="storyline">Incident Storyline</option>
                    <option value="records">Record Processing</option>
                    <option value="analytics">Analytics &amp; Graphs</option>
                    <option value="anomalies">Anomaly Detection</option>
                </select>
                <div class="hidden sm:flex items-center gap-2 text-xs font-mono text-slate-400">
                    <span class="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/25 text-cyan-300">SHA-256 VERIFIED</span>
                    <span id="topbar-dataset-label" class="text-slate-300 truncate max-w-[260px]">Loading dataset...</span>
                </div>
            </div>

            <div class="flex items-center gap-2.5">
                <!-- Interactive Toggle -->
                <label class="hidden lg:inline-flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900/80 border border-slate-800 text-xs text-slate-300 cursor-pointer select-none">
                    <input type="checkbox" id="toggle-auto-correlate" checked class="sr-only peer">
                    <span class="w-7 h-4 bg-slate-700 rounded-full relative transition peer-checked:bg-cyan-500 after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-3 after:h-3 after:bg-white after:rounded-full after:transition-all peer-checked:after:translate-x-3"></span>
                    <span>Hawkes Bridge</span>
                </label>

                <a id="btn-view-pdf" href="#" target="_blank" class="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition">
                    <svg class="w-3.5 h-3.5 text-cyan-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/><path stroke-linecap="round" stroke-linejoin="round" d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"/></svg>
                    View PDF
                </a>

                <a id="btn-download-pdf" href="#" class="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition">
                    <svg class="w-3.5 h-3.5 text-emerald-400" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4"/></svg>
                    PDF
                </a>

                <button type="button" id="btn-open-ingest" class="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-gradient-to-r from-cyan-500 via-sky-500 to-violet-600 hover:brightness-110 text-white text-xs font-semibold shadow-[0_0_20px_rgba(6,182,212,0.35)] transition cursor-pointer">
                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2.2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12"/></svg>
                    Ingest CSV / Run Scan
                </button>
            </div>
        </header>

        <!-- LIVE PROGRESS BAR (VISIBLE DURING SCAN) -->
        <div id="scan-progress-bar" class="hidden px-6 py-3 bg-slate-900/95 border-b border-cyan-500/30">
            <div class="flex items-center justify-between text-xs font-mono mb-1.5">
                <span id="scan-stage-label" class="text-cyan-300">Initializing pipeline...</span>
                <span id="scan-pct-label" class="text-slate-300">0%</span>
            </div>
            <div class="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden">
                <div id="scan-progress-fill" class="h-full bg-gradient-to-r from-cyan-400 to-violet-500 transition-all duration-300" style="width:0%"></div>
            </div>
        </div>

        <!-- WORKSPACE CONTENT -->
        <main class="p-6 max-w-[1440px] w-full mx-auto space-y-6">

            <!-- GLOBAL ALERT BANNER -->
            <div id="global-alert-banner" class="hidden px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3">
                <span id="global-alert-text"></span>
                <button type="button" onclick="document.getElementById('global-alert-banner').classList.add('hidden')" class="text-slate-400 hover:text-white cursor-pointer">✕</button>
            </div>

            <!-- ===================================================
                 SECTION 1: OVERVIEW DASHBOARD
                 =================================================== -->
            <section id="view-overview" class="view-section active space-y-6">
                <div class="flex items-center justify-between flex-wrap gap-3">
                    <div>
                        <h1 class="text-xl font-bold text-slate-100 tracking-tight">Security Telemetry Overview</h1>
                        <p class="text-xs text-slate-400">Cross-source Windows &amp; NTFS intelligence command center</p>
                    </div>
                    <div class="flex items-center gap-2 flex-wrap">
                        <button type="button" id="qa-run-teacher" class="px-3.5 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-semibold transition cursor-pointer">
                            ▶ Teacher Demo (32 Events)
                        </button>
                        <button type="button" id="qa-run-nist" class="px-3.5 py-2 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-xs font-semibold transition cursor-pointer">
                            ▶ NIST Scan (914 Events)
                        </button>
                        <button type="button" id="qa-open-copilot" class="px-3.5 py-2 rounded-xl bg-violet-500/15 hover:bg-violet-500/25 border border-violet-500/35 text-violet-300 text-xs font-semibold transition cursor-pointer">
                            ✦ Ask AI Copilot
                        </button>
                    </div>
                </div>

                <!-- 4 Clickable KPI Summary Cards -->
                <div class="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
                    <button type="button" data-jump="records" class="kpi-jump glass-card rounded-2xl p-5 text-left transition hover:-translate-y-0.5 cursor-pointer group">
                        <div class="flex items-center justify-between mb-3">
                            <span class="text-xs font-medium text-slate-400">Total Records Processed</span>
                            <span class="w-8 h-8 rounded-lg bg-cyan-500/15 border border-cyan-500/25 flex items-center justify-center text-cyan-400">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M4 7v10c0 2 3.6 4 8 4s8-2 8-4V7M4 7c0 2 3.6 4 8 4s8-2 8-4M4 7c0-2 3.6-4 8-4s8 2 8 4"/></svg>
                            </span>
                        </div>
                        <div id="kpi-total-records" class="font-mono text-3xl font-bold text-white">0</div>
                        <div class="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                            <span>Ingested CSV artifacts</span>
                            <span class="text-cyan-400 group-hover:translate-x-0.5 transition">Inspect →</span>
                        </div>
                    </button>

                    <button type="button" data-jump="analytics" class="kpi-jump glass-card rounded-2xl p-5 text-left transition hover:-translate-y-0.5 cursor-pointer group">
                        <div class="flex items-center justify-between mb-3">
                            <span class="text-xs font-medium text-slate-400">Normalized Events</span>
                            <span class="w-8 h-8 rounded-lg bg-violet-500/15 border border-violet-500/25 flex items-center justify-center text-violet-400">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
                            </span>
                        </div>
                        <div id="kpi-normalized-events" class="font-mono text-3xl font-bold text-white">0</div>
                        <div class="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                            <span id="kpi-bridges-sub">0 semantic bridges</span>
                            <span class="text-violet-400 group-hover:translate-x-0.5 transition">Charts →</span>
                        </div>
                    </button>

                    <button type="button" data-jump="anomalies" class="kpi-jump glass-card rounded-2xl p-5 text-left transition hover:-translate-y-0.5 cursor-pointer group">
                        <div class="flex items-center justify-between mb-3">
                            <span class="text-xs font-medium text-slate-400">Anomalies Flagged</span>
                            <span class="w-8 h-8 rounded-lg bg-rose-500/15 border border-rose-500/25 flex items-center justify-center text-rose-400">
                                <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v2m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z"/></svg>
                            </span>
                        </div>
                        <div id="kpi-anomalies-flagged" class="font-mono text-3xl font-bold text-rose-400">0</div>
                        <div class="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                            <span id="kpi-anti-forensic-sub">0 anti-forensic signals</span>
                            <span class="text-rose-400 group-hover:translate-x-0.5 transition">Triage →</span>
                        </div>
                    </button>

                    <button type="button" id="kpi-pipeline-card" class="glass-card rounded-2xl p-5 text-left transition hover:-translate-y-0.5 cursor-pointer group">
                        <div class="flex items-center justify-between mb-3">
                            <span class="text-xs font-medium text-slate-400">Active Pipeline Status</span>
                            <span class="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono text-[10px]">READY</span>
                        </div>
                        <div id="kpi-storylines-count" class="font-mono text-3xl font-bold text-emerald-400">0</div>
                        <div class="mt-2 flex items-center justify-between text-[11px] text-slate-400">
                            <span id="kpi-compression-sub">Synthesized storylines</span>
                            <span class="text-emerald-400 group-hover:translate-x-0.5 transition">Storylines →</span>
                        </div>
                    </button>
                </div>

                <!-- Sparkline + Live System Activity Feed -->
                <div class="grid grid-cols-1 lg:grid-cols-3 gap-5">
                    <div class="lg:col-span-2 glass-card rounded-2xl p-5 flex flex-col justify-between">
                        <div class="flex items-center justify-between mb-4">
                            <div>
                                <h2 class="text-sm font-semibold text-slate-100">Throughput &amp; Anomaly Pulse</h2>
                                <p class="text-xs text-slate-400">Chronological density across normalized buckets</p>
                            </div>
                            <span id="sparkline-peak-badge" class="font-mono text-[11px] px-2.5 py-1 rounded-lg bg-cyan-500/10 border border-cyan-500/25 text-cyan-300">Peak: —</span>
                        </div>
                        <div class="h-56 w-full">
                            <canvas id="chart-overview-sparkline"></canvas>
                        </div>
                    </div>

                    <div class="glass-card rounded-2xl p-5 flex flex-col">
                        <div class="flex items-center justify-between mb-3">
                            <h2 class="text-sm font-semibold text-slate-100">System Activity Feed</h2>
                            <span class="flex items-center gap-1.5 text-[10px] font-mono text-emerald-400">
                                <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span> LIVE
                            </span>
                        </div>
                        <div id="activity-feed" class="space-y-2.5 overflow-y-auto max-h-60 pr-1 text-xs"></div>
                    </div>
                </div>
            </section>

            <!-- ===================================================
                 SECTION 1B: TIMESTAMP-MATCHED INCIDENT STORYLINE
                 =================================================== -->
            <section id="view-storyline" class="view-section space-y-5">
                <div class="flex items-center justify-between flex-wrap gap-3">
                    <div>
                        <h1 class="text-xl font-bold text-slate-100">Timestamp-Matched Incident Storyline</h1>
                        <p class="text-xs text-slate-400">Chronological reconstruction of cross-source events matched by temporal proximity &amp; causal context</p>
                    </div>
                    <div id="storyline-pills" class="flex items-center gap-1.5 flex-wrap"></div>
                </div>

                <!-- Selected Storyline Header + Dual Hypothesis -->
                <div id="storyline-summary-card" class="glass-card rounded-2xl p-5 space-y-4">
                    <div class="flex items-center justify-between flex-wrap gap-2">
                        <div>
                            <span id="sl-badge" class="font-mono text-[11px] px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300">NT-STORY-001</span>
                            <h2 id="sl-title" class="text-base font-bold text-white mt-2">Select a storyline</h2>
                        </div>
                        <div class="flex items-center gap-2 font-mono text-xs">
                            <span id="sl-span" class="px-2.5 py-1 rounded-lg bg-slate-900 border border-slate-800 text-slate-300">Span: —</span>
                            <span id="sl-score" class="px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">Score: —</span>
                        </div>
                    </div>

                    <div class="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                        <div class="p-3.5 rounded-xl bg-amber-500/5 border border-amber-500/25">
                            <div class="font-mono text-[10px] text-amber-300 uppercase mb-1">Investigative Hypothesis</div>
                            <div id="sl-hyp-inv" class="text-slate-200">—</div>
                        </div>
                        <div class="p-3.5 rounded-xl bg-emerald-500/5 border border-emerald-500/25">
                            <div class="font-mono text-[10px] text-emerald-300 uppercase mb-1">Benign Alternative (Anti-Bias Check)</div>
                            <div id="sl-hyp-ben" class="text-slate-200">—</div>
                        </div>
                    </div>
                </div>

                <!-- Chronological Step-by-Step Timestamp Timeline -->
                <div class="glass-card rounded-2xl p-5">
                    <div class="flex items-center justify-between mb-4">
                        <h3 class="text-sm font-semibold text-slate-100">Chronological Event Sequence (Ordered by Timestamp)</h3>
                        <span id="sl-step-count" class="font-mono text-xs text-cyan-300">0 steps</span>
                    </div>
                    <div id="storyline-timeline-list" class="space-y-3"></div>
                </div>

                <!-- Top Timestamp-Matched Cross-Source Bridges -->
                <div class="glass-card rounded-2xl overflow-hidden">
                    <div class="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
                        <h3 class="text-sm font-semibold text-slate-100">Timestamp-Matched Cross-Source Bridges (Windows ↔ NTFS)</h3>
                        <span id="bridges-count-badge" class="font-mono text-xs text-violet-300">0 pairs</span>
                    </div>
                    <div class="overflow-x-auto max-h-72">
                        <table class="w-full text-left border-collapse text-xs">
                            <thead class="bg-slate-900/95 sticky top-0 border-b border-slate-800 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                                <tr>
                                    <th class="py-2.5 px-4">Bridge ID</th>
                                    <th class="py-2.5 px-4">Time Delta</th>
                                    <th class="py-2.5 px-4">Causal Direction</th>
                                    <th class="py-2.5 px-4">Bridge Type</th>
                                    <th class="py-2.5 px-4">Score</th>
                                </tr>
                            </thead>
                            <tbody id="bridges-table-body" class="divide-y divide-slate-800/70"></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- ===================================================
                 SECTION 2: RECORD PROCESSING
                 =================================================== -->
            <section id="view-records" class="view-section space-y-5">
                <div class="flex items-center justify-between flex-wrap gap-3">
                    <div>
                        <h1 class="text-xl font-bold text-slate-100">Record Processing</h1>
                        <p class="text-xs text-slate-400">Click any row to inspect full metadata, MITRE tactic &amp; XAI telemetry</p>
                    </div>
                    <span id="records-showing-badge" class="font-mono text-xs px-3 py-1 rounded-lg bg-slate-900 border border-slate-800 text-cyan-300">0 records</span>
                </div>

                <!-- Search + Filter Pills + Toggle -->
                <div class="glass-card rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3">
                    <div class="relative flex-1 min-w-[220px]">
                        <svg class="w-4 h-4 text-slate-500 absolute left-3 top-2.5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M21 21l-4.35-4.35M11 19a8 8 0 100-16 8 8 0 000 16z"/></svg>
                        <input type="text" id="record-search" placeholder="Search ID, event type, source, path..." class="w-full pl-9 pr-3 py-2 rounded-xl bg-obsidian border border-slate-800 focus:border-cyan-500 text-xs text-slate-200 outline-none">
                    </div>

                    <div class="flex items-center gap-1.5" id="severity-pills">
                        <button type="button" data-sev="All" class="sev-pill px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 cursor-pointer">All</button>
                        <button type="button" data-sev="Normal" class="sev-pill px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-slate-400 border border-slate-800 hover:text-emerald-300 cursor-pointer">Normal</button>
                        <button type="button" data-sev="Suspicious" class="sev-pill px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-slate-400 border border-slate-800 hover:text-amber-300 cursor-pointer">Suspicious</button>
                        <button type="button" data-sev="Critical" class="sev-pill px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-slate-400 border border-slate-800 hover:text-rose-300 cursor-pointer">Critical</button>
                    </div>

                    <label class="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
                        <input type="checkbox" id="toggle-hide-routine" class="sr-only peer">
                        <span class="w-7 h-4 bg-slate-700 rounded-full relative transition peer-checked:bg-violet-500 after:content-[''] after:absolute after:top-0.5 after:left-0.5 after:w-3 after:h-3 after:bg-white after:rounded-full after:transition-all peer-checked:after:translate-x-3"></span>
                        <span>Hide Routine 7036</span>
                    </label>
                </div>

                <!-- Structured Records Table -->
                <div class="glass-card rounded-2xl overflow-hidden">
                    <div class="overflow-x-auto max-h-[540px]">
                        <table class="w-full text-left border-collapse text-xs">
                            <thead class="bg-slate-900/95 sticky top-0 z-10 border-b border-slate-800 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                                <tr>
                                    <th class="py-3 px-4">Timestamp</th>
                                    <th class="py-3 px-4">Evidence ID</th>
                                    <th class="py-3 px-4">Source</th>
                                    <th class="py-3 px-4">Event / Role</th>
                                    <th class="py-3 px-4">AI Score</th>
                                    <th class="py-3 px-4">Severity</th>
                                </tr>
                            </thead>
                            <tbody id="records-table-body" class="divide-y divide-slate-800/70"></tbody>
                        </table>
                    </div>
                </div>
            </section>

            <!-- ===================================================
                 SECTION 3: ANALYTICS & GRAPHS
                 =================================================== -->
            <section id="view-analytics" class="view-section space-y-5">
                <div class="flex items-center justify-between flex-wrap gap-3">
                    <div>
                        <h1 class="text-xl font-bold text-slate-100">Analytics &amp; Telemetry Graphs</h1>
                        <p class="text-xs text-slate-400">Interactive temporal distribution, source split, and ontology breakdown</p>
                    </div>

                    <!-- Time-Range Toggles -->
                    <div class="inline-flex p-1 rounded-xl bg-slate-900 border border-slate-800" id="time-range-toggles">
                        <button type="button" data-range="1H" class="range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold bg-cyan-500 text-slate-950 cursor-pointer">1H</button>
                        <button type="button" data-range="24H" class="range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold text-slate-400 hover:text-white cursor-pointer">24H</button>
                        <button type="button" data-range="7D" class="range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold text-slate-400 hover:text-white cursor-pointer">7D</button>
                    </div>
                </div>

                <!-- Multi-Series Event Timeline Chart -->
                <div class="glass-card rounded-2xl p-5">
                    <div class="flex items-center justify-between mb-3">
                        <h2 class="text-sm font-semibold text-slate-100">Multi-Series Event &amp; Entropy Timeline</h2>
                        <span id="analytics-range-pill" class="font-mono text-[11px] text-cyan-400">Window: 1H</span>
                    </div>
                    <div class="h-72 w-full">
                        <canvas id="chart-timeline"></canvas>
                    </div>
                </div>

                <!-- Doughnut + Bar Chart -->
                <div class="grid grid-cols-1 lg:grid-cols-2 gap-5">
                    <div class="glass-card rounded-2xl p-5">
                        <h2 class="text-sm font-semibold text-slate-100 mb-3">Source Distribution</h2>
                        <div class="h-64 w-full flex items-center justify-center">
                            <canvas id="chart-sources"></canvas>
                        </div>
                    </div>
                    <div class="glass-card rounded-2xl p-5">
                        <h2 class="text-sm font-semibold text-slate-100 mb-3">Volume by Forensic Category</h2>
                        <div class="h-64 w-full">
                            <canvas id="chart-categories"></canvas>
                        </div>
                    </div>
                </div>
            </section>

            <!-- ===================================================
                 SECTION 4: ANOMALY DETECTION
                 =================================================== -->
            <section id="view-anomalies" class="view-section space-y-5">
                <div class="flex items-center justify-between flex-wrap gap-3">
                    <div>
                        <h1 class="text-xl font-bold text-slate-100">AI Anomaly Detection</h1>
                        <p class="text-xs text-slate-400">Contextual Tri-Model Ensemble (IF + LOF + Robust MAD) with live sensitivity control</p>
                    </div>
                    <span id="anomaly-threshold-count" class="font-mono text-xs px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-500/30 text-rose-300">0 active alerts</span>
                </div>

                <!-- Interactive Threshold Slider Control -->
                <div class="glass-card rounded-2xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                    <div class="space-y-1">
                        <div class="text-xs font-semibold text-slate-200">Confidence Threshold Sensitivity</div>
                        <div class="text-xs text-slate-400">Slide to filter records above ensemble risk score</div>
                    </div>
                    <div class="flex items-center gap-4 flex-1 max-w-md">
                        <input type="range" id="anomaly-slider" min="0.15" max="0.90" step="0.01" value="0.45" class="w-full accent-cyan-400 cursor-pointer">
                        <span id="anomaly-slider-value" class="font-mono text-sm font-bold px-3 py-1 rounded-lg bg-obsidian border border-cyan-500/35 text-cyan-300 min-w-[64px] text-center">0.45</span>
                    </div>
                </div>

                <!-- Anomaly Triage Table -->
                <div class="glass-card rounded-2xl overflow-hidden">
                    <div class="overflow-x-auto max-h-[520px]">
                        <table class="w-full text-left border-collapse text-xs">
                            <thead class="bg-slate-900/95 sticky top-0 z-10 border-b border-slate-800 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                                <tr>
                                    <th class="py-3 px-4">Evidence ID</th>
                                    <th class="py-3 px-4">Event / Role</th>
                                    <th class="py-3 px-4">Confidence Meter</th>
                                    <th class="py-3 px-4">Status</th>
                                    <th class="py-3 px-4 text-right">Actions</th>
                                </tr>
                            </thead>
                            <tbody id="anomaly-table-body" class="divide-y divide-slate-800/70"></tbody>
                        </table>
                    </div>
                </div>
            </section>

        </main>
    </div>

    <!-- ===========================================================
         SLIDE-OVER INSPECTION DRAWER (HIDES METADATA CLUTTER)
         =========================================================== -->
    <div id="detail-drawer" class="fixed inset-0 z-50 hidden">
        <div id="drawer-backdrop" class="absolute inset-0 bg-black/65 backdrop-blur-sm"></div>
        <aside class="absolute right-0 top-0 bottom-0 w-full max-w-lg bg-[#0b1120] border-l border-slate-800 shadow-2xl p-6 overflow-y-auto flex flex-col gap-5">
            <div class="flex items-center justify-between border-b border-slate-800 pb-4">
                <div>
                    <span id="drawer-badge" class="font-mono text-[10px] px-2.5 py-1 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">INSPECTOR</span>
                    <h3 id="drawer-title" class="text-base font-bold text-white mt-2">Record Details</h3>
                </div>
                <button type="button" id="drawer-close" class="w-8 h-8 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 flex items-center justify-center cursor-pointer">✕</button>
            </div>
            <div id="drawer-body" class="space-y-4 text-xs"></div>
        </aside>
    </div>

    <!-- ===========================================================
         INGEST CSV / RUN SCAN MODAL
         =========================================================== -->
    <div id="ingest-modal" class="fixed inset-0 z-50 hidden items-center justify-center p-4">
        <div id="ingest-backdrop" class="absolute inset-0 bg-black/70 backdrop-blur-sm"></div>
        <div class="relative w-full max-w-md glass-card rounded-2xl p-6 space-y-5 border border-cyan-500/30">
            <div class="flex items-center justify-between">
                <h3 class="text-base font-bold text-white">Ingest CSV / Run Forensic Scan</h3>
                <button type="button" id="ingest-close" class="text-slate-400 hover:text-white cursor-pointer">✕</button>
            </div>

            <form id="csv-upload-form" class="space-y-3">
                <label class="block p-4 rounded-xl border border-dashed border-cyan-500/40 bg-obsidian/70 hover:border-cyan-400 transition cursor-pointer">
                    <span class="block text-xs font-medium text-slate-200 mb-1">Select CSV, JSON, or PDF File</span>
                    <span class="block text-[11px] text-slate-400 mb-2">Supports raw CSV/JSON telemetry &amp; forensic PDF reports (up to 100 MB)</span>
                    <input type="file" id="csv-file-input" accept=".csv,.json,.pdf" class="block w-full text-xs text-slate-300 file:mr-3 file:py-1.5 file:px-3 file:rounded-lg file:border-0 file:bg-cyan-500/20 file:text-cyan-300 hover:file:bg-cyan-500/30">
                </label>
                <label class="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
                    <input type="checkbox" id="upload-append-toggle" class="rounded border-slate-700 bg-obsidian text-cyan-500 focus:ring-cyan-500">
                    <span>Append &amp; merge records into active case</span>
                </label>
                <button type="submit" class="w-full py-2.5 rounded-xl bg-gradient-to-r from-cyan-500 to-violet-600 text-white text-xs font-semibold hover:brightness-110 transition cursor-pointer">
                    Upload &amp; Analyze File
                </button>
            </form>

            <div class="flex items-center gap-3 text-[11px] text-slate-500">
                <div class="flex-1 h-px bg-slate-800"></div><span>OR</span><div class="flex-1 h-px bg-slate-800"></div>
            </div>

            <button type="button" id="modal-run-teacher" class="w-full py-2.5 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-cyan-300 text-xs font-semibold transition cursor-pointer">
                ▶ Load Teacher Demo Case (32 Clear Events)
            </button>

            <button type="button" id="modal-run-nist" class="w-full py-2.5 rounded-xl bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/35 text-emerald-300 text-xs font-semibold transition cursor-pointer">
                ▶ Run Built-in NIST Demo Dataset (914 Events)
            </button>
            <div id="ingest-error" class="hidden text-xs text-rose-400 bg-rose-500/10 border border-rose-500/30 rounded-lg p-2.5"></div>
        </div>
    </div>

    <script>
        window.__INITIAL_CASE__ = {{ initial_case|tojson }};
        window.__INITIAL_SECTION__ = {{ initial_section|default("overview")|tojson }};
    </script>
    <script src="{{ url_for('static', filename='js/dashboard.js') }}"></script>
</body>
</html>
```

### `static/js/dashboard.js` — Vanilla JavaScript Interactive Dashboard Controller

```javascript
(function () {
    "use strict";

    let currentCase = window.__INITIAL_CASE__ || null;
    let activeSeverity = "All";
    let activeRange = "1H";
    let triageStates = {}; // { evidence_id: "Isolated" | "Acknowledged" }
    let charts = { sparkline: null, timeline: null, sources: null, categories: null };

    const views = ["overview", "storyline", "records", "analytics", "anomalies"];

    function showAlert(message, isError) {
        const banner = document.getElementById("global-alert-banner");
        const textEl = document.getElementById("global-alert-text");
        if (!banner || !textEl) return;
        textEl.textContent = message;
        banner.className = isError
            ? "px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 bg-rose-500/15 border-rose-500/40 text-rose-200"
            : "px-4 py-3 rounded-xl border text-xs flex items-center justify-between gap-3 bg-emerald-500/15 border-emerald-500/40 text-emerald-200";
    }

    function escapeHtml(str) {
        return String(str || "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;");
    }

    // --------------------------------------------------------
    // 1. SPA NAVIGATION (NO PAGE RELOADS)
    // --------------------------------------------------------
    function switchView(viewName) {
        if (!views.includes(viewName)) viewName = "overview";
        views.forEach(v => {
            const sec = document.getElementById("view-" + v);
            if (sec) sec.classList.toggle("active", v === viewName);
        });
        document.querySelectorAll("#sidebar-nav .nav-btn").forEach(btn => {
            btn.classList.toggle("active", btn.getAttribute("data-view") === viewName);
        });
        const mob = document.getElementById("mobile-view-select");
        if (mob) mob.value = viewName;

        if (viewName === "analytics") renderAnalyticsCharts();
        if (viewName === "overview") renderOverviewSparkline();
    }

    document.querySelectorAll("#sidebar-nav .nav-btn").forEach(btn => {
        btn.addEventListener("click", () => switchView(btn.getAttribute("data-view")));
    });
    const mobSel = document.getElementById("mobile-view-select");
    if (mobSel) mobSel.addEventListener("change", () => switchView(mobSel.value));

    document.querySelectorAll(".kpi-jump").forEach(card => {
        card.addEventListener("click", () => switchView(card.getAttribute("data-jump")));
    });

    // --------------------------------------------------------
    // 2. SYSTEM ACTIVITY FEED
    // --------------------------------------------------------
    const activityLog = [];
    function pushActivity(message, tone) {
        const now = new Date().toISOString().slice(11, 19);
        activityLog.unshift({ time: now, message, tone: tone || "cyan" });
        if (activityLog.length > 18) activityLog.pop();
        renderActivityFeed();
    }

    function renderActivityFeed() {
        const box = document.getElementById("activity-feed");
        if (!box) return;
        const dotMap = {
            cyan: "bg-cyan-400",
            emerald: "bg-emerald-400",
            amber: "bg-amber-400",
            rose: "bg-rose-400",
            violet: "bg-violet-400"
        };
        box.innerHTML = activityLog.map(item => `
            <div class="flex items-start gap-2.5 p-2.5 rounded-xl bg-obsidian/70 border border-slate-800/80">
                <span class="w-2 h-2 rounded-full mt-1.5 shrink-0 ${dotMap[item.tone] || "bg-cyan-400"}"></span>
                <div class="min-w-0 flex-1">
                    <div class="text-slate-200 truncate">${escapeHtml(item.message)}</div>
                    <div class="font-mono text-[10px] text-slate-500">${item.time} UTC</div>
                </div>
            </div>
        `).join("");
    }

    // --------------------------------------------------------
    // 3. HYDRATE ALL SECTIONS FROM CURRENT CASE
    // --------------------------------------------------------
    function hydrateCase(data) {
        if (!data || typeof data.total_records !== "number") return;
        currentCase = data;
        triageStates = {};

        const dsName = String(data.dataset_name || "Dataset");
        const caseIdStr = String(data.case_id || "—");

        // Topbar & Sidebar metadata
        document.getElementById("sidebar-case-name").textContent = dsName;
        document.getElementById("sidebar-case-id").textContent = "ID: " + caseIdStr;
        document.getElementById("topbar-dataset-label").textContent = dsName;

        const pdfView = document.getElementById("btn-view-pdf");
        const pdfDown = document.getElementById("btn-download-pdf");
        if (pdfView) pdfView.href = `/export/report/${caseIdStr}/view`;
        if (pdfDown) pdfDown.href = `/export/report/${caseIdStr}`;

        // KPIs
        const totalRec = Number.isFinite(Number(data.total_records)) ? Number(data.total_records) : 0;
        const normRec = Number.isFinite(Number(data.normalized_events)) ? Number(data.normalized_events) : totalRec;
        const anomCount = Array.isArray(data.anomalies) ? data.anomalies.length : 0;
        const storyCount = Array.isArray(data.storylines) ? data.storylines.length : 0;
        const bridgeCount = (data.graph_metrics && Number(data.graph_metrics.cross_source_bridge_edges)) || (Array.isArray(data.correlations) ? data.correlations.length : 0);
        const afCount = Array.isArray(data.anti_forensic_indicators) ? data.anti_forensic_indicators.length : 0;
        const compRatio = (data.graph_metrics && Number(data.graph_metrics.compression_ratio)) || 0;

        document.getElementById("kpi-total-records").textContent = totalRec.toLocaleString();
        document.getElementById("kpi-normalized-events").textContent = normRec.toLocaleString();
        document.getElementById("kpi-anomalies-flagged").textContent = anomCount.toLocaleString();
        document.getElementById("kpi-storylines-count").textContent = storyCount.toLocaleString();
        document.getElementById("kpi-bridges-sub").textContent = `${bridgeCount} semantic bridges`;
        document.getElementById("kpi-anti-forensic-sub").textContent = `${afCount} anti-forensic signals`;
        document.getElementById("kpi-compression-sub").textContent = `${compRatio}x pair compression`;

        document.getElementById("nav-count-storylines").textContent = storyCount;
        document.getElementById("nav-count-records").textContent = (data.records_preview || []).length;
        document.getElementById("nav-count-anomalies").textContent = anomCount;

        // Seed Activity Feed
        activityLog.length = 0;
        pushActivity(`Loaded ${totalRec} records (${dsName})`, "cyan");
        pushActivity(`Synthesized ${storyCount} provenance storylines`, "emerald");
        if (afCount > 0) pushActivity(`Flagged ${afCount} anti-forensic / VSS signals`, "amber");
        pushActivity(`Contextual Ensemble flagged ${anomCount} anomalies`, "rose");

        renderOverviewSparkline();
        renderStorylineSection(0);
        renderRecordsTable();
        renderAnomalyTable();
        renderAnalyticsCharts();
    }

    // --------------------------------------------------------
    // 3B. TIMESTAMP-MATCHED INCIDENT STORYLINE VIEW
    // --------------------------------------------------------
    function renderStorylineSection(selectedIdx) {
        if (!currentCase) return;
        const storylines = currentCase.storylines || [];
        const pillsBox = document.getElementById("storyline-pills");
        const listBox = document.getElementById("storyline-timeline-list");
        const bridgesBody = document.getElementById("bridges-table-body");

        if (pillsBox) {
            pillsBox.innerHTML = storylines.map((sl, idx) => `
                <button type="button" data-sl-idx="${idx}" class="sl-select-btn px-3 py-1 rounded-lg font-mono text-xs border cursor-pointer transition ${
                    idx === selectedIdx
                        ? "bg-cyan-500/20 border-cyan-500/45 text-cyan-300 font-semibold"
                        : "bg-slate-900 border-slate-800 text-slate-400 hover:text-white"
                }">${escapeHtml(sl.storyline_id)} (${sl.node_count})</button>
            `).join("");
            pillsBox.querySelectorAll(".sl-select-btn").forEach(btn => {
                btn.addEventListener("click", () => renderStorylineSection(parseInt(btn.getAttribute("data-sl-idx"), 10)));
            });
        }

        const sl = storylines[selectedIdx] || null;
        if (!sl) {
            document.getElementById("sl-badge").textContent = "NO STORYLINE";
            document.getElementById("sl-title").textContent = "No multi-artifact storyline matched in this dataset.";
            document.getElementById("sl-span").textContent = "Span: 0 min";
            document.getElementById("sl-score").textContent = "Score: —";
            document.getElementById("sl-hyp-inv").textContent = "—";
            document.getElementById("sl-hyp-ben").textContent = "—";
            document.getElementById("sl-step-count").textContent = "0 steps";
            if (listBox) listBox.innerHTML = `<div class="text-xs text-slate-500">Upload a multi-source dataset or run the Teacher / NIST demo.</div>`;
        } else {
            document.getElementById("sl-badge").textContent = `${sl.storyline_id} · ${(sl.sources || []).join(" ↔ ")}`;
            document.getElementById("sl-title").textContent = sl.storyline_title;
            document.getElementById("sl-span").textContent = `Span: ${sl.span_minutes} min`;
            document.getElementById("sl-score").textContent = `Score: ${Number(sl.storyline_score).toFixed(2)}`;
            document.getElementById("sl-hyp-inv").textContent = sl.investigative_hypothesis;
            document.getElementById("sl-hyp-ben").textContent = sl.benign_counter_hypothesis;
            const steps = sl.timeline_steps || [];
            document.getElementById("sl-step-count").textContent = `${steps.length} chronological steps`;

            if (listBox) {
                listBox.innerHTML = steps.map((st, idx) => {
                    const isNtfs = (st.source || "").toLowerCase().includes("ntfs");
                    const isAnom = st.anomaly_label === "Anomaly";
                    const dotCol = isAnom ? "bg-rose-400" : (isNtfs ? "bg-emerald-400" : "bg-cyan-400");
                    const srcBadge = isNtfs
                        ? `<span class="px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 font-mono text-[10px]">NTFS</span>`
                        : `<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 font-mono text-[10px]">WINDOWS</span>`;
                    const deltaTag = idx === 0
                        ? `<span class="font-mono text-[10px] text-slate-400">T+0.0s (Origin)</span>`
                        : `<span class="font-mono text-[10px] px-2 py-0.5 rounded bg-violet-500/15 text-violet-300">+${st.delta_seconds ?? 0}s</span>`;
                    return `
                        <div class="flex items-start gap-3 p-3.5 rounded-xl bg-obsidian/80 border border-slate-800/90 hover:border-cyan-500/40 transition">
                            <div class="flex flex-col items-center pt-1">
                                <span class="w-2.5 h-2.5 rounded-full ${dotCol}"></span>
                            </div>
                            <div class="flex-1 min-w-0">
                                <div class="flex items-center justify-between flex-wrap gap-2">
                                    <div class="flex items-center gap-2 flex-wrap">
                                        <span class="font-mono text-[11px] text-slate-300">${escapeHtml((st.timestamp || "").slice(0, 19).replace("T", " "))}</span>
                                        ${deltaTag}
                                        ${srcBadge}
                                        ${isAnom ? `<span class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 font-mono text-[10px]">ANOMALY</span>` : ""}
                                    </div>
                                    <span class="font-mono text-[10px] text-slate-500">${escapeHtml(st.evidence_id)}</span>
                                </div>
                                <div class="mt-1.5 flex items-center justify-between flex-wrap gap-2">
                                    <div>
                                        <span class="text-xs font-semibold text-white">${escapeHtml(st.event_type)}</span>
                                        <span class="text-xs text-slate-400"> · ${escapeHtml(st.artifact_label)}</span>
                                    </div>
                                    <span class="font-mono text-[10px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300">${escapeHtml(st.match_reason || st.forensic_role)}</span>
                                </div>
                            </div>
                        </div>
                    `;
                }).join("");
            }
        }

        // Cross-source timestamp-matched bridges table
        const corrs = currentCase.correlations || [];
        document.getElementById("bridges-count-badge").textContent = `${corrs.length} matched pairs`;
        if (bridgesBody) {
            bridgesBody.innerHTML = corrs.slice(0, 30).map(c => `
                <tr class="hover:bg-cyan-500/5">
                    <td class="py-2.5 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(c.cluster_id)}</td>
                    <td class="py-2.5 px-4 font-mono text-[11px] text-slate-300">${Number(c.time_difference_minutes || 0).toFixed(2)} min</td>
                    <td class="py-2.5 px-4 text-slate-200">${escapeHtml(c.causal_direction || "—")}</td>
                    <td class="py-2.5 px-4"><span class="px-2 py-0.5 rounded-full bg-violet-500/15 text-violet-300 font-mono text-[10px]">${escapeHtml(c.bridge_type || "Temporal")}</span></td>
                    <td class="py-2.5 px-4 font-mono text-emerald-300 font-semibold">${Number(c.semantic_bridge_score || 0).toFixed(2)}</td>
                </tr>
            `).join("") || `<tr><td colspan="5" class="py-6 text-center text-slate-500">No cross-source timestamp bridges detected.</td></tr>`;
        }
    }

    // --------------------------------------------------------
    // 4. CHART.JS VISUALIZATIONS
    // --------------------------------------------------------
    function chartAvailable() {
        return typeof window.Chart !== "undefined";
    }

    function renderOverviewSparkline() {
        const canvas = document.getElementById("chart-overview-sparkline");
        if (!canvas || !currentCase || !chartAvailable()) return;

        const profile = currentCase.timeline_profile || [];
        const labels = profile.map(p => (p.timestamp || "").slice(11, 16) || "T");
        const counts = profile.map(p => p.event_count || 0);
        const peak = counts.length ? Math.max(...counts) : 0;
        document.getElementById("sparkline-peak-badge").textContent = `Peak: ${peak} ev/bin`;

        if (charts.sparkline) charts.sparkline.destroy();
        const ctx = canvas.getContext("2d");
        const grad = ctx.createLinearGradient(0, 0, 0, 220);
        grad.addColorStop(0, "rgba(6, 182, 212, 0.36)");
        grad.addColorStop(1, "rgba(6, 182, 212, 0.0)");

        charts.sparkline = new Chart(ctx, {
            type: "line",
            data: {
                labels,
                datasets: [{
                    label: "Event Density",
                    data: counts,
                    borderColor: "#06b6d4",
                    backgroundColor: grad,
                    borderWidth: 2,
                    fill: true,
                    tension: 0.35,
                    pointRadius: 0,
                    pointHoverRadius: 4
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    x: { grid: { display: false }, ticks: { color: "#64748b", maxTicksLimit: 8, font: { family: "JetBrains Mono", size: 10 } } },
                    y: { grid: { color: "rgba(51,65,85,0.35)" }, ticks: { color: "#64748b", font: { family: "JetBrains Mono", size: 10 } } }
                }
            }
        });
    }

    function renderAnalyticsCharts() {
        if (!currentCase || !chartAvailable()) return;

        // 4a. Multi-series Event Timeline
        const tlCanvas = document.getElementById("chart-timeline");
        if (tlCanvas) {
            const fullProfile = currentCase.timeline_profile || [];
            let sliceRatio = 1.0;
            if (activeRange === "1H") sliceRatio = 0.55;
            else if (activeRange === "24H") sliceRatio = 0.85;
            const take = Math.max(4, Math.ceil(fullProfile.length * sliceRatio));
            const profile = fullProfile.slice(-take);

            const labels = profile.map(p => (p.timestamp || "").slice(11, 16) || "T");
            const volumes = profile.map(p => p.event_count || 0);
            const entropies = profile.map(p => +(p.mean_entropy * 10).toFixed(2));
            const peaks = profile.map(p => +(p.max_anomaly * 40).toFixed(2));

            document.getElementById("analytics-range-pill").textContent = `Window: ${activeRange} (${profile.length} bins)`;

            if (charts.timeline) charts.timeline.destroy();
            charts.timeline = new Chart(tlCanvas.getContext("2d"), {
                type: "line",
                data: {
                    labels,
                    datasets: [
                        {
                            label: "Event Volume",
                            data: volumes,
                            borderColor: "#06b6d4",
                            backgroundColor: "rgba(6, 182, 212, 0.16)",
                            fill: true,
                            tension: 0.35,
                            borderWidth: 2
                        },
                        {
                            label: "Entropy Index (x10)",
                            data: entropies,
                            borderColor: "#8b5cf6",
                            backgroundColor: "rgba(139, 92, 246, 0.10)",
                            fill: true,
                            tension: 0.35,
                            borderWidth: 2
                        },
                        {
                            label: "Anomaly Risk (x40)",
                            data: peaks,
                            borderColor: "#f43f5e",
                            borderDash: [4, 4],
                            tension: 0.3,
                            borderWidth: 2,
                            pointRadius: 2
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: { mode: "index", intersect: false },
                    plugins: {
                        legend: { labels: { color: "#cbd5e1", font: { size: 11 } } }
                    },
                    scales: {
                        x: { grid: { color: "rgba(51,65,85,0.25)" }, ticks: { color: "#94a3b8", font: { family: "JetBrains Mono", size: 10 } } },
                        y: { grid: { color: "rgba(51,65,85,0.25)" }, ticks: { color: "#94a3b8", font: { family: "JetBrains Mono", size: 10 } } }
                    }
                }
            });
        }

        // 4b. Source Distribution Doughnut
        const srcCanvas = document.getElementById("chart-sources");
        if (srcCanvas) {
            const sc = currentCase.source_counts || {};
            const labels = Object.keys(sc);
            const vals = Object.values(sc);
            if (charts.sources) charts.sources.destroy();
            charts.sources = new Chart(srcCanvas.getContext("2d"), {
                type: "doughnut",
                data: {
                    labels,
                    datasets: [{
                        data: vals,
                        backgroundColor: ["#06b6d4", "#8b5cf6", "#10b981", "#f59e0b"],
                        borderColor: "#0f172a",
                        borderWidth: 3
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: "66%",
                    plugins: { legend: { position: "bottom", labels: { color: "#cbd5e1", padding: 14, font: { size: 11 } } } }
                }
            });
        }

        // 4c. Volume by Category Bar Chart
        const catCanvas = document.getElementById("chart-categories");
        if (catCanvas) {
            const rc = currentCase.role_counts || {};
            const labels = Object.keys(rc).map(k => k.replace(/_/g, " ").slice(0, 18));
            const vals = Object.values(rc);
            if (charts.categories) charts.categories.destroy();
            charts.categories = new Chart(catCanvas.getContext("2d"), {
                type: "bar",
                data: {
                    labels,
                    datasets: [{
                        label: "Records",
                        data: vals,
                        backgroundColor: "rgba(139, 92, 246, 0.72)",
                        borderColor: "#a78bfa",
                        borderWidth: 1,
                        borderRadius: 6
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                        x: { grid: { display: false }, ticks: { color: "#94a3b8", font: { size: 10 } } },
                        y: { grid: { color: "rgba(51,65,85,0.25)" }, ticks: { color: "#94a3b8", font: { family: "JetBrains Mono", size: 10 } } }
                    }
                }
            });
        }
    }

    document.querySelectorAll("#time-range-toggles .range-btn").forEach(btn => {
        btn.addEventListener("click", () => {
            activeRange = btn.getAttribute("data-range");
            document.querySelectorAll("#time-range-toggles .range-btn").forEach(b => {
                const isAct = b === btn;
                b.className = isAct
                    ? "range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold bg-cyan-500 text-slate-950 cursor-pointer"
                    : "range-btn px-3 py-1 rounded-lg text-xs font-mono font-semibold text-slate-400 hover:text-white cursor-pointer";
            });
            renderAnalyticsCharts();
        });
    });

    // --------------------------------------------------------
    // 5. RECORD PROCESSING TABLE & FILTERS
    // --------------------------------------------------------
    function severityBadge(sev) {
        if (sev === "Critical") return `<span class="px-2 py-0.5 rounded-full bg-rose-500/15 border border-rose-500/35 text-rose-300 font-mono text-[10px]">Critical</span>`;
        if (sev === "Suspicious") return `<span class="px-2 py-0.5 rounded-full bg-amber-500/15 border border-amber-500/35 text-amber-300 font-mono text-[10px]">Suspicious</span>`;
        return `<span class="px-2 py-0.5 rounded-full bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono text-[10px]">Normal</span>`;
    }

    function renderRecordsTable() {
        const tbody = document.getElementById("records-table-body");
        if (!tbody || !currentCase) return;

        const q = (document.getElementById("record-search")?.value || "").trim().toLowerCase();
        const hideRoutine = document.getElementById("toggle-hide-routine")?.checked || false;
        const rows = (currentCase.records_preview || []).filter(r => {
            if (activeSeverity !== "All" && r.severity !== activeSeverity) return false;
            if (hideRoutine && (r.event_type.includes("7036") || r.event_type.includes("1130"))) return false;
            if (q) {
                const hay = `${r.evidence_id} ${r.source} ${r.event_type} ${r.forensic_role} ${r.filename} ${r.description}`.toLowerCase();
                if (!hay.includes(q)) return false;
            }
            return true;
        });

        document.getElementById("records-showing-badge").textContent = `${rows.length} shown`;

        tbody.innerHTML = rows.slice(0, 150).map(r => `
            <tr data-eid="${escapeHtml(r.evidence_id)}" class="record-row hover:bg-cyan-500/5 transition cursor-pointer">
                <td class="py-2.5 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap">${escapeHtml(r.timestamp.slice(0, 19).replace("T", " "))}</td>
                <td class="py-2.5 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(r.evidence_id.slice(0, 18))}</td>
                <td class="py-2.5 px-4 text-slate-300">${escapeHtml(r.source)}</td>
                <td class="py-2.5 px-4">
                    <div class="font-medium text-slate-100">${escapeHtml(r.event_type)}</div>
                    <div class="font-mono text-[10px] text-slate-500">${escapeHtml(r.forensic_role)}</div>
                </td>
                <td class="py-2.5 px-4 font-mono text-slate-200">${Number(r.anomaly_score).toFixed(3)}</td>
                <td class="py-2.5 px-4">${severityBadge(r.severity)}</td>
            </tr>
        `).join("") || `<tr><td colspan="6" class="py-8 text-center text-slate-500">No records match the current filter.</td></tr>`;

        tbody.querySelectorAll(".record-row").forEach(tr => {
            tr.addEventListener("click", () => {
                const rec = (currentCase.records_preview || []).find(x => x.evidence_id === tr.getAttribute("data-eid"));
                if (rec) openRecordDrawer(rec);
            });
        });
    }

    document.getElementById("record-search")?.addEventListener("input", renderRecordsTable);
    document.getElementById("toggle-hide-routine")?.addEventListener("change", renderRecordsTable);
    document.querySelectorAll("#severity-pills .sev-pill").forEach(btn => {
        btn.addEventListener("click", () => {
            activeSeverity = btn.getAttribute("data-sev");
            document.querySelectorAll("#severity-pills .sev-pill").forEach(b => {
                const act = b === btn;
                b.className = act
                    ? "sev-pill px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 cursor-pointer"
                    : "sev-pill px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200 cursor-pointer";
            });
            renderRecordsTable();
        });
    });

    // --------------------------------------------------------
    // 6. ANOMALY DETECTION THRESHOLD SLIDER & TRIAGE ACTIONS
    // --------------------------------------------------------
    function renderAnomalyTable() {
        const tbody = document.getElementById("anomaly-table-body");
        const slider = document.getElementById("anomaly-slider");
        if (!tbody || !slider || !currentCase) return;

        const thresh = parseFloat(slider.value);
        document.getElementById("anomaly-slider-value").textContent = thresh.toFixed(2);

        const flagged = (currentCase.records_preview || [])
            .filter(r => Number(r.anomaly_score) >= thresh)
            .sort((a, b) => b.anomaly_score - a.anomaly_score);

        document.getElementById("anomaly-threshold-count").textContent = `${flagged.length} active alerts`;

        tbody.innerHTML = flagged.slice(0, 100).map(r => {
            const pct = Math.min(100, Math.round(Number(r.anomaly_score) * 100));
            const state = triageStates[r.evidence_id] || "Open";
            const stateBadge = state === "Isolated"
                ? `<span class="px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 font-mono text-[10px]">Isolated</span>`
                : state === "Acknowledged"
                    ? `<span class="px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-mono text-[10px]">Acknowledged</span>`
                    : `<span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/35 font-mono text-[10px]">Pending</span>`;

            return `
                <tr data-eid="${escapeHtml(r.evidence_id)}" class="anom-row hover:bg-slate-800/40 transition cursor-pointer">
                    <td class="py-3 px-4 font-mono text-[11px] text-cyan-300">${escapeHtml(r.evidence_id.slice(0, 18))}</td>
                    <td class="py-3 px-4">
                        <div class="font-medium text-slate-100">${escapeHtml(r.event_type)}</div>
                        <div class="font-mono text-[10px] text-slate-400">${escapeHtml(r.forensic_role)}</div>
                    </td>
                    <td class="py-3 px-4 min-w-[160px]">
                        <div class="flex items-center gap-2">
                            <div class="flex-1 h-2 bg-slate-800 rounded-full overflow-hidden">
                                <div class="h-full bg-gradient-to-r from-cyan-400 via-amber-400 to-rose-500" style="width:${pct}%"></div>
                            </div>
                            <span class="font-mono text-[11px] text-slate-200 w-10 text-right">${pct}%</span>
                        </div>
                    </td>
                    <td class="py-3 px-4">${stateBadge}</td>
                    <td class="py-3 px-4 text-right space-x-1.5 whitespace-nowrap">
                        <button type="button" data-action="Isolated" data-id="${escapeHtml(r.evidence_id)}" class="triage-btn px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/30 border border-rose-500/35 text-rose-300 text-[11px] font-medium cursor-pointer">Isolate</button>
                        <button type="button" data-action="Acknowledged" data-id="${escapeHtml(r.evidence_id)}" class="triage-btn px-2.5 py-1 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/30 border border-emerald-500/35 text-emerald-300 text-[11px] font-medium cursor-pointer">Acknowledge</button>
                    </td>
                </tr>
            `;
        }).join("") || `<tr><td colspan="5" class="py-8 text-center text-slate-500">No records exceed threshold ${thresh.toFixed(2)}.</td></tr>`;

        tbody.querySelectorAll(".triage-btn").forEach(btn => {
            btn.addEventListener("click", (e) => {
                e.stopPropagation();
                const id = btn.getAttribute("data-id");
                const act = btn.getAttribute("data-action");
                triageStates[id] = act;
                pushActivity(`${act} artifact ${id.slice(0, 14)}`, act === "Isolated" ? "rose" : "emerald");
                renderAnomalyTable();
            });
        });

        tbody.querySelectorAll(".anom-row").forEach(tr => {
            tr.addEventListener("click", () => {
                const rec = (currentCase.records_preview || []).find(x => x.evidence_id === tr.getAttribute("data-eid"));
                if (rec) openRecordDrawer(rec);
            });
        });
    }

    document.getElementById("anomaly-slider")?.addEventListener("input", renderAnomalyTable);

    // --------------------------------------------------------
    // 7. SLIDE-OVER INSPECTION DRAWER (METADATA, STORYLINES, COPILOT)
    // --------------------------------------------------------
    const drawer = document.getElementById("detail-drawer");
    function openDrawer(badge, title, htmlBody) {
        document.getElementById("drawer-badge").textContent = badge;
        document.getElementById("drawer-title").textContent = title;
        document.getElementById("drawer-body").innerHTML = htmlBody;
        drawer.classList.remove("hidden");
    }
    function closeDrawer() {
        drawer.classList.add("hidden");
    }
    document.getElementById("drawer-close")?.addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop")?.addEventListener("click", closeDrawer);

    function openRecordDrawer(rec) {
        const driversHtml = (rec.top_drivers || []).map(d => `
            <div class="space-y-1">
                <div class="flex justify-between text-[11px] text-slate-300">
                    <span>${escapeHtml(d.label)} (${escapeHtml(d.direction)})</span>
                    <span class="font-mono">${d.contribution_pct}%</span>
                </div>
                <div class="h-1.5 bg-slate-800 rounded-full overflow-hidden">
                    <div class="h-full bg-gradient-to-r from-cyan-400 to-amber-400" style="width:${Math.min(100, d.contribution_pct)}%"></div>
                </div>
            </div>
        `).join("") || `<div class="text-slate-500">No feature deviations computed.</div>`;

        openDrawer("RECORD TELEMETRY", rec.event_type, `
            <div class="grid grid-cols-2 gap-2.5">
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">EVIDENCE ID</div>
                    <div class="font-mono text-cyan-300 break-all mt-0.5">${escapeHtml(rec.evidence_id)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">AI SCORE / SEVERITY</div>
                    <div class="font-mono text-white mt-0.5">${Number(rec.anomaly_score).toFixed(4)} · ${escapeHtml(rec.severity)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">TIMESTAMP</div>
                    <div class="font-mono text-slate-200 mt-0.5">${escapeHtml(rec.timestamp)}</div>
                </div>
                <div class="p-3 rounded-xl bg-slate-900 border border-slate-800">
                    <div class="text-[10px] text-slate-500 font-mono">MITRE TACTIC</div>
                    <div class="text-violet-300 mt-0.5">${escapeHtml(rec.mitre_tactic)}</div>
                </div>
            </div>

            <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-1.5">
                <div class="text-[10px] text-slate-400 font-mono">DESCRIPTION / PATH</div>
                <div class="text-slate-200">${escapeHtml(rec.description || "N/A")}</div>
                ${rec.filename ? `<div class="font-mono text-[11px] text-emerald-300">${escapeHtml(rec.filename)}</div>` : ""}
            </div>

            <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 space-y-2.5">
                <div class="text-[10px] text-cyan-400 font-mono">XAI FEATURE ATTRIBUTION</div>
                ${driversHtml}
                ${rec.counterfactual_hint ? `<div class="p-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/25 text-emerald-200 mt-2">${escapeHtml(rec.counterfactual_hint)}</div>` : ""}
            </div>
        `);
    }

    function openStorylinesDrawer() {
        if (!currentCase) return;
        const sls = currentCase.storylines || [];
        const html = sls.map(sl => `
            <div class="p-4 rounded-xl bg-slate-900 border border-slate-800 space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="font-mono text-[11px] text-cyan-300">${escapeHtml(sl.storyline_id)}</span>
                    <span class="px-2 py-0.5 rounded-full bg-amber-500/15 text-amber-300 font-mono text-[10px]">Score ${Number(sl.storyline_score).toFixed(2)}</span>
                </div>
                <div class="font-semibold text-white text-sm">${escapeHtml(sl.storyline_title)}</div>
                <div class="p-2.5 rounded-lg bg-amber-500/5 border-l-2 border-amber-400 text-slate-300">
                    <strong class="text-amber-300">Hypothesis:</strong> ${escapeHtml(sl.investigative_hypothesis)}
                </div>
                <div class="p-2.5 rounded-lg bg-emerald-500/5 border-l-2 border-emerald-400 text-slate-300">
                    <strong class="text-emerald-300">Benign Alt:</strong> ${escapeHtml(sl.benign_counter_hypothesis)}
                </div>
            </div>
        `).join("") || `<div class="text-slate-400">No storylines synthesized.</div>`;
        openDrawer("PROVENANCE GRAPH", "Synthesized Attack Storylines", html);
    }

    function openCopilotDrawer() {
        if (!currentCase) return;
        const brief = currentCase.ai_brief || {};
        const chips = (brief.recommended_prompts || []).map(p => `
            <button type="button" class="copilot-chip px-2.5 py-1 rounded-full bg-slate-900 hover:bg-cyan-500/15 border border-slate-700 hover:border-cyan-500/40 text-[11px] text-slate-300 cursor-pointer">${escapeHtml(p)}</button>
        `).join("");

        openDrawer("AI FORENSIC COPILOT", brief.headline || "Case Intelligence", `
            <div class="flex flex-wrap gap-1.5">${chips}</div>
            <div class="flex gap-2">
                <input type="text" id="drawer-copilot-q" placeholder="Ask about storylines, Event 4616, XAI..." class="flex-1 px-3 py-2 rounded-xl bg-obsidian border border-slate-700 focus:border-cyan-500 text-xs text-white outline-none">
                <button type="button" id="drawer-copilot-send" class="px-3.5 py-2 rounded-xl bg-cyan-500 text-slate-950 font-semibold text-xs cursor-pointer">Ask</button>
            </div>
            <div id="drawer-copilot-ans" class="hidden p-3.5 rounded-xl bg-cyan-500/10 border border-cyan-500/30 text-slate-200 leading-relaxed"></div>
        `);

        async function runQuery(text) {
            const qInput = document.getElementById("drawer-copilot-q");
            const ansBox = document.getElementById("drawer-copilot-ans");
            if (text && qInput) qInput.value = text;
            const q = (qInput?.value || "").trim();
            if (!q || !ansBox) return;
            ansBox.classList.remove("hidden");
            ansBox.textContent = "Analyzing telemetry...";
            const res = await fetch("/api/ai-copilot", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ case_id: currentCase.case_id, query: q })
            });
            const payload = await res.json();
            ansBox.textContent = payload.answer || payload.error || "No response.";
        }

        document.getElementById("drawer-copilot-send")?.addEventListener("click", () => runQuery());
        document.querySelectorAll(".copilot-chip").forEach(c => c.addEventListener("click", () => runQuery(c.textContent.trim())));
    }

    document.getElementById("btn-open-storylines")?.addEventListener("click", () => switchView("storyline"));
    document.getElementById("kpi-pipeline-card")?.addEventListener("click", () => switchView("storyline"));
    document.getElementById("btn-open-copilot")?.addEventListener("click", openCopilotDrawer);
    document.getElementById("qa-open-copilot")?.addEventListener("click", openCopilotDrawer);

    // --------------------------------------------------------
    // 8. INGESTION MODAL & SIMULATED MULTI-STAGE SCAN PROGRESS
    // --------------------------------------------------------
    const ingestModal = document.getElementById("ingest-modal");
    function openIngest() {
        const errBox = document.getElementById("ingest-error");
        if (errBox) {
            errBox.textContent = "";
            errBox.classList.add("hidden");
        }
        ingestModal.classList.remove("hidden");
        ingestModal.classList.add("flex");
    }
    function closeIngest() {
        ingestModal.classList.add("hidden");
        ingestModal.classList.remove("flex");
    }
    document.getElementById("btn-open-ingest")?.addEventListener("click", openIngest);
    document.getElementById("ingest-close")?.addEventListener("click", closeIngest);
    document.getElementById("ingest-backdrop")?.addEventListener("click", closeIngest);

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

    // --------------------------------------------------------
    // BOOTSTRAP
    // --------------------------------------------------------
    if (currentCase) {
        hydrateCase(currentCase);
    } else {
        executeScan("/api/analyze-sample");
    }
    switchView(window.__INITIAL_SECTION__ || "overview");
})();
```
